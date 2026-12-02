//! Pure-Rust raw IPv4/IPv6 + TCP/UDP packet crafting for Packet Mode.

use anyhow::Result;
use etherparse::{
    Ipv4Header, Ipv6ExtensionSlice, Ipv6Header, NetSlice, SlicedPacket, TcpHeader, TcpSlice,
    TransportSlice, UdpHeader, UdpSlice,
};
use vdpi_core::tls::{
    build_synthetic_client_hello, expected_tls_record_len, extract_http_host_split,
    is_quic_long_header_initial, is_stun_packet, parse_client_hello,
};

const MAX_IPV6_EXT_HEADERS: usize = 8;
const MAX_FAKE_REPEATS: u8 = 3;
const DEFAULT_LOW_TTL: u8 = 3;
const DECOY_SNI_HOST: &str = "www.example.com";
const DECOY_HTTP_REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n";

/// Result of crafting a desync packet sequence from an intercepted outbound IP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CraftedPacketSequence {
    /// Packets to inject in order (e.g. bad-checksum fake ClientHello, then split/real segments).
    pub packets: Vec<Vec<u8>>,
    /// Whether this sequence modified a TCP handshake (`true`) or UDP/QUIC datagram (`false`).
    pub is_tcp: bool,
    /// Number of decoy/fake packets included in `packets`.
    pub fake_count: usize,
}

enum IpContext<'a> {
    V4(Ipv4Header),
    V6 {
        header: Ipv6Header,
        ext_bytes: &'a [u8],
    },
}

enum TcpTarget {
    TlsClientHello { sni_midpoint: Option<usize> },
    HttpRequest { host_midpoint: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpTarget {
    QuicInitial,
    Stun,
    Dtls,
}

/// Inspects an intercepted outbound raw IPv4 or IPv6 packet and, when it carries a
/// desync-eligible TCP handshake (TLS ClientHello or HTTP GET/HEAD/POST with `Host:`)
/// or UDP handshake datagram (QUIC Initial, STUN, or DTLS Handshake), crafts an ordered
/// sequence of raw IP packets to inject in place of the original packet.
///
/// Returns `Ok(None)` without panicking for malformed, truncated, fragmented, or
/// non-target packets so the caller can safely pass them through untouched.
pub fn craft_desync_packets(
    raw_ip_packet: &[u8],
    bad_checksum_fake: bool,
    low_ttl_fake: u8,
    split_pos: usize,
    fake_repeats: u8,
) -> Result<Option<CraftedPacketSequence>> {
    if !validate_outer_ip_bounds(raw_ip_packet) {
        return Ok(None);
    }

    let Ok(sliced) = SlicedPacket::from_ip(raw_ip_packet) else {
        return Ok(None);
    };

    if sliced.is_ip_payload_fragmented() {
        return Ok(None);
    }

    let ip_ctx = match &sliced.net {
        Some(NetSlice::Ipv4(v4)) => {
            if v4.is_payload_fragmented() || v4.extensions().auth.is_some() {
                return Ok(None);
            }
            IpContext::V4(v4.header().to_header())
        }
        Some(NetSlice::Ipv6(v6)) => {
            if v6.header().payload_length() == 0 || v6.is_payload_fragmented() {
                return Ok(None);
            }
            let exts = v6.extensions();
            let mut ext_count = 0usize;
            for ext in exts.clone().into_iter() {
                ext_count += 1;
                if ext_count > MAX_IPV6_EXT_HEADERS {
                    return Ok(None);
                }
                match ext {
                    Ipv6ExtensionSlice::HopByHop(_) | Ipv6ExtensionSlice::DestinationOptions(_) => {}
                    Ipv6ExtensionSlice::Routing(_)
                    | Ipv6ExtensionSlice::Fragment(_)
                    | Ipv6ExtensionSlice::Authentication(_) => return Ok(None),
                }
            }
            IpContext::V6 {
                header: v6.header().to_header(),
                ext_bytes: exts.slice(),
            }
        }
        None => return Ok(None),
    };

    match &sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => Ok(craft_tcp_sequence(
            &ip_ctx,
            tcp,
            bad_checksum_fake,
            low_ttl_fake,
            split_pos,
            fake_repeats,
        )),
        Some(TransportSlice::Udp(udp)) => Ok(craft_udp_sequence(
            raw_ip_packet,
            &ip_ctx,
            udp,
            bad_checksum_fake,
            low_ttl_fake,
            fake_repeats,
        )),
        _ => Ok(None),
    }
}

/// Pre-validates outer IPv4/IPv6 header bounds before handing bytes to `etherparse`,
/// rejecting truncated headers, invalid IHL, and IPv6 jumbograms (`payload_length == 0`).
fn validate_outer_ip_bounds(raw: &[u8]) -> bool {
    let Some(&first) = raw.first() else {
        return false;
    };
    match first >> 4 {
        4 => {
            if raw.len() < Ipv4Header::MIN_LEN {
                return false;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < Ipv4Header::MIN_LEN || raw.len() < ihl {
                return false;
            }
            let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
            total_len >= ihl && raw.len() >= total_len
        }
        6 => {
            if raw.len() < Ipv6Header::LEN {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
            if payload_len == 0 {
                return false;
            }
            Ipv6Header::LEN
                .checked_add(payload_len)
                .is_some_and(|total| raw.len() >= total)
        }
        _ => false,
    }
}

/// Intentionally corrupts a valid 16-bit transport checksum using `valid ^ 0xFFFF`,
/// avoiding `0x0000` and one's-complement zero-equivalence edge cases (`0x0000` / `0xFFFF`).
fn corrupt_transport_checksum(valid: u16) -> u16 {
    if valid == 0x0000 || valid == 0xffff {
        valid ^ 0x5555
    } else {
        valid ^ 0xffff
    }
}

fn detect_tcp_target(payload: &[u8]) -> Option<TcpTarget> {
    if let Some(info) = parse_client_hello(payload) {
        let sni_midpoint = match (info.sni_payload_offset, info.sni_len) {
            (Some(off), Some(len)) if len >= 2 => 5usize.checked_add(off)?.checked_add(len / 2),
            (Some(off), Some(1)) => 5usize.checked_add(off),
            _ => None,
        };
        return Some(TcpTarget::TlsClientHello { sni_midpoint });
    }

    // Handle large TLS ClientHello records (e.g. Post-Quantum ML-KEM key shares) that
    // span more than one TCP MSS segment so the first segment is still desynced cleanly.
    if let Some(expected_total) = expected_tls_record_len(payload) {
        if payload.len() >= 43 && payload.len() < expected_total && payload[5] == 0x01 {
            let sni_midpoint = find_sni_midpoint_in_prefix(&payload[5..]);
            return Some(TcpTarget::TlsClientHello { sni_midpoint });
        }
    }

    if payload.starts_with(b"GET ")
        || payload.starts_with(b"HEAD ")
        || payload.starts_with(b"POST ")
    {
        if let Some((_host, host_midpoint)) = extract_http_host_split(payload) {
            return Some(TcpTarget::HttpRequest { host_midpoint });
        }
    }

    None
}

/// Zero-panic RFC 5246/8446 SNI offset scanner over a possibly MSS-truncated TLS
/// ClientHello handshake payload (`&tcp_payload[5..]`). Returns the midpoint offset
/// relative to the start of the TCP payload (including the 5-byte TLS record header).
fn find_sni_midpoint_in_prefix(record_payload: &[u8]) -> Option<usize> {
    // Handshake header (4) + legacy_version (2) + random (32) = 38 bytes.
    if record_payload.len() < 38 || record_payload[0] != 0x01 {
        return None;
    }
    let hs_len = ((usize::from(record_payload[1])) << 16)
        | ((usize::from(record_payload[2])) << 8)
        | usize::from(record_payload[3]);
    let hs_end = 4usize.checked_add(hs_len)?.min(record_payload.len());

    let mut pos = 38usize;
    if pos >= hs_end {
        return None;
    }

    // Session ID
    let session_id_len = usize::from(*record_payload.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;
    if pos.checked_add(2)? > hs_end {
        return None;
    }

    // Cipher Suites
    let cipher_suites_len =
        usize::from(u16::from_be_bytes([record_payload[pos], record_payload[pos + 1]]));
    pos = pos.checked_add(2)?.checked_add(cipher_suites_len)?;
    if pos.checked_add(1)? > hs_end {
        return None;
    }

    // Compression Methods
    let comp_len = usize::from(record_payload[pos]);
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos.checked_add(2)? > hs_end {
        return None;
    }

    // Extensions
    let ext_total_len =
        usize::from(u16::from_be_bytes([record_payload[pos], record_payload[pos + 1]]));
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total_len)?.min(hs_end);

    while pos.checked_add(4)? <= ext_end {
        let ext_type = u16::from_be_bytes([record_payload[pos], record_payload[pos + 1]]);
        let ext_len =
            usize::from(u16::from_be_bytes([record_payload[pos + 2], record_payload[pos + 3]]));
        pos += 4;
        let this_end = pos.checked_add(ext_len)?;
        if this_end > ext_end {
            break;
        }

        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len =
                usize::from(u16::from_be_bytes([record_payload[pos], record_payload[pos + 1]]));
            let list_end = pos.checked_add(2)?.checked_add(list_len)?.min(this_end);
            let mut sni_pos = pos + 2;
            while sni_pos.checked_add(3)? <= list_end {
                let name_type = record_payload[sni_pos];
                let name_len = usize::from(u16::from_be_bytes([
                    record_payload[sni_pos + 1],
                    record_payload[sni_pos + 2],
                ]));
                sni_pos += 3;
                let name_end = sni_pos.checked_add(name_len)?;
                if name_end > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 {
                    let mid = if name_len >= 2 {
                        sni_pos.checked_add(name_len / 2)?
                    } else {
                        sni_pos
                    };
                    return 5usize.checked_add(mid);
                }
                sni_pos = name_end;
            }
        }

        pos = this_end;
    }

    None
}

fn is_dtls_handshake_packet(payload: &[u8]) -> bool {
    payload.len() >= 13
        && payload[0] == 0x16
        && payload[1] == 0xfe
        && matches!(payload[2], 0xfd..=0xff)
}

fn detect_udp_target(payload: &[u8]) -> Option<UdpTarget> {
    if is_quic_long_header_initial(payload) {
        Some(UdpTarget::QuicInitial)
    } else if is_stun_packet(payload) {
        Some(UdpTarget::Stun)
    } else if is_dtls_handshake_packet(payload) {
        Some(UdpTarget::Dtls)
    } else {
        None
    }
}

fn resolve_split_offset(
    payload_len: usize,
    semantic_midpoint: Option<usize>,
    split_pos: usize,
) -> Option<usize> {
    if payload_len < 2 {
        return None;
    }
    let max_split = payload_len - 1;
    if let Some(mid) = semantic_midpoint {
        if (1..=max_split).contains(&mid) {
            return Some(mid);
        }
    }
    let fallback = if split_pos == 0 {
        (payload_len / 2).max(1)
    } else {
        split_pos
    };
    Some(fallback.clamp(1, max_split))
}

fn craft_tcp_sequence(
    ip_ctx: &IpContext<'_>,
    tcp: &TcpSlice<'_>,
    bad_checksum_fake: bool,
    low_ttl_fake: u8,
    split_pos: usize,
    fake_repeats: u8,
) -> Option<CraftedPacketSequence> {
    if tcp.syn() || tcp.rst() {
        return None;
    }
    let payload = tcp.payload();
    if payload.len() < 2 {
        return None;
    }

    let target = detect_tcp_target(payload)?;
    let (semantic_mid, decoy_payload) = match target {
        TcpTarget::TlsClientHello { sni_midpoint } => (
            sni_midpoint,
            build_synthetic_client_hello(DECOY_SNI_HOST, 0),
        ),
        TcpTarget::HttpRequest { host_midpoint } => {
            (Some(host_midpoint), DECOY_HTTP_REQUEST.to_vec())
        }
    };

    let split_at = resolve_split_offset(payload.len(), semantic_mid, split_pos)?;
    let (part1, part2) = payload.split_at(split_at);
    let orig_tcp = tcp.to_header();

    let want_fakes = (bad_checksum_fake || low_ttl_fake > 0) && fake_repeats > 0;
    let fake_count = if want_fakes {
        usize::from(fake_repeats.min(MAX_FAKE_REPEATS))
    } else {
        0
    };

    let mut packets = Vec::with_capacity(fake_count + 2);

    if fake_count > 0 {
        let mut fake_tcp = orig_tcp.clone();
        fake_tcp.syn = false;
        fake_tcp.rst = false;
        fake_tcp.fin = false;
        fake_tcp.urg = false;
        fake_tcp.urgent_pointer = 0;
        let ttl_override = (low_ttl_fake > 0).then_some(low_ttl_fake);

        for i in 0..fake_count {
            let id_delta = u16::MAX.wrapping_sub(i as u16);
            let fake_pkt = build_tcp_packet(
                ip_ctx,
                &fake_tcp,
                &decoy_payload,
                ttl_override,
                id_delta,
                bad_checksum_fake,
            )?;
            packets.push(fake_pkt);
        }
    }

    // Segment 1: exact original sequence number, never sets PSH or FIN.
    let mut seg1_tcp = orig_tcp.clone();
    seg1_tcp.psh = false;
    seg1_tcp.fin = false;
    seg1_tcp.syn = false;
    seg1_tcp.rst = false;
    if seg1_tcp.urg && usize::from(seg1_tcp.urgent_pointer) > part1.len() {
        seg1_tcp.urg = false;
        seg1_tcp.urgent_pointer = 0;
    }
    let seg1_pkt = build_tcp_packet(ip_ctx, &seg1_tcp, part1, None, 0, false)?;

    // Segment 2: sequence number advanced by exact byte count of segment 1.
    let mut seg2_tcp = orig_tcp;
    seg2_tcp.sequence_number = seg2_tcp.sequence_number.wrapping_add(part1.len() as u32);
    seg2_tcp.syn = false;
    seg2_tcp.rst = false;
    seg2_tcp.cwr = false;
    if seg2_tcp.urg {
        let orig_urg = usize::from(seg2_tcp.urgent_pointer);
        if orig_urg > part1.len() {
            seg2_tcp.urgent_pointer = (orig_urg - part1.len()) as u16;
        } else {
            seg2_tcp.urg = false;
            seg2_tcp.urgent_pointer = 0;
        }
    }
    let seg2_pkt = build_tcp_packet(ip_ctx, &seg2_tcp, part2, None, 1, false)?;

    packets.push(seg1_pkt);
    packets.push(seg2_pkt);

    Some(CraftedPacketSequence {
        packets,
        is_tcp: true,
        fake_count,
    })
}

fn craft_udp_sequence(
    raw_ip_packet: &[u8],
    ip_ctx: &IpContext<'_>,
    udp: &UdpSlice<'_>,
    bad_checksum_fake: bool,
    low_ttl_fake: u8,
    fake_repeats: u8,
) -> Option<CraftedPacketSequence> {
    let udp_len = usize::from(udp.length());
    let payload = udp.payload();
    if udp_len < UdpHeader::LEN || udp_len != UdpHeader::LEN + payload.len() || payload.is_empty() {
        return None;
    }

    let target = detect_udp_target(payload)?;
    let fake_count = usize::from(fake_repeats.clamp(1, MAX_FAKE_REPEATS));
    let fake_ttl = if low_ttl_fake == 0 {
        DEFAULT_LOW_TTL
    } else {
        low_ttl_fake
    };
    let decoy_payload = build_udp_decoy_payload(target, payload);

    let mut packets = Vec::with_capacity(fake_count + 1);
    for i in 0..fake_count {
        let id_delta = u16::MAX.wrapping_sub(i as u16);
        let fake_pkt = build_udp_packet(
            ip_ctx,
            udp.source_port(),
            udp.destination_port(),
            &decoy_payload,
            Some(fake_ttl),
            id_delta,
            bad_checksum_fake,
        )?;
        packets.push(fake_pkt);
    }

    // Append the original real UDP packet byte-for-byte unchanged.
    packets.push(raw_ip_packet.to_vec());

    Some(CraftedPacketSequence {
        packets,
        is_tcp: false,
        fake_count,
    })
}

fn build_udp_decoy_payload(target: UdpTarget, orig_payload: &[u8]) -> Vec<u8> {
    match target {
        UdpTarget::QuicInitial => {
            let fallback_dcid = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
            let dcid: &[u8] = if orig_payload.len() >= 6 {
                let dcid_len = usize::from(orig_payload[5]);
                if dcid_len > 0 && dcid_len <= 20 && 6 + dcid_len <= orig_payload.len() {
                    &orig_payload[6..6 + dcid_len]
                } else {
                    &fallback_dcid
                }
            } else {
                &fallback_dcid
            };
            let body_len = 32usize;
            let mut pkt = Vec::with_capacity(10 + dcid.len() + body_len);
            pkt.push(0xc0); // QUIC Long Header, Fixed Bit=1, Initial (0b00)
            pkt.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
            pkt.push(dcid.len() as u8);
            pkt.extend_from_slice(dcid);
            pkt.push(0x00); // SCID len = 0
            pkt.push(0x00); // Token len = 0
            pkt.push(body_len as u8); // 1-byte QUIC varint (< 64)
            pkt.resize(pkt.len() + body_len, 0x00);
            pkt
        }
        UdpTarget::Stun => {
            let mut pkt = [0u8; 20];
            pkt[0] = 0x00;
            pkt[1] = 0x01; // STUN Binding Request
            pkt[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]); // RFC 5389 magic cookie
            pkt[8..20].copy_from_slice(&[
                0x56, 0x44, 0x50, 0x49, 0xde, 0xc0, 0x79, 0x01, 0x02, 0x03, 0x04, 0x05,
            ]);
            pkt.to_vec()
        }
        UdpTarget::Dtls => {
            let mut pkt = vec![0u8; 32];
            pkt[0] = 0x16; // DTLS Handshake
            pkt[1] = 0xfe;
            pkt[2] = 0xfd; // DTLS 1.2
            pkt[11..13].copy_from_slice(&19u16.to_be_bytes());
            pkt[13] = 0x01; // ClientHello
            pkt
        }
    }
}

fn build_tcp_packet(
    ip_ctx: &IpContext<'_>,
    tcp_hdr: &TcpHeader,
    payload: &[u8],
    ttl_override: Option<u8>,
    id_delta: u16,
    corrupt_checksum: bool,
) -> Option<Vec<u8>> {
    let mut tcp = tcp_hdr.clone();
    match ip_ctx {
        IpContext::V4(base_v4) => {
            let mut v4 = base_v4.clone();
            if let Some(ttl) = ttl_override {
                v4.time_to_live = ttl;
            }
            v4.identification = v4.identification.wrapping_add(id_delta);
            let tcp_total_len = tcp.header_len().checked_add(payload.len())?;
            v4.set_payload_len(tcp_total_len).ok()?;
            v4.header_checksum = v4.calc_header_checksum();

            let valid_cksum = tcp.calc_checksum_ipv4(&v4, payload).ok()?;
            tcp.checksum = if corrupt_checksum {
                corrupt_transport_checksum(valid_cksum)
            } else {
                valid_cksum
            };

            let v4_bytes = v4.to_bytes();
            let tcp_bytes = tcp.to_bytes();
            let mut out = Vec::with_capacity(v4_bytes.len() + tcp_bytes.len() + payload.len());
            out.extend_from_slice(&v4_bytes);
            out.extend_from_slice(&tcp_bytes);
            out.extend_from_slice(payload);
            Some(out)
        }
        IpContext::V6 {
            header: base_v6,
            ext_bytes,
        } => {
            let mut v6 = base_v6.clone();
            if let Some(hl) = ttl_override {
                v6.hop_limit = hl;
            }
            let v6_payload_len = ext_bytes
                .len()
                .checked_add(tcp.header_len())?
                .checked_add(payload.len())?;
            v6.set_payload_length(v6_payload_len).ok()?;

            let valid_cksum = tcp.calc_checksum_ipv6(&v6, payload).ok()?;
            tcp.checksum = if corrupt_checksum {
                corrupt_transport_checksum(valid_cksum)
            } else {
                valid_cksum
            };

            let v6_bytes = v6.to_bytes();
            let tcp_bytes = tcp.to_bytes();
            let mut out = Vec::with_capacity(
                v6_bytes.len() + ext_bytes.len() + tcp_bytes.len() + payload.len(),
            );
            out.extend_from_slice(&v6_bytes);
            out.extend_from_slice(ext_bytes);
            out.extend_from_slice(&tcp_bytes);
            out.extend_from_slice(payload);
            Some(out)
        }
    }
}

fn build_udp_packet(
    ip_ctx: &IpContext<'_>,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    ttl_override: Option<u8>,
    id_delta: u16,
    corrupt_checksum: bool,
) -> Option<Vec<u8>> {
    match ip_ctx {
        IpContext::V4(base_v4) => {
            let mut v4 = base_v4.clone();
            if let Some(ttl) = ttl_override {
                v4.time_to_live = ttl;
            }
            v4.identification = v4.identification.wrapping_add(id_delta);
            let udp_total_len = UdpHeader::LEN.checked_add(payload.len())?;
            v4.set_payload_len(udp_total_len).ok()?;
            v4.header_checksum = v4.calc_header_checksum();

            let mut udp = UdpHeader::with_ipv4_checksum(src_port, dst_port, &v4, payload).ok()?;
            if corrupt_checksum {
                udp.checksum = corrupt_transport_checksum(udp.checksum);
            }

            let v4_bytes = v4.to_bytes();
            let udp_bytes = udp.to_bytes();
            let mut out = Vec::with_capacity(v4_bytes.len() + udp_bytes.len() + payload.len());
            out.extend_from_slice(&v4_bytes);
            out.extend_from_slice(&udp_bytes);
            out.extend_from_slice(payload);
            Some(out)
        }
        IpContext::V6 {
            header: base_v6,
            ext_bytes,
        } => {
            let mut v6 = base_v6.clone();
            if let Some(hl) = ttl_override {
                v6.hop_limit = hl;
            }
            let v6_payload_len = ext_bytes
                .len()
                .checked_add(UdpHeader::LEN)?
                .checked_add(payload.len())?;
            v6.set_payload_length(v6_payload_len).ok()?;

            let mut udp = UdpHeader::with_ipv6_checksum(src_port, dst_port, &v6, payload).ok()?;
            if corrupt_checksum {
                udp.checksum = corrupt_transport_checksum(udp.checksum);
            }

            let v6_bytes = v6.to_bytes();
            let udp_bytes = udp.to_bytes();
            let mut out = Vec::with_capacity(
                v6_bytes.len() + ext_bytes.len() + udp_bytes.len() + payload.len(),
            );
            out.extend_from_slice(&v6_bytes);
            out.extend_from_slice(ext_bytes);
            out.extend_from_slice(&udp_bytes);
            out.extend_from_slice(payload);
            Some(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    fn rfc1071_sum(mut sum: u32, data: &[u8]) -> u32 {
        let mut chunks = data.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let Some(&last) = chunks.remainder().first() {
            sum += u32::from(u16::from_be_bytes([last, 0]));
        }
        sum
    }

    fn rfc1071_finalize(mut sum: u32) -> u16 {
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn verify_ipv4_checksum(header: &[u8]) -> bool {
        rfc1071_finalize(rfc1071_sum(0, header)) == 0
    }

    fn verify_ipv4_transport_checksum(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        segment: &[u8],
    ) -> bool {
        let mut sum = 0u32;
        sum = rfc1071_sum(sum, &src);
        sum = rfc1071_sum(sum, &dst);
        sum = rfc1071_sum(sum, &[0, proto]);
        sum = rfc1071_sum(sum, &(segment.len() as u16).to_be_bytes());
        sum = rfc1071_sum(sum, segment);
        rfc1071_finalize(sum) == 0
    }

    fn verify_ipv6_transport_checksum(
        src: [u8; 16],
        dst: [u8; 16],
        proto: u8,
        segment: &[u8],
    ) -> bool {
        let mut sum = 0u32;
        sum = rfc1071_sum(sum, &src);
        sum = rfc1071_sum(sum, &dst);
        sum = rfc1071_sum(sum, &(segment.len() as u32).to_be_bytes());
        sum = rfc1071_sum(sum, &[0, 0, 0, proto]);
        sum = rfc1071_sum(sum, segment);
        rfc1071_finalize(sum) == 0
    }

    fn build_test_ipv4_tcp(
        src: [u8; 4],
        dst: [u8; 4],
        seq: u32,
        psh: bool,
        fin: bool,
        with_options: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut builder = PacketBuilder::ipv4(src, dst, 64)
            .tcp(51234, 443, seq, 65535)
            .ack(0x1122_3344);
        if psh {
            builder = builder.psh();
        }
        if fin {
            builder = builder.fin();
        }
        if with_options {
            // NOP, NOP, Timestamps (12 bytes total TCP options)
            let opts = [
                0x01, 0x01, 0x08, 0x0a, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            ];
            builder = builder.options_raw(&opts).unwrap();
        }
        let mut out = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut out, payload).unwrap();
        out
    }

    fn build_test_ipv6_tcp(
        src: [u8; 16],
        dst: [u8; 16],
        seq: u32,
        psh: bool,
        fin: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut builder = PacketBuilder::ipv6(src, dst, 64)
            .tcp(51235, 443, seq, 65535)
            .ack(0x5566_7788);
        if psh {
            builder = builder.psh();
        }
        if fin {
            builder = builder.fin();
        }
        let mut out = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut out, payload).unwrap();
        out
    }

    fn build_test_ipv4_udp(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let builder = PacketBuilder::ipv4(src, dst, 64).udp(src_port, dst_port);
        let mut out = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut out, payload).unwrap();
        out
    }

    fn build_test_ipv6_udp(
        src: [u8; 16],
        dst: [u8; 16],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let builder = PacketBuilder::ipv6(src, dst, 64).udp(src_port, dst_port);
        let mut out = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut out, payload).unwrap();
        out
    }

    fn build_quic_v1_initial(dcid: &[u8], body_len: usize) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(12 + dcid.len() + body_len);
        pkt.push(0xc0);
        pkt.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        pkt.push(dcid.len() as u8);
        pkt.extend_from_slice(dcid);
        pkt.push(0x00); // SCID len
        pkt.push(0x00); // Token len
        if body_len < 64 {
            pkt.push(body_len as u8);
        } else {
            let encoded = (body_len as u16) | 0x4000;
            pkt.extend_from_slice(&encoded.to_be_bytes());
        }
        pkt.resize(pkt.len() + body_len, 0xaa);
        pkt
    }

    fn build_client_hello_without_sni() -> Vec<u8> {
        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        ch_body.extend_from_slice(&[0x11; 32]); // Random
        ch_body.push(0); // Session ID len
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // Cipher suites len
        ch_body.extend_from_slice(&[0x13, 0x01]);
        ch_body.push(1); // Compression methods len
        ch_body.push(0); // Null compression
        ch_body.extend_from_slice(&0u16.to_be_bytes()); // Empty extensions

        let mut hs = Vec::with_capacity(4 + ch_body.len());
        hs.push(0x01);
        let hs_len = ch_body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.extend_from_slice(&[
            0x16,
            0x03,
            0x01,
            ((hs.len() >> 8) & 0xff) as u8,
            (hs.len() & 0xff) as u8,
        ]);
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn ipv4_tcp_client_hello_bad_checksum_fake_and_two_segment_split() {
        let src = [10, 0, 0, 2];
        let dst = [162, 159, 135, 232];
        let orig_seq = 0x1000_0000u32;
        let ch = build_synthetic_client_hello("updates.discord.com", 64);
        let raw = build_test_ipv4_tcp(src, dst, orig_seq, true, true, true, &ch);

        let seq = craft_desync_packets(&raw, true, 3, 2, 1)
            .expect("crafting must succeed")
            .expect("ClientHello must produce sequence");
        assert!(seq.is_tcp);
        assert_eq!(seq.fake_count, 1);
        assert_eq!(seq.packets.len(), 3);

        // Verify fake decoy packet: valid IPv4 header checksum, low TTL, corrupted TCP checksum.
        let fake_sliced = SlicedPacket::from_ip(&seq.packets[0]).expect("valid IPv4 fake");
        let Some(NetSlice::Ipv4(fake_v4)) = &fake_sliced.net else {
            panic!("expected IPv4 fake");
        };
        let Some(TransportSlice::Tcp(fake_tcp)) = &fake_sliced.transport else {
            panic!("expected TCP fake");
        };
        assert_eq!(fake_v4.header().ttl(), 3);
        assert_eq!(usize::from(fake_v4.header().total_len()), seq.packets[0].len());
        assert!(verify_ipv4_checksum(fake_v4.header().slice()));
        assert_eq!(
            fake_v4.header().header_checksum(),
            fake_v4.header().to_header().calc_header_checksum()
        );
        let expected_valid_fake_cksum = fake_tcp.calc_checksum_ipv4(src, dst).unwrap();
        assert_ne!(fake_tcp.checksum(), 0);
        assert_ne!(fake_tcp.checksum(), expected_valid_fake_cksum);
        assert_eq!(
            fake_tcp.checksum(),
            corrupt_transport_checksum(expected_valid_fake_cksum)
        );
        assert!(!verify_ipv4_transport_checksum(src, dst, 6, fake_tcp.slice()));
        assert_eq!(fake_tcp.sequence_number(), orig_seq);
        assert!(!fake_tcp.fin());
        let fake_ch = parse_client_hello(fake_tcp.payload()).expect("fake carries valid decoy CH");
        assert_eq!(fake_ch.sni.as_deref(), Some(DECOY_SNI_HOST));

        // Verify real segments 1 and 2: valid IPv4 and TCP checksums, exact seqs, safe flags.
        let s1 = SlicedPacket::from_ip(&seq.packets[1]).expect("valid IPv4 seg1");
        let s2 = SlicedPacket::from_ip(&seq.packets[2]).expect("valid IPv4 seg2");
        let (Some(NetSlice::Ipv4(v4_1)), Some(TransportSlice::Tcp(tcp_1))) =
            (&s1.net, &s1.transport)
        else {
            panic!("expected IPv4+TCP seg1");
        };
        let (Some(NetSlice::Ipv4(v4_2)), Some(TransportSlice::Tcp(tcp_2))) =
            (&s2.net, &s2.transport)
        else {
            panic!("expected IPv4+TCP seg2");
        };

        assert!(verify_ipv4_checksum(v4_1.header().slice()));
        assert!(verify_ipv4_checksum(v4_2.header().slice()));
        assert_eq!(usize::from(v4_1.header().total_len()), seq.packets[1].len());
        assert_eq!(usize::from(v4_2.header().total_len()), seq.packets[2].len());
        assert_eq!(v4_1.header().ttl(), 64);
        assert_eq!(v4_2.header().ttl(), 64);

        assert_eq!(tcp_1.checksum(), tcp_1.calc_checksum_ipv4(src, dst).unwrap());
        assert_eq!(tcp_2.checksum(), tcp_2.calc_checksum_ipv4(src, dst).unwrap());
        assert!(verify_ipv4_transport_checksum(src, dst, 6, tcp_1.slice()));
        assert!(verify_ipv4_transport_checksum(src, dst, 6, tcp_2.slice()));

        assert_eq!(tcp_1.sequence_number(), orig_seq);
        assert_eq!(
            tcp_2.sequence_number(),
            orig_seq.wrapping_add(tcp_1.payload().len() as u32)
        );
        assert!(!tcp_1.psh(), "segment 1 must not set PSH");
        assert!(!tcp_1.fin(), "segment 1 must not set FIN");
        assert!(tcp_2.psh(), "segment 2 preserves original PSH");
        assert!(tcp_2.fin(), "segment 2 preserves original FIN");
        assert_eq!(tcp_1.options().len(), 12);
        assert_eq!(tcp_2.options().len(), 12);

        // Neither segment contains the full plaintext SNI, and concatenation matches original.
        let needle = b"updates.discord.com";
        assert!(!tcp_1.payload().windows(needle.len()).any(|w| w == needle));
        assert!(!tcp_2.payload().windows(needle.len()).any(|w| w == needle));
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(tcp_1.payload());
        reassembled.extend_from_slice(tcp_2.payload());
        assert_eq!(reassembled, ch);

        // Low-TTL-only fake mode keeps valid TCP checksum and low TTL.
        let ttl_only = craft_desync_packets(&raw, false, 4, 2, 1)
            .unwrap()
            .unwrap();
        assert_eq!(ttl_only.fake_count, 1);
        let ttl_fake = SlicedPacket::from_ip(&ttl_only.packets[0]).unwrap();
        let (Some(NetSlice::Ipv4(tf_v4)), Some(TransportSlice::Tcp(tf_tcp))) =
            (&ttl_fake.net, &ttl_fake.transport)
        else {
            panic!("expected IPv4+TCP low-TTL fake");
        };
        assert_eq!(tf_v4.header().ttl(), 4);
        assert!(verify_ipv4_checksum(tf_v4.header().slice()));
        assert!(verify_ipv4_transport_checksum(src, dst, 6, tf_tcp.slice()));

        // Disabling both fake protections emits only the 2 real split segments.
        let no_fake = craft_desync_packets(&raw, false, 0, 2, 2)
            .unwrap()
            .unwrap();
        assert_eq!(no_fake.fake_count, 0);
        assert_eq!(no_fake.packets.len(), 2);
    }

    #[test]
    fn ipv4_tcp_sequence_wraparound_and_no_sni_fallback_split_pos() {
        let src = [192, 168, 1, 10];
        let dst = [1, 1, 1, 1];
        let orig_seq = u32::MAX - 1;
        let ch_no_sni = build_client_hello_without_sni();
        let raw = build_test_ipv4_tcp(src, dst, orig_seq, true, false, false, &ch_no_sni);

        let crafted = craft_desync_packets(&raw, true, 0, 5, 1)
            .unwrap()
            .expect("SNI-less ClientHello must still desync");
        assert_eq!(crafted.fake_count, 1);
        assert_eq!(crafted.packets.len(), 3);

        // Fake with low_ttl_fake=0 retains original TTL=64 and uses corrupted TCP checksum.
        let fake_p = SlicedPacket::from_ip(&crafted.packets[0]).unwrap();
        let Some(NetSlice::Ipv4(fv4)) = &fake_p.net else {
            panic!("expected IPv4 fake");
        };
        assert_eq!(fv4.header().ttl(), 64);

        let s1 = SlicedPacket::from_ip(&crafted.packets[1]).unwrap();
        let s2 = SlicedPacket::from_ip(&crafted.packets[2]).unwrap();
        let Some(TransportSlice::Tcp(t1)) = &s1.transport else {
            panic!("expected TCP seg1");
        };
        let Some(TransportSlice::Tcp(t2)) = &s2.transport else {
            panic!("expected TCP seg2");
        };
        assert_eq!(t1.payload().len(), 5);
        assert_eq!(t1.sequence_number(), orig_seq);
        assert_eq!(t2.sequence_number(), orig_seq.wrapping_add(5));
        assert!(verify_ipv4_transport_checksum(src, dst, 6, t1.slice()));
        assert!(verify_ipv4_transport_checksum(src, dst, 6, t2.slice()));
    }

    #[test]
    fn ipv6_tcp_client_hello_split_and_checksums_including_ext_headers() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        let orig_seq = 0xabcd_ef01u32;
        let ch = build_synthetic_client_hello("gateway.discord.gg", 32);
        let raw = build_test_ipv6_tcp(src, dst, orig_seq, true, false, &ch);

        let crafted = craft_desync_packets(&raw, true, 3, 2, 2)
            .unwrap()
            .expect("IPv6 ClientHello must produce sequence");
        assert!(crafted.is_tcp);
        assert_eq!(crafted.fake_count, 2);
        assert_eq!(crafted.packets.len(), 4);

        for fake in &crafted.packets[..2] {
            let sliced = SlicedPacket::from_ip(fake).expect("valid IPv6 fake");
            let (Some(NetSlice::Ipv6(v6)), Some(TransportSlice::Tcp(tcp))) =
                (&sliced.net, &sliced.transport)
            else {
                panic!("expected IPv6+TCP fake");
            };
            assert_eq!(v6.header().hop_limit(), 3);
            assert_eq!(40 + usize::from(v6.header().payload_length()), fake.len());
            assert_ne!(tcp.checksum(), 0);
            assert!(!verify_ipv6_transport_checksum(src, dst, 6, tcp.slice()));
        }

        let s1 = SlicedPacket::from_ip(&crafted.packets[2]).expect("valid IPv6 seg1");
        let s2 = SlicedPacket::from_ip(&crafted.packets[3]).expect("valid IPv6 seg2");
        let (Some(NetSlice::Ipv6(v6_1)), Some(TransportSlice::Tcp(t1))) =
            (&s1.net, &s1.transport)
        else {
            panic!("expected IPv6+TCP seg1");
        };
        let (Some(NetSlice::Ipv6(v6_2)), Some(TransportSlice::Tcp(t2))) =
            (&s2.net, &s2.transport)
        else {
            panic!("expected IPv6+TCP seg2");
        };

        assert_eq!(v6_1.header().hop_limit(), 64);
        assert_eq!(v6_2.header().hop_limit(), 64);
        assert_eq!(
            40 + usize::from(v6_1.header().payload_length()),
            crafted.packets[2].len()
        );
        assert_eq!(
            40 + usize::from(v6_2.header().payload_length()),
            crafted.packets[3].len()
        );
        assert_eq!(t1.checksum(), t1.calc_checksum_ipv6(src, dst).unwrap());
        assert_eq!(t2.checksum(), t2.calc_checksum_ipv6(src, dst).unwrap());
        assert!(verify_ipv6_transport_checksum(src, dst, 6, t1.slice()));
        assert!(verify_ipv6_transport_checksum(src, dst, 6, t2.slice()));
        assert_eq!(t1.sequence_number(), orig_seq);
        assert_eq!(
            t2.sequence_number(),
            orig_seq.wrapping_add(t1.payload().len() as u32)
        );
        assert!(!t1.psh());
        assert!(!t1.fin());
        assert!(t2.psh());

        let needle = b"gateway.discord.gg";
        assert!(!t1.payload().windows(needle.len()).any(|w| w == needle));
        assert!(!t2.payload().windows(needle.len()).any(|w| w == needle));
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(t1.payload());
        reassembled.extend_from_slice(t2.payload());
        assert_eq!(reassembled, ch);

        // IPv6 with Hop-by-Hop (8 bytes) -> Destination Options (8 bytes) -> TCP ClientHello.
        let tcp_part = &raw[40..];
        let mut ext_hdrs = Vec::new();
        ext_hdrs.extend_from_slice(&[60, 0, 1, 4, 0, 0, 0, 0]); // HopByHop -> DestOpts
        ext_hdrs.extend_from_slice(&[6, 0, 1, 4, 0, 0, 0, 0]); // DestOpts -> TCP
        let mut with_ext = Vec::with_capacity(40 + ext_hdrs.len() + tcp_part.len());
        with_ext.extend_from_slice(&raw[..40]);
        let new_plen = (ext_hdrs.len() + tcp_part.len()) as u16;
        with_ext[4..6].copy_from_slice(&new_plen.to_be_bytes());
        with_ext[6] = 0; // Hop-by-Hop
        with_ext.extend_from_slice(&ext_hdrs);
        with_ext.extend_from_slice(tcp_part);

        let ext_crafted = craft_desync_packets(&with_ext, true, 3, 2, 1)
            .unwrap()
            .expect("IPv6 with HopByHop+DestOpts must craft cleanly");
        assert_eq!(ext_crafted.packets.len(), 3);
        for pkt in &ext_crafted.packets[1..] {
            let parsed = SlicedPacket::from_ip(pkt).expect("valid IPv6+ext segment");
            let (Some(NetSlice::Ipv6(v6)), Some(TransportSlice::Tcp(t))) =
                (&parsed.net, &parsed.transport)
            else {
                panic!("expected IPv6+TCP");
            };
            assert_eq!(v6.extensions().slice(), ext_hdrs.as_slice());
            assert_eq!(40 + usize::from(v6.header().payload_length()), pkt.len());
            assert!(verify_ipv6_transport_checksum(src, dst, 6, t.slice()));
        }
    }

    #[test]
    fn http_get_head_post_host_split() {
        let src = [10, 0, 0, 5];
        let dst = [93, 184, 216, 34];

        for req in [
            b"GET /index.html HTTP/1.1\r\nHost: www.roblox.com\r\nUser-Agent: test\r\n\r\n"
                .as_slice(),
            b"HEAD /status HTTP/1.1\r\nHost: www.roblox.com\r\n\r\n".as_slice(),
            b"POST /api/v1 HTTP/1.1\r\nHost: www.roblox.com\r\nContent-Length: 4\r\n\r\nping"
                .as_slice(),
        ] {
            let orig_seq = 42_000u32;
            let raw = build_test_ipv4_tcp(src, dst, orig_seq, true, false, false, req);
            let crafted = craft_desync_packets(&raw, true, 3, 2, 1)
                .unwrap()
                .expect("HTTP request with Host must desync");

            assert!(crafted.is_tcp);
            assert_eq!(crafted.fake_count, 1);
            assert_eq!(crafted.packets.len(), 3);

            let fake_s = SlicedPacket::from_ip(&crafted.packets[0]).unwrap();
            let (Some(NetSlice::Ipv4(fv4)), Some(TransportSlice::Tcp(ftcp))) =
                (&fake_s.net, &fake_s.transport)
            else {
                panic!("expected IPv4+TCP HTTP fake");
            };
            assert!(verify_ipv4_checksum(fv4.header().slice()));
            assert_eq!(fv4.header().ttl(), 3);
            assert!(!verify_ipv4_transport_checksum(src, dst, 6, ftcp.slice()));
            assert_eq!(ftcp.payload(), DECOY_HTTP_REQUEST);

            let s1 = SlicedPacket::from_ip(&crafted.packets[1]).unwrap();
            let s2 = SlicedPacket::from_ip(&crafted.packets[2]).unwrap();
            let (Some(NetSlice::Ipv4(v4_1)), Some(TransportSlice::Tcp(t1))) =
                (&s1.net, &s1.transport)
            else {
                panic!("expected seg1");
            };
            let (Some(NetSlice::Ipv4(v4_2)), Some(TransportSlice::Tcp(t2))) =
                (&s2.net, &s2.transport)
            else {
                panic!("expected seg2");
            };

            assert!(verify_ipv4_checksum(v4_1.header().slice()));
            assert!(verify_ipv4_checksum(v4_2.header().slice()));
            assert!(verify_ipv4_transport_checksum(src, dst, 6, t1.slice()));
            assert!(verify_ipv4_transport_checksum(src, dst, 6, t2.slice()));
            assert_eq!(t1.sequence_number(), orig_seq);
            assert_eq!(
                t2.sequence_number(),
                orig_seq.wrapping_add(t1.payload().len() as u32)
            );
            assert!(!t1.psh());
            assert!(!t1.fin());

            let needle = b"www.roblox.com";
            assert!(!t1.payload().windows(needle.len()).any(|w| w == needle));
            assert!(!t2.payload().windows(needle.len()).any(|w| w == needle));
            let mut reassembled = Vec::new();
            reassembled.extend_from_slice(t1.payload());
            reassembled.extend_from_slice(t2.payload());
            assert_eq!(reassembled, req);
        }

        // HTTP GET without Host header must not trigger desync.
        let no_host = build_test_ipv4_tcp(
            src,
            dst,
            100,
            true,
            false,
            false,
            b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
        );
        assert_eq!(craft_desync_packets(&no_host, true, 3, 2, 1).unwrap(), None);
    }

    #[test]
    fn udp_quic_initial_stun_and_dtls_fake_burst() {
        let src_v4 = [10, 0, 0, 9];
        let dst_v4 = [1, 1, 1, 1];
        let quic_payload =
            build_quic_v1_initial(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88], 1200);
        let raw_v4 = build_test_ipv4_udp(src_v4, dst_v4, 54321, 443, &quic_payload);

        // Clamp check: 0 -> 1, 2 -> 2, 9 -> 3.
        for (requested, expected_fakes) in [(0u8, 1usize), (2, 2), (9, 3)] {
            let crafted = craft_desync_packets(&raw_v4, true, 3, 2, requested)
                .unwrap()
                .expect("QUIC Initial must trigger UDP fake burst");
            assert!(!crafted.is_tcp);
            assert_eq!(crafted.fake_count, expected_fakes);
            assert_eq!(crafted.packets.len(), expected_fakes + 1);

            for fake in &crafted.packets[..expected_fakes] {
                let parsed = SlicedPacket::from_ip(fake).expect("valid IPv4 UDP fake");
                let (Some(NetSlice::Ipv4(v4)), Some(TransportSlice::Udp(udp))) =
                    (&parsed.net, &parsed.transport)
                else {
                    panic!("expected IPv4+UDP fake");
                };
                assert!(verify_ipv4_checksum(v4.header().slice()));
                assert_eq!(v4.header().ttl(), 3);
                assert_eq!(udp.source_port(), 54321);
                assert_eq!(udp.destination_port(), 443);
                assert_ne!(udp.checksum(), 0);
                assert!(!verify_ipv4_transport_checksum(
                    src_v4,
                    dst_v4,
                    17,
                    udp.slice()
                ));
                assert!(is_quic_long_header_initial(udp.payload()));
            }

            // Final packet must be the original real UDP packet unchanged.
            assert_eq!(crafted.packets.last().unwrap(), &raw_v4);
        }

        // Valid UDP checksum mode (`bad_checksum_fake = false`) with IPv6 QUIC Initial.
        let src_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let dst_v6 = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        let raw_v6 = build_test_ipv6_udp(src_v6, dst_v6, 54322, 443, &quic_payload);
        let v6_crafted = craft_desync_packets(&raw_v6, false, 4, 2, 2)
            .unwrap()
            .expect("IPv6 QUIC Initial must trigger UDP fake burst");
        assert!(!v6_crafted.is_tcp);
        assert_eq!(v6_crafted.fake_count, 2);
        assert_eq!(v6_crafted.packets.len(), 3);
        for fake in &v6_crafted.packets[..2] {
            let parsed = SlicedPacket::from_ip(fake).expect("valid IPv6 UDP fake");
            let (Some(NetSlice::Ipv6(v6)), Some(TransportSlice::Udp(udp))) =
                (&parsed.net, &parsed.transport)
            else {
                panic!("expected IPv6+UDP fake");
            };
            assert_eq!(v6.header().hop_limit(), 4);
            assert_eq!(40 + usize::from(v6.header().payload_length()), fake.len());
            assert_ne!(udp.checksum(), 0);
            assert!(verify_ipv6_transport_checksum(
                src_v6,
                dst_v6,
                17,
                udp.slice()
            ));
        }
        assert_eq!(v6_crafted.packets.last().unwrap(), &raw_v6);

        // STUN Binding Request triggers UDP burst.
        let mut stun = [0u8; 20];
        stun[0..2].copy_from_slice(&[0x00, 0x01]);
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        let stun_pkt = build_test_ipv4_udp(src_v4, dst_v4, 50000, 3478, &stun);
        let stun_res = craft_desync_packets(&stun_pkt, false, 3, 2, 2)
            .unwrap()
            .expect("STUN must trigger UDP burst");
        assert!(!stun_res.is_tcp);
        assert_eq!(stun_res.fake_count, 2);
        assert_eq!(stun_res.packets.last().unwrap(), &stun_pkt);

        // DTLS 1.2 Handshake triggers UDP burst.
        let mut dtls = vec![0u8; 40];
        dtls[0] = 0x16;
        dtls[1] = 0xfe;
        dtls[2] = 0xfd;
        dtls[11..13].copy_from_slice(&27u16.to_be_bytes());
        dtls[13] = 0x01;
        let dtls_pkt = build_test_ipv4_udp(src_v4, dst_v4, 50001, 50002, &dtls);
        let dtls_res = craft_desync_packets(&dtls_pkt, true, 3, 2, 1)
            .unwrap()
            .expect("DTLS handshake must trigger UDP burst");
        assert!(!dtls_res.is_tcp);
        assert_eq!(dtls_res.fake_count, 1);
        assert_eq!(dtls_res.packets.last().unwrap(), &dtls_pkt);

        // Plain DNS / QUIC 1-RTT short header must be ignored.
        let dns_payload = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let dns_pkt = build_test_ipv4_udp(src_v4, dst_v4, 53000, 53, &dns_payload);
        assert_eq!(craft_desync_packets(&dns_pkt, true, 3, 2, 2).unwrap(), None);
        let quic_1rtt = build_test_ipv4_udp(src_v4, dst_v4, 53001, 443, &[0x40; 64]);
        assert_eq!(
            craft_desync_packets(&quic_1rtt, true, 3, 2, 2).unwrap(),
            None
        );
    }

    #[test]
    fn mss_segmented_post_quantum_client_hello_is_detected_and_split() {
        let src = [10, 0, 0, 7];
        let dst = [104, 16, 132, 229];
        let full_ch = build_synthetic_client_hello("cdn.discordapp.com", 1600);
        // Simulate first 1400-byte MSS TCP segment of a ~1700-byte PQ ClientHello.
        let first_mss = &full_ch[..1400];
        let raw = build_test_ipv4_tcp(src, dst, 9001, false, false, false, first_mss);

        let crafted = craft_desync_packets(&raw, true, 3, 2, 1)
            .unwrap()
            .expect("MSS-segmented PQ ClientHello must be detected");
        assert!(crafted.is_tcp);
        assert_eq!(crafted.fake_count, 1);
        assert_eq!(crafted.packets.len(), 3);

        let s1 = SlicedPacket::from_ip(&crafted.packets[1]).unwrap();
        let s2 = SlicedPacket::from_ip(&crafted.packets[2]).unwrap();
        let Some(TransportSlice::Tcp(t1)) = &s1.transport else {
            panic!("expected TCP seg1");
        };
        let Some(TransportSlice::Tcp(t2)) = &s2.transport else {
            panic!("expected TCP seg2");
        };
        let needle = b"cdn.discordapp.com";
        assert!(!t1.payload().windows(needle.len()).any(|w| w == needle));
        assert!(!t2.payload().windows(needle.len()).any(|w| w == needle));
        assert!(verify_ipv4_transport_checksum(src, dst, 6, t1.slice()));
        assert!(verify_ipv4_transport_checksum(src, dst, 6, t2.slice()));
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(t1.payload());
        reassembled.extend_from_slice(t2.payload());
        assert_eq!(reassembled, first_mss);
    }

    #[test]
    fn malformed_truncated_and_non_target_packets_never_panic() {
        // Empty, undersized, and unknown IP versions.
        for bad in [
            [].as_slice(),
            &[0x00],
            &[0x45],
            &[0x60],
            &[0x55; 64],
            &[0x45; 19],
            &[0x60; 39],
        ] {
            assert_eq!(craft_desync_packets(bad, true, 3, 2, 2).unwrap(), None);
        }

        // IPv4 with IHL < 5, IHL > slice len, total_len < IHL, total_len > slice len.
        let mut bad_ihl = [0u8; 40];
        bad_ihl[0] = 0x44;
        bad_ihl[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(craft_desync_packets(&bad_ihl, true, 3, 2, 2).unwrap(), None);

        let mut ihl_overrun = [0u8; 24];
        ihl_overrun[0] = 0x4f; // IHL=15 (60 bytes) > 24
        ihl_overrun[2..4].copy_from_slice(&60u16.to_be_bytes());
        assert_eq!(
            craft_desync_packets(&ihl_overrun, true, 3, 2, 2).unwrap(),
            None
        );

        let mut bad_total = [0u8; 40];
        bad_total[0] = 0x45;
        bad_total[2..4].copy_from_slice(&12u16.to_be_bytes());
        assert_eq!(
            craft_desync_packets(&bad_total, true, 3, 2, 2).unwrap(),
            None
        );

        let mut trunc_total = [0u8; 40];
        trunc_total[0] = 0x45;
        trunc_total[2..4].copy_from_slice(&200u16.to_be_bytes());
        assert_eq!(
            craft_desync_packets(&trunc_total, true, 3, 2, 2).unwrap(),
            None
        );

        // Fragmented IPv4 packet carrying ClientHello must return None.
        let ch = build_synthetic_client_hello("example.org", 0);
        let mut frag_v4 =
            build_test_ipv4_tcp([10, 0, 0, 1], [1, 1, 1, 1], 1, true, false, false, &ch);
        frag_v4[6] |= 0x20; // MF=1
        assert_eq!(craft_desync_packets(&frag_v4, true, 3, 2, 2).unwrap(), None);

        // IPv6 jumbogram (payload_length == 0) and truncated IPv6 extension header.
        let mut jumbo_v6 = [0u8; 60];
        jumbo_v6[0] = 0x60;
        jumbo_v6[6] = 6;
        assert_eq!(
            craft_desync_packets(&jumbo_v6, true, 3, 2, 2).unwrap(),
            None
        );

        let mut bad_ext_v6 = [0u8; 44];
        bad_ext_v6[0] = 0x60;
        bad_ext_v6[4..6].copy_from_slice(&4u16.to_be_bytes());
        bad_ext_v6[6] = 0; // Hop-by-Hop requires >= 8 bytes
        assert_eq!(
            craft_desync_packets(&bad_ext_v6, true, 3, 2, 2).unwrap(),
            None
        );

        // Exceeding MAX_IPV6_EXT_HEADERS (9 chained Destination Options headers) returns None.
        let mut deep_v6 = Vec::new();
        deep_v6.extend_from_slice(&[0x60, 0, 0, 0]);
        let plen = (9 * 8 + 20) as u16;
        deep_v6.extend_from_slice(&plen.to_be_bytes());
        deep_v6.push(60); // DestOpts
        deep_v6.push(64);
        deep_v6.extend_from_slice(&[0u8; 32]);
        for i in 0..9 {
            let next = if i == 8 { 6 } else { 60 };
            deep_v6.extend_from_slice(&[next, 0, 1, 4, 0, 0, 0, 0]);
        }
        deep_v6.extend_from_slice(&[0u8; 20]);
        deep_v6[40 + 9 * 8 + 12] = 0x50;
        assert_eq!(craft_desync_packets(&deep_v6, true, 3, 2, 2).unwrap(), None);

        // TCP SYN packet and non-ClientHello TCP payload (TLS ApplicationData 0x17, ServerHello).
        let syn_builder = PacketBuilder::ipv4([10, 0, 0, 1], [1, 1, 1, 1], 64)
            .tcp(50000, 443, 1, 65535)
            .syn();
        let mut syn_pkt = Vec::new();
        syn_builder.write(&mut syn_pkt, &ch).unwrap();
        assert_eq!(craft_desync_packets(&syn_pkt, true, 3, 2, 2).unwrap(), None);

        let app_data = build_test_ipv4_tcp(
            [10, 0, 0, 1],
            [1, 1, 1, 1],
            1,
            true,
            false,
            false,
            &[
                0x17, 0x03, 0x03, 0x00, 0x10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            ],
        );
        assert_eq!(
            craft_desync_packets(&app_data, true, 3, 2, 2).unwrap(),
            None
        );

        let tiny_tls = build_test_ipv4_tcp(
            [10, 0, 0, 1],
            [1, 1, 1, 1],
            1,
            true,
            false,
            false,
            &[0x16, 0x03, 0x01, 0x00, 0x40, 0x01],
        );
        assert_eq!(
            craft_desync_packets(&tiny_tls, true, 3, 2, 2).unwrap(),
            None
        );

        // UDP header with length == 0 or overrun length must return None.
        let quic = build_quic_v1_initial(&[1, 2, 3, 4, 5, 6, 7, 8], 32);
        let mut zero_udp_len = build_test_ipv4_udp([10, 0, 0, 1], [1, 1, 1, 1], 50000, 443, &quic);
        zero_udp_len[24] = 0;
        zero_udp_len[25] = 0;
        assert_eq!(
            craft_desync_packets(&zero_udp_len, true, 3, 2, 2).unwrap(),
            None
        );

        let mut overrun_udp = build_test_ipv4_udp([10, 0, 0, 1], [1, 1, 1, 1], 50000, 443, &quic);
        overrun_udp[24..26].copy_from_slice(&9999u16.to_be_bytes());
        assert_eq!(
            craft_desync_packets(&overrun_udp, true, 3, 2, 2).unwrap(),
            None
        );

        // Corrupt checksum helper never returns 0x0000 and never equals input.
        for v in [0x0000u16, 0x0001, 0x1234, 0x5555, 0xaaaa, 0xfffe, 0xffff] {
            let bad = corrupt_transport_checksum(v);
            assert_ne!(bad, 0);
            assert_ne!(bad, v);
        }
    }
}
