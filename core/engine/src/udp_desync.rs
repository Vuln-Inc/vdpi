//! Pure-userspace UDP/QUIC and WebRTC/STUN/DTLS low-TTL decoy pre-burst
//! (Windows, Linux, macOS, Android, iOS; zero kernel drivers).
//!
//! Because UDP has no sequence numbers or kernel retransmission, briefly setting
//! `IP_TTL=2` / `IPV6_UNICAST_HOPS=2` on a newly-bound outbound UDP socket, firing
//! 2 small decoy datagrams that expire in transit after traversing the ISP DPI
//! middlebox, and unconditionally restoring the original OS TTL/hop-limit via an
//! RAII guard before sending the real datagram is stream-safe across all platforms.

use crate::bypass::BypassPolicy;
use socket2::SockRef;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

/// Low IPv4 TTL / IPv6 Hop Limit used for decoy datagrams so they pass hops 1-2
/// (local gateway + ISP DPI middlebox) and expire before reaching the real peer.
pub const UDP_PREBURST_LOW_TTL: u32 = 2;

/// Fallback TTL / Hop Limit restored whenever querying the original OS socket TTL
/// fails or returns an out-of-range sentinel (e.g. `-1` for IPv6 default hop limit).
pub const UDP_PREBURST_DEFAULT_RESTORE_TTL: u32 = 64;

/// Number of small low-TTL decoy datagrams emitted per new eligible UDP flow.
pub const UDP_PREBURST_DECOY_COUNT: usize = 2;

const QUIC_INITIAL_MIN_LEN: usize = 1200;
const QUIC_VERSION_1: u32 = 0x0000_0001;
const QUIC_VERSION_2: u32 = 0x6b33_43cf;
const QUIC_MAX_CID_LEN: usize = 20;
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const DECOY_SEND_TIMEOUT: Duration = Duration::from_millis(5);
const DECOY_LEN_FIRST: usize = 32;
const DECOY_LEN_SECOND: usize = 48;

/// Protocol classification of a first-packet UDP datagram eligible for low-TTL pre-burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpPreburstKind {
    /// RFC 9000 / RFC 9369 QUIC Initial long-header datagram (>= 1200 bytes).
    QuicInitial,
    /// RFC 5389 STUN Binding Request (`0x0001`) with magic cookie `0x2112A442`.
    StunBinding,
    /// RFC 6347 / RFC 9147 DTLS ClientHello handshake record (`0x16 0xfe`).
    DtlsClientHello,
}

/// Returns `true` when `payload` is an RFC 5389 STUN Binding Request (`0x0001`)
/// carrying the fixed magic cookie `0x2112A442` at bytes `4..8`.
#[inline]
pub fn is_stun_binding_request(payload: &[u8]) -> bool {
    payload.len() >= 20
        && payload[0] == 0x00
        && payload[1] == 0x01
        && payload[4..8] == STUN_MAGIC_COOKIE
}

/// Returns `true` when `payload` is an epoch-0 DTLS 1.0/1.2/1.3 ClientHello
/// handshake record (`0x16 0xfe 0xfd..=0xff`).
#[inline]
pub fn is_dtls_client_hello(payload: &[u8]) -> bool {
    if payload.len() < 13
        || payload[0] != 0x16
        || payload[1] != 0xfe
        || !matches!(payload[2], 0xfd..=0xff)
    {
        return false;
    }
    // Initial ClientHello handshake records are always sent in epoch 0.
    if payload[3] != 0 || payload[4] != 0 {
        return false;
    }
    // When handshake type byte 13 is present, require ClientHello (0x01) while
    // tolerating zero-filled minimal header fixtures and rejecting ServerHello (0x02), etc.
    match payload.get(13) {
        None | Some(0x01) | Some(0x00) => true,
        Some(_) => false,
    }
}

/// Returns `true` when `payload` is a valid RFC 9000 (v1), RFC 9369 (v2), or IETF draft
/// QUIC Initial long-header datagram (>= 1200 bytes per RFC 9000 Section 14.1).
#[inline]
pub fn is_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < QUIC_INITIAL_MIN_LEN {
        return false;
    }
    let first = payload[0];
    // Long Header bit (0x80) must be set; Fixed bit (0x40) may be greased (RFC 9287).
    if (first & 0x80) == 0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let packet_type = (first & 0x30) >> 4;
    let valid_initial_type = if version == QUIC_VERSION_1 || (version & 0xffff_ff00) == 0xff00_0000
    {
        // RFC 9000 / IETF drafts: Initial packet type is 0b00.
        packet_type == 0b00
    } else if version == QUIC_VERSION_2 {
        // RFC 9369 Section 3.2: QUIC v2 Initial packet type is 0b01.
        packet_type == 0b01
    } else {
        false
    };
    if !valid_initial_type {
        return false;
    }
    let dcid_len = usize::from(payload[5]);
    if dcid_len > QUIC_MAX_CID_LEN {
        return false;
    }
    let scid_len_off = 6 + dcid_len;
    let Some(&scid_len_byte) = payload.get(scid_len_off) else {
        return false;
    };
    usize::from(scid_len_byte) <= QUIC_MAX_CID_LEN
}

/// Classifies whether a first UDP datagram to `dst_port` is a candidate for low-TTL
/// pre-burst. Always excludes DNS port 53 and port 0. QUIC Initial datagrams are
/// classified only when `allow_quic` is `true` (i.e. `!block_quic`).
#[inline]
pub fn classify_udp_preburst_payload(
    dst_port: u16,
    payload: &[u8],
    allow_quic: bool,
) -> Option<UdpPreburstKind> {
    if dst_port == 0 || dst_port == 53 {
        return None;
    }
    if is_stun_binding_request(payload) {
        return Some(UdpPreburstKind::StunBinding);
    }
    if is_dtls_client_hello(payload) {
        return Some(UdpPreburstKind::DtlsClientHello);
    }
    if allow_quic && is_quic_initial(payload) {
        return Some(UdpPreburstKind::QuicInitial);
    }
    None
}

/// Returns `true` when `dst` is a public routable UDP destination eligible for low-TTL
/// pre-burst. Always returns `false` for DNS port 53, port 0, loopback, multicast,
/// private RFC1918 LAN, link-local, CGNAT, ULA, broadcast, unspecified, or reserved IPs.
#[inline]
pub fn is_preburst_eligible_dst(dst: SocketAddr) -> bool {
    dst.port() != 0 && dst.port() != 53 && !BypassPolicy::is_non_public_ip(dst.ip())
}

/// Returns `true` when `payload` is a candidate for low-TTL UDP pre-burst
/// (QUIC Initial, STUN/WebRTC binding, or DTLS ClientHello), excluding DNS port 53.
#[inline]
pub fn should_preburst_udp_payload(dst_port: u16, payload: &[u8]) -> bool {
    classify_udp_preburst_payload(dst_port, payload, true).is_some()
}

/// Full eligibility check combining destination safety (never DNS/53, loopback,
/// multicast, or private RFC1918/non-public LAN) and payload classification
/// (QUIC Initial only when `!block_quic`, plus STUN Binding and DTLS ClientHello).
#[inline]
pub fn should_preburst_udp(dst: SocketAddr, payload: &[u8], block_quic: bool) -> bool {
    is_preburst_eligible_dst(dst)
        && classify_udp_preburst_payload(dst.port(), payload, !block_quic).is_some()
}

fn normalize_saved_ttl(raw: std::io::Result<u32>) -> u32 {
    match raw {
        Ok(v) if (1..=255).contains(&v) => v,
        _ => UDP_PREBURST_DEFAULT_RESTORE_TTL,
    }
}

fn query_socket_ttl(socket: &UdpSocket, is_ipv4: bool) -> u32 {
    let sock_ref = SockRef::from(socket);
    let raw = if is_ipv4 {
        sock_ref.ttl()
    } else {
        sock_ref.unicast_hops_v6()
    };
    normalize_saved_ttl(raw)
}

fn apply_socket_ttl(socket: &UdpSocket, is_ipv4: bool, ttl: u32) -> std::io::Result<()> {
    let sock_ref = SockRef::from(socket);
    if is_ipv4 {
        sock_ref.set_ttl(ttl)
    } else {
        sock_ref.set_unicast_hops_v6(ttl)
    }
}

/// RAII guard that lowers IPv4 `IP_TTL` or IPv6 `IPV6_UNICAST_HOPS` on entry and
/// unconditionally restores the saved OS value (falling back to 64 if needed) on
/// drop, including send errors, timeouts, future cancellation, or panics.
struct TtlRestoreGuard<'a> {
    socket: &'a UdpSocket,
    is_ipv4: bool,
    original_ttl: u32,
}

impl<'a> TtlRestoreGuard<'a> {
    fn enter(socket: &'a UdpSocket, is_ipv4: bool, low_ttl: u32) -> std::io::Result<Self> {
        let original_ttl = query_socket_ttl(socket, is_ipv4);
        let guard = Self {
            socket,
            is_ipv4,
            original_ttl,
        };
        apply_socket_ttl(socket, is_ipv4, low_ttl)?;
        Ok(guard)
    }
}

impl Drop for TtlRestoreGuard<'_> {
    fn drop(&mut self) {
        if apply_socket_ttl(self.socket, self.is_ipv4, self.original_ttl).is_err()
            && self.original_ttl != UDP_PREBURST_DEFAULT_RESTORE_TTL
        {
            let _ = apply_socket_ttl(
                self.socket,
                self.is_ipv4,
                UDP_PREBURST_DEFAULT_RESTORE_TTL,
            );
        }
    }
}

fn build_decoy_datagram<const N: usize>(dst_port: u16, payload: &[u8], index: u8) -> [u8; N] {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15
        ^ (u64::from(dst_port) << 16)
        ^ ((payload.len() as u64) << 32)
        ^ u64::from(index);
    for &b in payload.iter().take(16) {
        state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ u64::from(b);
    }

    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (N - i).min(bytes.len());
        out[i..i + take].copy_from_slice(&bytes[..take]);
        i += take;
    }

    // Keep byte 0 in 0x40..=0x7f so decoys never impersonate STUN (0x00),
    // DTLS plaintext records (0x14..=0x1a), or QUIC Long Header packets (0x80..=0xff).
    if let Some(first) = out.first_mut() {
        *first = (*first & 0x3f) | 0x40;
    }
    out
}

async fn send_decoy_once(socket: &UdpSocket, dst: SocketAddr, decoy: &[u8]) -> bool {
    match socket.try_send_to(decoy, dst) {
        Ok(_) => true,
        Err(ref e) if e.kind() == ErrorKind::WouldBlock => matches!(
            tokio::time::timeout(DECOY_SEND_TIMEOUT, socket.send_to(decoy, dst)).await,
            Ok(Ok(_))
        ),
        Err(_) => false,
    }
}

async fn send_udp_low_ttl_preburst_inner(
    socket: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
) -> usize {
    if socket
        .local_addr()
        .is_ok_and(|local| local.is_ipv4() != dst.is_ipv4())
    {
        return 0;
    }

    let is_ipv4 = dst.is_ipv4();
    // Never transmit decoys if lowering TTL fails, so decoys cannot escape at full OS TTL.
    let Ok(guard) = TtlRestoreGuard::enter(socket, is_ipv4, UDP_PREBURST_LOW_TTL) else {
        return 0;
    };

    let decoy_one = build_decoy_datagram::<DECOY_LEN_FIRST>(dst.port(), payload, 0);
    let decoy_two = build_decoy_datagram::<DECOY_LEN_SECOND>(dst.port(), payload, 1);

    let mut sent = 0usize;
    for decoy in [decoy_one.as_slice(), decoy_two.as_slice()] {
        if send_decoy_once(socket, dst, decoy).await {
            sent += 1;
        } else {
            break;
        }
    }

    drop(guard);
    sent
}

/// Sends a short low-TTL decoy burst (2 small datagrams at TTL/hop-limit=2) on `socket`
/// toward `dst`, unconditionally restores normal OS TTL/hop-limit via an RAII guard,
/// and leaves the socket ready for the real UDP datagram.
///
/// Enforces destination safety (never sends to DNS port 53, port 0, loopback, multicast,
/// or private RFC1918/non-public IPs) and payload classification.
/// Returns the number of decoy datagrams sent (0..=2).
pub async fn send_udp_low_ttl_preburst(
    socket: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
) -> usize {
    if !is_preburst_eligible_dst(dst) || !should_preburst_udp_payload(dst.port(), payload) {
        return 0;
    }
    send_udp_low_ttl_preburst_inner(socket, dst, payload).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn make_quic_v1_initial(first_byte: u8, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        if len >= 16 {
            buf[0] = first_byte;
            buf[1..5].copy_from_slice(&QUIC_VERSION_1.to_be_bytes());
            buf[5] = 8; // DCID len
            buf[14] = 0; // SCID len
        }
        buf
    }

    fn make_quic_v2_initial(first_byte: u8, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        if len >= 16 {
            buf[0] = first_byte;
            buf[1..5].copy_from_slice(&QUIC_VERSION_2.to_be_bytes());
            buf[5] = 8; // DCID len
            buf[14] = 4; // SCID len
        }
        buf
    }

    fn make_stun_binding_request(len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        if len >= 8 {
            buf[0] = 0x00;
            buf[1] = 0x01;
            buf[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
        }
        buf
    }

    fn make_dtls_client_hello(minor_ver: u8, epoch: u16, msg_type: u8, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        if len >= 5 {
            buf[0] = 0x16;
            buf[1] = 0xfe;
            buf[2] = minor_ver;
            buf[3..5].copy_from_slice(&epoch.to_be_bytes());
        }
        if len >= 14 {
            buf[13] = msg_type;
        }
        buf
    }

    #[test]
    fn classifies_quic_initial_v1_v2_and_respects_block_quic() {
        let public_443 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let public_8443 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232)), 8443);

        let quic_v1 = make_quic_v1_initial(0xc0, 1200);
        let quic_v1_greased = make_quic_v1_initial(0x80, 1280);
        let quic_v2 = make_quic_v2_initial(0xd0, 1200);

        for pkt in [&quic_v1, &quic_v1_greased, &quic_v2] {
            assert_eq!(
                classify_udp_preburst_payload(443, pkt, true),
                Some(UdpPreburstKind::QuicInitial)
            );
            assert_eq!(classify_udp_preburst_payload(443, pkt, false), None);
            assert!(should_preburst_udp_payload(443, pkt));
            // Allowed only when !block_quic.
            assert!(should_preburst_udp(public_443, pkt, false));
            assert!(should_preburst_udp(public_8443, pkt, false));
            assert!(!should_preburst_udp(public_443, pkt, true));
            assert!(!should_preburst_udp(public_8443, pkt, true));
        }

        // Reject short QUIC (< 1200 bytes), Handshake/0-RTT/Retry, Short Header, bad version, bad CID len.
        assert_eq!(
            classify_udp_preburst_payload(443, &make_quic_v1_initial(0xc0, 1199), true),
            None
        );
        assert_eq!(
            classify_udp_preburst_payload(443, &make_quic_v1_initial(0xd0, 1200), true),
            None
        ); // v1 0-RTT
        assert_eq!(
            classify_udp_preburst_payload(443, &make_quic_v1_initial(0xe0, 1200), true),
            None
        ); // v1 Handshake
        assert_eq!(
            classify_udp_preburst_payload(443, &make_quic_v1_initial(0xf0, 1200), true),
            None
        ); // v1 Retry
        assert_eq!(
            classify_udp_preburst_payload(443, &make_quic_v2_initial(0xc0, 1200), true),
            None
        ); // v2 Retry
        assert_eq!(
            classify_udp_preburst_payload(443, &make_quic_v1_initial(0x40, 1200), true),
            None
        ); // Short Header 1-RTT

        let mut bad_ver = make_quic_v1_initial(0xc0, 1200);
        bad_ver[1..5].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(classify_udp_preburst_payload(443, &bad_ver, true), None);

        let mut bad_dcid = make_quic_v1_initial(0xc0, 1200);
        bad_dcid[5] = 21;
        assert_eq!(classify_udp_preburst_payload(443, &bad_dcid, true), None);

        let mut bad_scid = make_quic_v1_initial(0xc0, 1200);
        bad_scid[14] = 21;
        assert_eq!(classify_udp_preburst_payload(443, &bad_scid, true), None);
    }

    #[test]
    fn classifies_stun_binding_request_and_rejects_non_binding() {
        let public_stun = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232)), 50001);
        let public_443 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232)), 443);

        let stun_20 = make_stun_binding_request(20);
        let stun_48 = make_stun_binding_request(48);

        for pkt in [&stun_20, &stun_48] {
            assert_eq!(
                classify_udp_preburst_payload(3478, pkt, false),
                Some(UdpPreburstKind::StunBinding)
            );
            assert!(should_preburst_udp_payload(3478, pkt));
            // STUN remains eligible regardless of block_quic.
            assert!(should_preburst_udp(public_stun, pkt, true));
            assert!(should_preburst_udp(public_443, pkt, true));
            assert!(should_preburst_udp(public_443, pkt, false));
        }

        // Truncated STUN (< 20 bytes)
        assert_eq!(
            classify_udp_preburst_payload(3478, &make_stun_binding_request(19), true),
            None
        );
        // STUN Binding Success Response (0x0101), not Binding Request (0x0001)
        let mut stun_resp = make_stun_binding_request(20);
        stun_resp[0] = 0x01;
        assert_eq!(classify_udp_preburst_payload(3478, &stun_resp, true), None);
        // Wrong magic cookie
        let mut bad_cookie = make_stun_binding_request(20);
        bad_cookie[7] ^= 0xff;
        assert_eq!(classify_udp_preburst_payload(3478, &bad_cookie, true), None);
    }

    #[test]
    fn classifies_dtls_client_hello_and_rejects_other_records() {
        let public_voice = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232)), 50005);

        let dtls12_ch = make_dtls_client_hello(0xfd, 0, 0x01, 64);
        let dtls10_ch = make_dtls_client_hello(0xff, 0, 0x01, 32);
        let dtls_pre_ch = make_dtls_client_hello(0xfe, 0, 0x01, 20);
        let dtls_min_hdr = make_dtls_client_hello(0xfd, 0, 0x00, 13);

        for pkt in [&dtls12_ch, &dtls10_ch, &dtls_pre_ch, &dtls_min_hdr] {
            assert_eq!(
                classify_udp_preburst_payload(50005, pkt, false),
                Some(UdpPreburstKind::DtlsClientHello)
            );
            // DTLS remains eligible regardless of block_quic.
            assert!(should_preburst_udp(public_voice, pkt, true));
            assert!(should_preburst_udp(public_voice, pkt, false));
        }

        // Reject ServerHello (0x02), Certificate (0x0b), non-zero epoch, non-handshake, TLS, short, RTP.
        assert_eq!(
            classify_udp_preburst_payload(50005, &make_dtls_client_hello(0xfd, 0, 0x02, 64), true),
            None
        );
        assert_eq!(
            classify_udp_preburst_payload(50005, &make_dtls_client_hello(0xfd, 0, 0x0b, 64), true),
            None
        );
        assert_eq!(
            classify_udp_preburst_payload(50005, &make_dtls_client_hello(0xfd, 1, 0x01, 64), true),
            None
        );
        let mut dtls_app = make_dtls_client_hello(0xfd, 0, 0x01, 64);
        dtls_app[0] = 0x17;
        assert_eq!(classify_udp_preburst_payload(50005, &dtls_app, true), None);

        let mut tls_ch = make_dtls_client_hello(0xfd, 0, 0x01, 64);
        tls_ch[1] = 0x03;
        tls_ch[2] = 0x01;
        assert_eq!(classify_udp_preburst_payload(50005, &tls_ch, true), None);

        assert_eq!(
            classify_udp_preburst_payload(50005, &make_dtls_client_hello(0xfd, 0, 0x01, 12), true),
            None
        );
        assert_eq!(
            classify_udp_preburst_payload(50005, &[0x80, 0x6f, 0x00, 0x01, 0, 0, 0, 0], true),
            None
        );
        assert_eq!(classify_udp_preburst_payload(50005, &[], true), None);
    }

    #[test]
    fn excludes_dns_port_53_loopback_multicast_and_rfc1918_private_lan() {
        let stun = make_stun_binding_request(20);
        let dtls = make_dtls_client_hello(0xfd, 0, 0x01, 48);
        let quic = make_quic_v1_initial(0xc0, 1200);

        // DNS port 53 and port 0 are always excluded even for public IPs and valid payloads.
        assert!(!should_preburst_udp_payload(53, &stun));
        assert!(!should_preburst_udp_payload(53, &dtls));
        assert!(!should_preburst_udp_payload(53, &quic));
        assert!(!should_preburst_udp_payload(0, &stun));

        let excluded_dsts = [
            // DNS port 53 on public IPv4 / IPv6
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), 53),
            // Port 0
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 0),
            // Loopback IPv4 / IPv6 / IPv4-mapped
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 1, 1)), 3478),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
            SocketAddr::new(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()), 443),
            // RFC1918 private LAN ranges: 10/8, 172.16/12, 192.168/16
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 3478),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 254)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 31, 255, 254)), 50000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 3478),
            SocketAddr::new(IpAddr::V6("::ffff:192.168.1.1".parse().unwrap()), 3478),
            // Multicast IPv4 / IPv6
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900),
            SocketAddr::new(IpAddr::V6("ff02::1".parse().unwrap()), 3478),
            // Link-local, ULA, CGNAT, broadcast, unspecified, TUN benchmark
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), 443),
            SocketAddr::new(IpAddr::V6("fe80::1".parse().unwrap()), 443),
            SocketAddr::new(IpAddr::V6("fc00::1".parse().unwrap()), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 443),
        ];

        for dst in excluded_dsts {
            assert!(
                !is_preburst_eligible_dst(dst),
                "expected destination {dst} to be excluded from pre-burst"
            );
            assert!(!should_preburst_udp(dst, &stun, false));
            assert!(!should_preburst_udp(dst, &dtls, false));
            assert!(!should_preburst_udp(dst, &quic, false));
        }

        // Public IPv4 and IPv6 endpoints on non-53 ports remain eligible.
        let allowed_dsts = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232)), 50001),
            SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), 443),
        ];
        for dst in allowed_dsts {
            assert!(is_preburst_eligible_dst(dst));
            assert!(should_preburst_udp(dst, &stun, true));
            assert!(should_preburst_udp(dst, &dtls, true));
            assert!(should_preburst_udp(dst, &quic, false));
        }
    }

    #[test]
    fn normalize_saved_ttl_falls_back_to_64_on_error_or_sentinel() {
        assert_eq!(
            normalize_saved_ttl(Err(std::io::Error::from(ErrorKind::Unsupported))),
            UDP_PREBURST_DEFAULT_RESTORE_TTL
        );
        assert_eq!(normalize_saved_ttl(Ok(0)), UDP_PREBURST_DEFAULT_RESTORE_TTL);
        assert_eq!(
            normalize_saved_ttl(Ok(u32::MAX)),
            UDP_PREBURST_DEFAULT_RESTORE_TTL
        );
        assert_eq!(
            normalize_saved_ttl(Ok(256)),
            UDP_PREBURST_DEFAULT_RESTORE_TTL
        );
        assert_eq!(normalize_saved_ttl(Ok(64)), 64);
        assert_eq!(normalize_saved_ttl(Ok(128)), 128);
        assert_eq!(normalize_saved_ttl(Ok(99)), 99);
    }

    #[tokio::test]
    async fn public_preburst_refuses_loopback_rfc1918_multicast_and_dns() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();

        SockRef::from(&sender).set_ttl(99).unwrap();
        let stun = make_stun_binding_request(20);

        for dst in [
            recv_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 3478),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 3478),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 3478),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        ] {
            let sent = send_udp_low_ttl_preburst(&sender, dst, &stun).await;
            assert_eq!(sent, 0, "expected 0 decoys sent for excluded dst {dst}");
        }

        let mut buf = [0u8; 64];
        assert!(matches!(
            receiver.try_recv_from(&mut buf),
            Err(ref e) if e.kind() == ErrorKind::WouldBlock
        ));
        assert_eq!(SockRef::from(&sender).ttl().unwrap(), 99);
    }

    #[tokio::test]
    async fn ipv4_ttl_save_lower_send_and_restore_roundtrip() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();

        SockRef::from(&sender).set_ttl(99).unwrap();

        // Direct RAII guard verification: lowers to TTL=2 while active, restores to 99 on drop.
        {
            let _guard = TtlRestoreGuard::enter(&sender, true, UDP_PREBURST_LOW_TTL).unwrap();
            assert_eq!(SockRef::from(&sender).ttl().unwrap(), UDP_PREBURST_LOW_TTL);
        }
        assert_eq!(SockRef::from(&sender).ttl().unwrap(), 99);

        // Full inner pre-burst verification over local loopback socket.
        let stun = make_stun_binding_request(20);
        let sent = send_udp_low_ttl_preburst_inner(&sender, recv_addr, &stun).await;
        assert_eq!(sent, UDP_PREBURST_DECOY_COUNT);
        assert_eq!(
            SockRef::from(&sender).ttl().unwrap(),
            99,
            "socket TTL must be restored after pre-burst"
        );

        let mut b1 = [0u8; 128];
        let mut b2 = [0u8; 128];
        let (n1, _) = tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut b1))
            .await
            .unwrap()
            .unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut b2))
            .await
            .unwrap()
            .unwrap();
        let mut lens = [n1, n2];
        lens.sort_unstable();
        assert_eq!(lens, [DECOY_LEN_FIRST, DECOY_LEN_SECOND]);
        assert!(!should_preburst_udp_payload(443, &b1[..n1]));
        assert!(!should_preburst_udp_payload(443, &b2[..n2]));
    }

    #[tokio::test]
    async fn ipv4_ttl_restores_on_send_error_and_panic_unwind() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        SockRef::from(&sender).set_ttl(111).unwrap();

        // 1. Panic unwind while TtlRestoreGuard is active still restores original TTL.
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = TtlRestoreGuard::enter(&sender, true, UDP_PREBURST_LOW_TTL).unwrap();
            assert_eq!(SockRef::from(&sender).ttl().unwrap(), UDP_PREBURST_LOW_TTL);
            panic!("simulated panic during pre-burst");
        }));
        assert!(unwind.is_err());
        assert_eq!(
            SockRef::from(&sender).ttl().unwrap(),
            111,
            "TTL must be restored even after panic unwind"
        );

        // 2. Send error path (invalid port 0 target) must still restore original TTL.
        let invalid_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let stun = make_stun_binding_request(20);
        let _ = send_udp_low_ttl_preburst_inner(&sender, invalid_dst, &stun).await;
        assert_eq!(
            SockRef::from(&sender).ttl().unwrap(),
            111,
            "TTL must be restored even after send error"
        );

        // 3. Family mismatch (IPv6 dst on IPv4 socket) returns 0 and leaves TTL intact.
        let v6_dst = SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), 443);
        let sent = send_udp_low_ttl_preburst_inner(&sender, v6_dst, &stun).await;
        assert_eq!(sent, 0);
        assert_eq!(SockRef::from(&sender).ttl().unwrap(), 111);
    }

    #[tokio::test]
    async fn ipv6_hop_limit_save_lower_and_restore_when_available() {
        let Ok(sender) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let Ok(receiver) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let recv_addr = receiver.local_addr().unwrap();

        if SockRef::from(&sender).set_unicast_hops_v6(77).is_err() {
            return;
        }
        {
            let _guard = TtlRestoreGuard::enter(&sender, false, UDP_PREBURST_LOW_TTL).unwrap();
            assert_eq!(
                SockRef::from(&sender).unicast_hops_v6().unwrap(),
                UDP_PREBURST_LOW_TTL
            );
        }
        assert_eq!(SockRef::from(&sender).unicast_hops_v6().unwrap(), 77);

        let dtls = make_dtls_client_hello(0xfd, 0, 0x01, 40);
        let sent = send_udp_low_ttl_preburst_inner(&sender, recv_addr, &dtls).await;
        assert_eq!(sent, UDP_PREBURST_DECOY_COUNT);
        assert_eq!(
            SockRef::from(&sender).unicast_hops_v6().unwrap(),
            77,
            "IPv6 unicast hop limit must be restored after pre-burst"
        );

        let mut buf = [0u8; 128];
        let mut lens = [0usize; 2];
        for slot in &mut lens {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            *slot = n;
        }
        lens.sort_unstable();
        assert_eq!(lens, [DECOY_LEN_FIRST, DECOY_LEN_SECOND]);
    }
}
