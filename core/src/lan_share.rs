use crate::config::RuntimeConfig;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
#[cfg(not(windows))]
use std::net::{SocketAddr, UdpSocket};

/// Runtime summary for opt-in LAN & Console Share (PS5 / Xbox / Switch / Smart TV).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanShareInfo {
    pub enabled: bool,
    pub lan_ip: Option<Ipv4Addr>,
    pub proxy_port: u16,
    pub socks_port: Option<u16>,
    pub dns_port: Option<u16>,
}

impl LanShareInfo {
    /// Builds a `LanShareInfo` snapshot from runtime configuration.
    /// Does not run LAN address discovery when `cfg.lan_share` is `false`.
    pub fn from_config(cfg: &RuntimeConfig) -> Self {
        Self {
            enabled: cfg.lan_share,
            lan_ip: cfg.lan_share.then(detect_primary_lan_ipv4).flatten(),
            proxy_port: cfg.port,
            socks_port: cfg.socks_port,
            dns_port: None,
        }
    }

    /// Formats `lan_ip:proxy_port` when LAN share is enabled and a private LAN IPv4 is detected.
    pub fn proxy_endpoint(&self) -> Option<String> {
        self.enabled
            .then_some(self.lan_ip)
            .flatten()
            .map(|ip| format!("{ip}:{}", self.proxy_port))
    }

    /// Formats `lan_ip:socks_port` when LAN share is enabled, a dedicated SOCKS5 port is
    /// configured, and a private LAN IPv4 is detected.
    pub fn socks_endpoint(&self) -> Option<String> {
        self.enabled
            .then_some(self.lan_ip)
            .flatten()
            .zip(self.socks_port)
            .map(|(ip, port)| format!("{ip}:{port}"))
    }
}

/// Returns `true` if `ip` is strictly within an RFC 1918 private IPv4 subnet:
/// `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`.
pub fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// Strict fail-closed per-connection peer ACL for opt-in LAN share.
///
/// Allows ONLY:
/// - Loopback: `127.0.0.0/8`, `::1`
/// - RFC 1918 private IPv4: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
/// - IPv6 Unique Local Addresses (ULA): `fc00::/7`
/// - IPv6 link-local unicast: `fe80::/10`
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4 before
/// evaluation so bypass attempts like `::ffff:8.8.8.8` are rejected while
/// `::ffff:192.168.1.5` and `::ffff:127.0.0.1` are allowed.
/// All public, WAN, CGNAT (`100.64.0.0/10`), IPv4 link-local (`169.254.0.0/16`),
/// multicast, unspecified, and reserved addresses are rejected fail-closed.
pub fn is_allowed_lan_peer(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || is_rfc1918_ipv4(v4),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                // Unique Local Addresses: fc00::/7 (RFC 4193)
                || (first & 0xfe00) == 0xfc00
                // Link-Local Unicast: fe80::/10 (RFC 4291)
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Returns `true` strictly when `ip` (after canonicalizing IPv4-mapped IPv6)
/// is a host loopback address (`127.0.0.0/8` or `::1`).
pub fn is_loopback_peer(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// Strict loopback-only guard for `/health` and `/vdpi-health` endpoints.
///
/// Even when `lan_share` is enabled, LAN devices are denied access so they
/// cannot scrape desktop telemetry or runtime status.
pub fn is_health_peer_allowed(peer_ip: IpAddr) -> bool {
    is_loopback_peer(peer_ip)
}

/// Returns `true` when an HTTP request target addresses a local health endpoint
/// (`/health` or `/vdpi-health`, ignoring query string or fragment).
pub fn is_health_request_path(target: &str) -> bool {
    let path = target.split(['?', '#']).next().unwrap_or(target);
    path == "/health" || path == "/vdpi-health"
}

/// Returns `true` when `host` targets the host loopback interface (`localhost`,
/// `*.localhost`, `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`, or unspecified
/// `0.0.0.0` / `::` which OS stacks route to loopback).
pub fn is_loopback_target_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.to_ascii_lowercase().ends_with(".localhost")
    {
        return true;
    }
    let ip_candidate = trimmed.split('%').next().unwrap_or(trimmed);
    ip_candidate.parse::<IpAddr>().is_ok_and(|ip| {
        let canonical = ip.to_canonical();
        canonical.is_loopback() || canonical.is_unspecified()
    })
}

/// Evaluates whether `peer_ip` is permitted to proxy/tunnel to `target_host`
/// under LAN share rules:
/// - Non-LAN peers are always rejected fail-closed.
/// - Non-loopback LAN peers are blocked from tunneling to host loopback targets
///   (`127.0.0.0/8`, `::1`, `localhost`, `0.0.0.0`, `::`) to prevent LAN-to-localhost SSRF.
pub fn is_lan_target_allowed(peer_ip: IpAddr, target_host: &str) -> bool {
    if !is_allowed_lan_peer(peer_ip) {
        return false;
    }
    if !is_loopback_peer(peer_ip) && is_loopback_target_host(target_host) {
        return false;
    }
    true
}

/// Detects an RFC 1918 address on active physical Ethernet or Wi-Fi, without
/// consulting the internet route (which may belong to a VPN or the vdpi tunnel).
#[cfg(windows)]
pub fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    use std::{mem::size_of, ptr};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetIfEntry2, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_ETHERNET_CSMACD,
        IF_TYPE_IEEE80211, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let element_size = size_of::<IP_ADAPTER_ADDRESSES_LH>();
    let mut bytes = 15_000u32;
    for _ in 0..3 {
        // A typed buffer preserves alignment for the returned adapter list.
        let count = (bytes as usize).div_ceil(element_size);
        let mut buffer = vec![IP_ADAPTER_ADDRESSES_LH::default(); count];
        bytes = (count * element_size) as u32;
        // SAFETY: buffer is writable and remains alive while walking the OS-owned layout.
        let result = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                ptr::null(),
                buffer.as_mut_ptr(),
                &mut bytes,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if result != NO_ERROR {
            return None;
        }

        let mut best = None;
        let mut next = buffer.as_ptr();
        // SAFETY: the successful API call links adapter and address records within buffer.
        while let Some(adapter) = unsafe { next.as_ref() } {
            next = adapter.Next;
            if adapter.OperStatus != IfOperStatusUp
                || !matches!(adapter.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
            {
                continue;
            }
            let mut row = MIB_IF_ROW2 {
                InterfaceLuid: adapter.Luid,
                ..Default::default()
            };
            // SAFETY: row is initialized with the LUID of this enumerated interface.
            if unsafe { GetIfEntry2(&mut row) } != NO_ERROR
                || row.InterfaceAndOperStatusFlags._bitfield & 1 == 0
            {
                continue;
            }
            let mut address = adapter.FirstUnicastAddress;
            // SAFETY: the list remains backed by buffer for this loop.
            while let Some(entry) = unsafe { address.as_ref() } {
                address = entry.Next;
                let socket = entry.Address;
                if entry.DadState != IpDadStatePreferred
                    || entry.PreferredLifetime == 0
                    || socket.lpSockaddr.is_null()
                    || socket.iSockaddrLength < size_of::<SOCKADDR_IN>() as i32
                {
                    continue;
                }
                // SAFETY: the API supplied a valid sockaddr of at least SOCKADDR_IN size.
                let socket = unsafe { &*socket.lpSockaddr.cast::<SOCKADDR_IN>() };
                if socket.sin_family != AF_INET {
                    continue;
                }
                // SAFETY: S_addr is the four IPv4 octets, stored in network byte order.
                let ip = Ipv4Addr::from(unsafe { socket.sin_addr.S_un.S_addr }.to_ne_bytes());
                if let Some(candidate) = windows_lan_candidate(
                    ip,
                    !adapter.FirstGatewayAddress.is_null(),
                    adapter.Ipv4Metric,
                ) {
                    if best.is_none_or(|previous| candidate < previous) {
                        best = Some(candidate);
                    }
                }
            }
        }
        return best.map(|(_, _, ip)| ip);
    }
    None
}

#[cfg(any(test, windows))]
fn windows_lan_candidate(
    ip: Ipv4Addr,
    has_gateway: bool,
    interface_metric: u32,
) -> Option<(bool, u32, Ipv4Addr)> {
    // This orders LAN candidates, not routes: gateway presence, then interface metric,
    // then numeric IPv4. The order of the OS's linked lists does not break ties.
    is_rfc1918_ipv4(ip).then_some((!has_gateway, interface_metric, ip))
}

/// Looks up the IPv4 source selected by the OS without sending network packets.
#[cfg(not(windows))]
fn routed_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket
        .connect(SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 80)))
        .ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        _ => None,
    }
}

/// Prefer the routed address only on a usable LAN interface. If a tunnel owns
/// the route or no default exists, use a sole LAN interface rather than guess
/// between multiple networks.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    use std::{ffi::CStr, ptr};

    struct Interfaces(*mut libc::ifaddrs);
    impl Drop for Interfaces {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: this list is owned by the successful getifaddrs call.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let mut head = ptr::null_mut();
    // SAFETY: head is a writable out parameter; on success it owns the list.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    let interfaces = Interfaces(head);
    let mut next = interfaces.0;
    let addresses = std::iter::from_fn(|| {
        // SAFETY: all nodes and their name/address data remain valid until interfaces drops.
        let entry = unsafe { next.as_ref() }?;
        next = entry.ifa_next;
        Some(entry)
    })
    .filter_map(|entry| {
        let required = (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_BROADCAST) as libc::c_uint;
        let excluded = (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) as libc::c_uint;
        if entry.ifa_flags & required != required
            || entry.ifa_flags & excluded != 0
            || entry.ifa_name.is_null()
        {
            return None;
        }
        // SAFETY: a non-null address points to a sockaddr of the recorded family.
        let address = unsafe { entry.ifa_addr.as_ref() }?;
        if libc::c_int::from(address.sa_family) != libc::AF_INET {
            return None;
        }
        // SAFETY: AF_INET identifies sockaddr_in; ifa_name is a non-null C string.
        let (address, name) = unsafe {
            (
                &*entry.ifa_addr.cast::<libc::sockaddr_in>(),
                CStr::from_ptr(entry.ifa_name).to_bytes(),
            )
        };
        Some((name, Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes())))
    });
    select_routed_lan_ipv4(routed_ipv4(), addresses)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    routed_ipv4().filter(|ip| is_rfc1918_ipv4(*ip))
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn select_routed_lan_ipv4<'a>(
    routed_ip: Option<Ipv4Addr>,
    lan_addresses: impl IntoIterator<Item = (&'a [u8], Ipv4Addr)>,
) -> Option<Ipv4Addr> {
    let mut fallback = None;
    let mut ambiguous = false;
    for (name, ip) in lan_addresses {
        if !is_rfc1918_ipv4(ip) {
            continue;
        }
        if Some(ip) == routed_ip {
            return Some(ip);
        }
        // Linux getifaddrs can label a secondary address `eth0:label`.
        let name = name.split(|byte| *byte == b':').next().unwrap_or(name);
        match fallback {
            None => fallback = Some((name, ip)),
            Some((first, previous)) if first == name => fallback = Some((name, ip.min(previous))),
            Some(_) => ambiguous = true,
        }
    }
    if ambiguous {
        None
    } else {
        fallback.map(|(_, ip)| ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse::<IpAddr>().expect("valid IP literal")
    }

    #[test]
    fn sole_lan_interface_is_selected_when_the_route_uses_vdpi_tun() {
        let lan_ip = Ipv4Addr::new(192, 168, 1, 42);
        assert_eq!(
            select_routed_lan_ipv4(
                Some(Ipv4Addr::new(198, 18, 0, 1)),
                [(b"eth0".as_slice(), lan_ip)],
            ),
            Some(lan_ip)
        );
    }

    #[test]
    fn unix_selection_prefers_an_eligible_route_on_multihomed_hosts() {
        let first = Ipv4Addr::new(10, 0, 0, 1);
        let routed = Ipv4Addr::new(192, 168, 1, 42);
        let addresses = [(b"eth0".as_slice(), first), (b"wlan0".as_slice(), routed)];
        for candidates in [addresses, [addresses[1], addresses[0]]] {
            assert_eq!(
                select_routed_lan_ipv4(Some(routed), candidates),
                Some(routed)
            );
            assert_eq!(select_routed_lan_ipv4(None, candidates), None);
        }
    }

    #[test]
    fn unix_selection_rejects_a_private_route_on_an_ineligible_interface() {
        assert_eq!(
            select_routed_lan_ipv4(Some(Ipv4Addr::new(10, 0, 0, 1)), std::iter::empty()),
            None
        );
    }

    #[test]
    fn unix_selection_without_route_handles_aliases_and_excludes_non_private_ips() {
        let lan = Ipv4Addr::new(192, 168, 1, 42);
        let candidates = [
            (b"eth0:alt".as_slice(), Ipv4Addr::new(192, 168, 1, 99)),
            (b"eth0".as_slice(), lan),
            (b"eth1".as_slice(), Ipv4Addr::new(169, 254, 1, 2)),
            (b"eth2".as_slice(), Ipv4Addr::new(100, 64, 0, 1)),
        ];
        assert_eq!(select_routed_lan_ipv4(None, candidates), Some(lan));
        assert_eq!(
            select_routed_lan_ipv4(None, candidates.into_iter().rev()),
            Some(lan)
        );
    }

    #[test]
    fn windows_selection_orders_gateway_then_interface_metric_then_numeric_ip() {
        let no_gateway = Ipv4Addr::new(10, 0, 0, 1);
        let higher_metric = Ipv4Addr::new(10, 0, 0, 2);
        let lower_ip = Ipv4Addr::new(192, 168, 1, 9);
        let higher_ip = Ipv4Addr::new(192, 168, 1, 42);
        let candidates = [
            (Ipv4Addr::new(100, 64, 0, 1), true, 1),
            (no_gateway, false, 1),
            (higher_metric, true, 30),
            (higher_ip, true, 25),
            (lower_ip, true, 25),
        ];
        let choose = |(ip, has_gateway, metric)| windows_lan_candidate(ip, has_gateway, metric);
        assert_eq!(
            candidates.into_iter().filter_map(choose).min().unwrap().2,
            lower_ip
        );
        assert_eq!(
            candidates
                .into_iter()
                .rev()
                .filter_map(choose)
                .min()
                .unwrap()
                .2,
            lower_ip
        );
        assert!(windows_lan_candidate(no_gateway, false, 1).is_some());
    }

    #[test]
    fn allows_loopback_and_all_rfc1918_ranges_with_exact_boundaries() {
        // Loopback
        assert!(is_allowed_lan_peer(ip("127.0.0.1")));
        assert!(is_allowed_lan_peer(ip("127.0.0.2")));
        assert!(is_allowed_lan_peer(ip("127.255.255.254")));
        assert!(is_allowed_lan_peer(ip("::1")));

        // 10.0.0.0/8
        assert!(is_allowed_lan_peer(ip("10.0.0.0")));
        assert!(is_allowed_lan_peer(ip("10.0.0.1")));
        assert!(is_allowed_lan_peer(ip("10.255.255.255")));
        assert!(!is_allowed_lan_peer(ip("9.255.255.255")));
        assert!(!is_allowed_lan_peer(ip("11.0.0.0")));

        // 172.16.0.0/12
        assert!(is_allowed_lan_peer(ip("172.16.0.0")));
        assert!(is_allowed_lan_peer(ip("172.16.0.1")));
        assert!(is_allowed_lan_peer(ip("172.24.10.5")));
        assert!(is_allowed_lan_peer(ip("172.31.255.255")));
        assert!(!is_allowed_lan_peer(ip("172.15.255.255")));
        assert!(!is_allowed_lan_peer(ip("172.32.0.0")));

        // 192.168.0.0/16
        assert!(is_allowed_lan_peer(ip("192.168.0.0")));
        assert!(is_allowed_lan_peer(ip("192.168.1.5")));
        assert!(is_allowed_lan_peer(ip("192.168.255.255")));
        assert!(!is_allowed_lan_peer(ip("192.167.255.255")));
        assert!(!is_allowed_lan_peer(ip("192.169.0.0")));
    }

    #[test]
    fn allows_ipv6_ula_and_link_local_with_exact_boundaries() {
        // IPv6 ULA fc00::/7
        assert!(is_allowed_lan_peer(ip("fc00::1")));
        assert!(is_allowed_lan_peer(ip("fd00::1")));
        assert!(is_allowed_lan_peer(ip("fd12:3456:789a::42")));
        assert!(is_allowed_lan_peer(ip(
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        )));
        assert!(!is_allowed_lan_peer(ip("fbff:ffff::1")));
        assert!(!is_allowed_lan_peer(ip("fe00::1")));

        // IPv6 link-local fe80::/10
        assert!(is_allowed_lan_peer(ip("fe80::1")));
        assert!(is_allowed_lan_peer(ip("fe80::1ff:fe23:4567:890a")));
        assert!(is_allowed_lan_peer(ip("febf:ffff::1")));
        assert!(!is_allowed_lan_peer(ip("fe7f:ffff::1")));
        assert!(!is_allowed_lan_peer(ip("fec0::1")));
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6_bypass_attempts_and_allows_rfc1918_mapped() {
        // Public, CGNAT, metadata, and unspecified IPv4-mapped IPv6 MUST be rejected.
        assert!(!is_allowed_lan_peer(ip("::ffff:8.8.8.8")));
        assert!(!is_allowed_lan_peer(ip("::ffff:1.1.1.1")));
        assert!(!is_allowed_lan_peer(ip("::ffff:100.64.0.1")));
        assert!(!is_allowed_lan_peer(ip("::ffff:100.127.255.254")));
        assert!(!is_allowed_lan_peer(ip("::ffff:169.254.169.254")));
        assert!(!is_allowed_lan_peer(ip("::ffff:0.0.0.0")));
        assert!(!is_allowed_lan_peer(ip("::ffff:172.32.0.1")));

        // RFC1918 and loopback IPv4-mapped IPv6 are allowed.
        assert!(is_allowed_lan_peer(ip("::ffff:192.168.1.5")));
        assert!(is_allowed_lan_peer(ip("::ffff:10.0.0.42")));
        assert!(is_allowed_lan_peer(ip("::ffff:172.16.5.9")));
        assert!(is_allowed_lan_peer(ip("::ffff:127.0.0.1")));

        // Deprecated IPv4-compatible IPv6 and NAT64 prefixes are rejected fail-closed.
        assert!(!is_allowed_lan_peer(ip("::192.168.1.5")));
        assert!(!is_allowed_lan_peer(ip("::8.8.8.8")));
        assert!(!is_allowed_lan_peer(ip("64:ff9b::192.168.1.5")));
    }

    #[test]
    fn rejects_cgnat_public_wan_and_special_ips_fail_closed() {
        // CGNAT 100.64.0.0/10 (RFC 6598)
        for addr in [
            "100.64.0.0",
            "100.64.0.1",
            "100.100.100.100",
            "100.127.255.254",
            "100.127.255.255",
        ] {
            assert!(
                !is_allowed_lan_peer(ip(addr)),
                "CGNAT IP {addr} must be rejected"
            );
        }

        // Public / WAN IPv4 and IPv6
        for addr in [
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "203.0.113.10",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2001:db8::1",
        ] {
            assert!(
                !is_allowed_lan_peer(ip(addr)),
                "public IP {addr} must be rejected"
            );
        }

        // Unspecified, IPv4 link-local / cloud metadata, multicast, broadcast, reserved
        for addr in [
            "0.0.0.0",
            "::",
            "169.254.1.1",
            "169.254.169.254",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "ff02::1",
        ] {
            assert!(
                !is_allowed_lan_peer(ip(addr)),
                "non-LAN special IP {addr} must be rejected"
            );
        }
    }

    #[test]
    fn health_guard_is_strictly_loopback_only_even_for_allowed_lan_peers() {
        // Loopback peers are permitted to query /health and /vdpi-health.
        assert!(is_health_peer_allowed(ip("127.0.0.1")));
        assert!(is_health_peer_allowed(ip("127.0.0.2")));
        assert!(is_health_peer_allowed(ip("::1")));
        assert!(is_health_peer_allowed(ip("::ffff:127.0.0.1")));

        // LAN peers MUST be denied /health access even though they pass is_allowed_lan_peer.
        for lan_peer in [
            "192.168.1.5",
            "10.0.0.2",
            "172.16.0.5",
            "::ffff:192.168.1.5",
            "fd00::1",
            "fe80::1",
        ] {
            let addr = ip(lan_peer);
            assert!(is_allowed_lan_peer(addr));
            assert!(
                !is_health_peer_allowed(addr),
                "LAN peer {lan_peer} must not access loopback-only health endpoint"
            );
        }

        // Public and CGNAT peers are also rejected.
        assert!(!is_health_peer_allowed(ip("8.8.8.8")));
        assert!(!is_health_peer_allowed(ip("100.64.0.1")));
        assert!(!is_health_peer_allowed(ip("::ffff:8.8.8.8")));

        // Path matching for health endpoints.
        assert!(is_health_request_path("/health"));
        assert!(is_health_request_path("/vdpi-health"));
        assert!(is_health_request_path("/health?format=json"));
        assert!(is_health_request_path("/vdpi-health#section"));
        assert!(!is_health_request_path("http://example.com/health"));
        assert!(!is_health_request_path("/healthy"));
        assert!(!is_health_request_path("/vdpi.pac"));
    }

    #[test]
    fn lan_to_localhost_ssrf_guard_blocks_loopback_targets_for_non_loopback_peers() {
        let lan_peers = [
            ip("192.168.1.50"),
            ip("10.0.0.15"),
            ip("172.16.10.2"),
            ip("::ffff:192.168.1.50"),
            ip("fd00::5"),
            ip("fe80::1"),
        ];
        let loopback_targets = [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "localhost",
            "LOCALHOST.",
            "api.localhost",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
        ];

        for peer in lan_peers {
            for target in loopback_targets {
                assert!(
                    !is_lan_target_allowed(peer, target),
                    "LAN peer {peer} must be blocked from tunneling to loopback target {target}"
                );
            }
            assert!(is_lan_target_allowed(peer, "example.com"));
            assert!(is_lan_target_allowed(peer, "1.1.1.1"));
        }

        // Public/CGNAT peers are rejected regardless of target.
        assert!(!is_lan_target_allowed(ip("8.8.8.8"), "example.com"));
        assert!(!is_lan_target_allowed(ip("100.64.0.1"), "example.com"));
        assert!(!is_lan_target_allowed(ip("::ffff:8.8.8.8"), "example.com"));

        // Local loopback peer retains normal access.
        assert!(is_lan_target_allowed(ip("127.0.0.1"), "127.0.0.1"));
        assert!(is_lan_target_allowed(ip("::1"), "example.com"));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an active Windows LAN adapter with a private IPv4 address"]
    fn detects_lan_ipv4_on_windows_with_a_private_adapter() {
        assert!(
            detect_primary_lan_ipv4().is_some(),
            "Windows LAN IPv4 was not detected"
        );
    }

    #[test]
    fn lan_share_info_roundtrips() {
        let disabled_cfg = RuntimeConfig::default();
        assert!(!disabled_cfg.lan_share);
        let disabled_info = LanShareInfo::from_config(&disabled_cfg);
        assert!(!disabled_info.enabled);
        assert_eq!(disabled_info.lan_ip, None);
        assert_eq!(disabled_info.proxy_port, disabled_cfg.port);
        assert_eq!(disabled_info.socks_port, disabled_cfg.socks_port);
        assert_eq!(disabled_info.dns_port, None);
        assert_eq!(disabled_info.proxy_endpoint(), None);
        assert_eq!(disabled_info.socks_endpoint(), None);

        let info = LanShareInfo {
            enabled: true,
            lan_ip: Some(Ipv4Addr::new(192, 168, 1, 42)),
            proxy_port: 8080,
            socks_port: Some(1080),
            dns_port: Some(5353),
        };
        assert_eq!(info.proxy_endpoint().as_deref(), Some("192.168.1.42:8080"));
        assert_eq!(info.socks_endpoint().as_deref(), Some("192.168.1.42:1080"));
        let json = serde_json::to_string(&info).unwrap();
        let parsed: LanShareInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, info);

        let no_address = LanShareInfo {
            lan_ip: None,
            ..info.clone()
        };
        assert_eq!(no_address.proxy_endpoint(), None);
        assert_eq!(no_address.socks_endpoint(), None);

        let no_socks = LanShareInfo {
            socks_port: None,
            ..info
        };
        assert_eq!(no_socks.socks_endpoint(), None);
    }
}
