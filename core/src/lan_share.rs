use crate::config::RuntimeConfig;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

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
    /// Does not query the OS routing table when `cfg.lan_share` is `false`.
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

/// Detects the host's primary outbound RFC 1918 LAN IPv4 address via an OS
/// routing-table lookup (`UdpSocket::connect("1.1.1.1:80")`) without sending
/// any network packets.
///
/// Returns `None` if no route exists or if the chosen local IPv4 address is not
/// strictly inside RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
pub fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket
        .connect(SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 80)))
        .ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if is_rfc1918_ipv4(v4) => Some(v4),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse::<IpAddr>().expect("valid IP literal")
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

    #[test]
    fn detect_primary_lan_ipv4_returns_only_rfc1918_and_lan_share_info_roundtrips() {
        if let Some(detected) = detect_primary_lan_ipv4() {
            assert!(
                is_rfc1918_ipv4(detected),
                "detected LAN IP {detected} must be RFC1918"
            );
            assert!(is_allowed_lan_peer(IpAddr::V4(detected)));
        }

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
        assert_eq!(
            info.proxy_endpoint().as_deref(),
            Some("192.168.1.42:8080")
        );
        assert_eq!(
            info.socks_endpoint().as_deref(),
            Some("192.168.1.42:1080")
        );
        let json = serde_json::to_string(&info).unwrap();
        let parsed: LanShareInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, info);
    }
}
