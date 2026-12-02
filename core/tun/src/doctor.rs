use crate::config::TunnelConfig;
use anyhow::{anyhow, Result};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::task::{JoinHandle, JoinSet};
use vdpi_core::config::RuntimeConfig;
use vdpi_core::desync::{EngineContext, LearnedStrategy};

/// Hard total wall-clock budget for [`run_auto_probe`] and [`run_auto_probe_with_binder`].
pub const AUTO_PROBE_BUDGET: Duration = Duration::from_secs(5);

/// Focused set of representative TLS targets probed concurrently during local ISP Auto-Probe.
const AUTO_PROBE_TARGETS: &[&str] = &["discord.com", "gateway.discord.gg", "www.roblox.com"];

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub target: String,
    pub passed: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

/// Per-host diagnostic result returned inside [`AutoProbeReport`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoProbeHostResult {
    pub host: String,
    pub reachable: bool,
    /// 1-based winning adaptive stage number (`LearnedStrategy::stage_number()`), if any.
    pub winning_stage: Option<u8>,
    /// Human-readable label of the winning adaptive stage (`LearnedStrategy::label()`), if any.
    pub stage_label: Option<String>,
    pub latency_ms: u64,
    pub direct_blocked: bool,
    pub detail: String,
}

/// Summary report returned by [`run_auto_probe`] and [`run_auto_probe_with_binder`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoProbeReport {
    pub ok: bool,
    pub hosts: Vec<AutoProbeHostResult>,
    /// Recommended transport mode: `"tun"`, `"proxy"`, or `"packet"`.
    pub recommended_mode: String,
    pub elapsed_ms: u64,
    pub winning_stage: Option<u8>,
    pub stage_label: Option<String>,
    pub detail: String,
}

/// Builds a real, RFC-compliant TLS 1.3 + TLS 1.2 ClientHello using `rustls` so production
/// servers reply with a genuine TLS `ServerHello` instead of rejecting synthetic probes.
pub fn build_real_tls_client_hello(host: &str) -> Result<Vec<u8>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = ClientConfig::builder()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid TLS SNI hostname '{host}'"))?;
    let mut conn = ClientConnection::new(Arc::new(config), server_name)?;
    let mut out = Vec::with_capacity(512);
    conn.write_tls(&mut out)?;
    if out.len() < 5 || out[0] != 0x16 {
        return Err(anyhow!("rustls did not emit a TLS handshake record"));
    }
    Ok(out)
}

fn is_valid_host_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

/// Validates and extracts `host[:port]` (stripping any `userinfo@`) from an `https://`
/// authority, supporting RFC 3986 bracketed IPv6 literals and rejecting malformed
/// authorities so secrets stuffed into invalid URLs never leak.
fn parse_valid_doh_authority(authority: &str) -> Option<&str> {
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }

    if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6_str, remainder) = after_open.split_once(']')?;
        ipv6_str.parse::<Ipv6Addr>().ok()?;
        if remainder.is_empty() {
            return Some(host_port);
        }
        let port = remainder.strip_prefix(':')?;
        return is_valid_port(port).then_some(host_port);
    }

    if host_port.contains(['[', ']']) {
        return None;
    }

    let (host, port_opt) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if let Some(port) = port_opt {
        if !is_valid_port(port) {
            return None;
        }
    }

    let host_no_dot = host.strip_suffix('.').unwrap_or(host);
    if host_no_dot.is_empty() || host_no_dot.len() > 253 {
        return None;
    }
    host_no_dot
        .split('.')
        .all(is_valid_host_label)
        .then_some(host_port)
}

fn split_http_scheme(trimmed: &str) -> Option<(&'static str, &str)> {
    if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        Some(("https://", &trimmed[8..]))
    } else if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        Some(("http://", &trimmed[7..]))
    } else {
        None
    }
}

/// Redacts custom `https://` and `http://` URL path/query/userinfo tokens so NextDNS/ControlD
/// profile identifiers or proxy credentials are never leaked in doctor diagnostics or telemetry.
/// Bracketed IPv6 hosts are preserved; malformed URLs collapse to `<scheme>[redacted]` so raw
/// secrets can never leak.
fn redact_dns_addr(dns_addr: &str) -> String {
    let trimmed = dns_addr.trim();
    let Some((scheme, rest)) = split_http_scheme(trimmed) else {
        return trimmed.to_string();
    };

    let (authority, suffix) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let Some(host_port) = parse_valid_doh_authority(authority) else {
        return format!("{scheme}[redacted]");
    };
    if !suffix.is_empty() && suffix != "/" {
        format!("{scheme}{host_port}/[redacted]")
    } else {
        format!("{scheme}{host_port}")
    }
}

fn find_http_scheme_ascii_ci(s: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    if bytes.len().saturating_sub(from) < 7 {
        return None;
    }
    for i in from..=bytes.len() - 7 {
        if bytes
            .get(i..i + 8)
            .is_some_and(|w| w.eq_ignore_ascii_case(b"https://"))
        {
            return Some((i, 8));
        }
        if bytes[i..i + 7].eq_ignore_ascii_case(b"http://") {
            return Some((i, 7));
        }
    }
    None
}

/// Redacts any embedded `https://` or `http://` URLs inside diagnostic/error detail strings
/// (e.g. `reqwest` or DNS resolver errors) so raw DoH tokens or credentials never leak in reports.
fn redact_urls_in_detail(detail: &str) -> String {
    let Some(first) = find_http_scheme_ascii_ci(detail, 0) else {
        return detail.to_string();
    };

    let mut out = String::with_capacity(detail.len());
    let mut cursor = 0usize;
    let mut next_match = Some(first);

    while let Some((start, scheme_len)) = next_match {
        out.push_str(&detail[cursor..start]);

        let rest = &detail[start..];
        let rel_end = rest
            .char_indices()
            .find(|&(_, ch)| {
                ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | '`')
            })
            .map(|(idx, _)| idx)
            .unwrap_or(rest.len());

        let mut url_end = start + rel_end;
        // Strip trailing wrapper/sentence punctuation without stripping a closing
        // IPv6 bracket (`]`) or balanced delimiters inside the URL itself.
        while url_end > start + scheme_len {
            let candidate = &detail[start..url_end];
            let last = candidate.as_bytes()[candidate.len() - 1];
            let should_trim = match last {
                b',' | b';' | b'.' | b':' => true,
                b')' => {
                    candidate.bytes().filter(|&b| b == b')').count()
                        > candidate.bytes().filter(|&b| b == b'(').count()
                }
                b']' => {
                    candidate.bytes().filter(|&b| b == b']').count()
                        > candidate.bytes().filter(|&b| b == b'[').count()
                }
                b'}' => {
                    candidate.bytes().filter(|&b| b == b'}').count()
                        > candidate.bytes().filter(|&b| b == b'{').count()
                }
                _ => false,
            };
            if should_trim {
                url_end -= 1;
            } else {
                break;
            }
        }

        out.push_str(&redact_dns_addr(&detail[start..url_end]));
        cursor = url_end;
        next_match = find_http_scheme_ascii_ci(detail, cursor);
    }

    out.push_str(&detail[cursor..]);
    out
}

/// Runs live connectivity probes using `vdpi`'s real DoH resolver and 7-stage TLS desync engine.
pub async fn run_doctor(cfg: &TunnelConfig) -> DoctorReport {
    run_doctor_with_binder(cfg, None).await
}

/// Runs live connectivity probes using `vdpi`'s real DoH resolver and 7-stage TLS desync engine
/// with an optional outbound socket [`vdpi_core::binder::OutboundBinder`].
pub async fn run_doctor_with_binder(
    cfg: &TunnelConfig,
    binder: Option<Arc<dyn vdpi_core::binder::OutboundBinder>>,
) -> DoctorReport {
    let ctx = match crate::build_engine_context_with_binder(cfg.clone(), binder).await {
        Ok(c) => c,
        Err(e) => {
            return DoctorReport {
                ok: false,
                checks: vec![DoctorCheck {
                    name: "Engine Init".into(),
                    target: "vdpi-core".into(),
                    passed: false,
                    latency_ms: 0,
                    detail: redact_urls_in_detail(&format!("failed to initialize engine: {e}")),
                }],
            };
        }
    };

    // 1. Anti-poisoning DoH / DNS ring check (bounded timeout so offline networks never stall)
    let dns_target = format!("{} -> discord.com", redact_dns_addr(&ctx.config.dns_addr));
    let dns_start = Instant::now();
    let dns_check =
        match tokio::time::timeout(Duration::from_secs(8), ctx.dns.resolve("discord.com")).await {
            Ok(Ok(ips)) if !ips.is_empty() => DoctorCheck {
                name: "DNS Ring".into(),
                target: dns_target,
                passed: true,
                latency_ms: dns_start.elapsed().as_millis() as u64,
                detail: format!("resolved {} ({} records)", ips[0], ips.len()),
            },
            Ok(Ok(_)) => DoctorCheck {
                name: "DNS Ring".into(),
                target: dns_target,
                passed: false,
                latency_ms: dns_start.elapsed().as_millis() as u64,
                detail: "no usable IP records returned".into(),
            },
            Ok(Err(e)) => DoctorCheck {
                name: "DNS Ring".into(),
                target: dns_target,
                passed: false,
                latency_ms: dns_start.elapsed().as_millis() as u64,
                detail: redact_urls_in_detail(&e.to_string()),
            },
            Err(_) => DoctorCheck {
                name: "DNS Ring".into(),
                target: dns_target,
                passed: false,
                latency_ms: dns_start.elapsed().as_millis() as u64,
                detail: "DNS resolution timed out (8s)".into(),
            },
        };

    // 2..4. Run live TLS ClientHello -> ServerHello probes concurrently so full 7-stage
    // escalation finishes quickly without sequential stalls.
    let (c1, c2, c3) = tokio::join!(
        probe_tls_target(&ctx, "Discord API", "discord.com", 443),
        probe_tls_target(&ctx, "Discord Gateway", "gateway.discord.gg", 443),
        probe_tls_target(&ctx, "Roblox Web", "www.roblox.com", 443),
    );

    let checks = vec![dns_check, c1, c2, c3];
    let ok = checks.iter().all(|c| c.passed);
    DoctorReport { ok, checks }
}

async fn probe_tls_target(ctx: &EngineContext, name: &str, host: &str, port: u16) -> DoctorCheck {
    let start = Instant::now();
    let target = format!("{host}:{port}");

    let (remote, remote_addr) =
        match tokio::time::timeout(Duration::from_secs(10), ctx.connect_target(host, port)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                return DoctorCheck {
                    name: name.into(),
                    target,
                    passed: false,
                    latency_ms: start.elapsed().as_millis() as u64,
                    detail: redact_urls_in_detail(&format!("TCP connect failed: {e}")),
                };
            }
            Err(_) => {
                return DoctorCheck {
                    name: name.into(),
                    target,
                    passed: false,
                    latency_ms: start.elapsed().as_millis() as u64,
                    detail: "TCP connect timed out (10s, possible direct IP block)".into(),
                };
            }
        };

    let tcp_ms = start.elapsed().as_millis() as u64;
    probe_connected_tls_target_with_tcp_ms(
        ctx,
        name,
        host,
        target,
        remote,
        remote_addr,
        start,
        Some(tcp_ms),
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
async fn probe_connected_tls_target(
    ctx: &EngineContext,
    name: &str,
    host: &str,
    target: String,
    remote: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    start: Instant,
) -> DoctorCheck {
    probe_connected_tls_target_with_tcp_ms(
        ctx,
        name,
        host,
        target,
        remote,
        remote_addr,
        start,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn probe_connected_tls_target_with_tcp_ms(
    ctx: &EngineContext,
    name: &str,
    host: &str,
    target: String,
    remote: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    start: Instant,
    tcp_ms: Option<u64>,
) -> DoctorCheck {
    let tls_start = Instant::now();
    let ch = match build_real_tls_client_hello(host) {
        Ok(bytes) => bytes,
        Err(e) => {
            return DoctorCheck {
                name: name.into(),
                target,
                passed: false,
                latency_ms: start.elapsed().as_millis() as u64,
                detail: format!("ClientHello build failed: {e}"),
            };
        }
    };

    let (mut client_side, engine_side) = tokio::io::duplex(32 * 1024);

    let relay_ctx = ctx.clone();
    let host_owned = host.to_string();
    let relay_task = tokio::spawn(async move {
        relay_ctx
            .relay_stream(engine_side, remote, Some(&host_owned), remote_addr)
            .await
    });

    if let Err(e) = client_side.write_all(&ch).await {
        relay_task.abort();
        return DoctorCheck {
            name: name.into(),
            target,
            passed: false,
            latency_ms: start.elapsed().as_millis() as u64,
            detail: format!("write probe failed: {e}"),
        };
    }

    // Read at least 6 bytes (5-byte TLS record header + 1-byte handshake message type) with an 18s
    // ceiling to accommodate full 7-stage adaptive escalation on strict ISPs.
    let read_res = tokio::time::timeout(Duration::from_secs(18), async {
        let mut head = [0u8; 6];
        let mut filled = 0usize;
        while filled < head.len() {
            let n = client_side.read(&mut head[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok::<([u8; 6], usize), std::io::Error>((head, filled))
    })
    .await;

    drop(client_side);
    relay_task.abort();
    let _ = relay_task.await;

    let latency_ms = start.elapsed().as_millis() as u64;
    let tls_ms = tls_start.elapsed().as_millis() as u64;
    let timing_suffix = match tcp_ms {
        Some(t_ms) => format!(" (tcp {t_ms}ms, tls {tls_ms}ms)"),
        None => String::new(),
    };
    let tcp_ok_prefix = match tcp_ms {
        Some(t_ms) => format!("TCP ok ({t_ms}ms), "),
        None => String::new(),
    };
    match read_res {
        Ok(Ok((head, filled)))
            if filled >= 6 && head[0] == 0x16 && head[1] == 0x03 && head[5] == 0x02 =>
        {
            let detail = if ctx.bypass.is_bypassed(Some(host), Some(remote_addr.ip())) {
                format!("TLS ServerHello via bypassed (direct){timing_suffix}")
            } else {
                let learned = ctx
                    .adaptive_cache
                    .read()
                    .await
                    .get(&host.to_ascii_lowercase())
                    .copied()
                    .unwrap_or_else(|| ctx.preferred_stage());
                format!(
                    "TLS ServerHello via Stage {} ({}){timing_suffix}",
                    learned.stage_number(),
                    learned.label()
                )
            };
            DoctorCheck {
                name: name.into(),
                target,
                passed: true,
                latency_ms,
                detail,
            }
        }
        Ok(Ok((head, filled))) if filled > 0 => DoctorCheck {
            name: name.into(),
            target,
            passed: false,
            latency_ms,
            detail: format!(
                "{tcp_ok_prefix}unexpected TLS reply (type=0x{:02x}, len={filled})",
                head[0]
            ),
        },
        Ok(Ok(_)) => DoctorCheck {
            name: name.into(),
            target,
            passed: false,
            latency_ms,
            detail: format!("{tcp_ok_prefix}connection closed before ServerHello (likely DPI reset)"),
        },
        Ok(Err(e)) => DoctorCheck {
            name: name.into(),
            target,
            passed: false,
            latency_ms,
            detail: format!("{tcp_ok_prefix}TLS read error: {e}"),
        },
        Err(_) => DoctorCheck {
            name: name.into(),
            target,
            passed: false,
            latency_ms,
            detail: format!("{tcp_ok_prefix}TLS handshake timed out (likely DPI drop)"),
        },
    }
}

struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn take(&mut self) -> Option<JoinHandle<T>> {
        self.0.take()
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

#[derive(Debug, Clone)]
struct AutoProbeTarget {
    host: String,
    port: u16,
    override_addr: Option<SocketAddr>,
}

enum DirectProbeOutcome {
    ServerHello { latency_ms: u64 },
    TlsBlocked { reason: String },
    TcpFailed { reason: String },
}

enum DesyncProbeOutcome {
    Reached {
        winning_stage: Option<u8>,
        stage_label: Option<String>,
        latency_ms: u64,
        detail: String,
    },
    Failed {
        latency_ms: u64,
        detail: String,
    },
}

fn is_tls_server_hello_head(head: &[u8; 6], filled: usize) -> bool {
    filled >= 6 && head[0] == 0x16 && head[1] == 0x03 && head[5] == 0x02
}

async fn read_tls_server_hello_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> std::result::Result<std::io::Result<([u8; 6], usize)>, tokio::time::error::Elapsed> {
    tokio::time::timeout(timeout, async {
        let mut head = [0u8; 6];
        let mut filled = 0usize;
        while filled < head.len() {
            let n = reader.read(&mut head[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok::<([u8; 6], usize), std::io::Error>((head, filled))
    })
    .await
}

async fn lookup_stage_for_host(ctx: &EngineContext, host: &str) -> LearnedStrategy {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    {
        let guard = ctx.adaptive_cache.read().await;
        if let Some(&stage) = guard.get(&lower) {
            return stage;
        }
        let labels: Vec<&str> = lower.split('.').collect();
        if labels.len() >= 3 {
            let parent = labels[1..].join(".");
            let wildcard = format!("*.{parent}");
            if let Some(&stage) = guard.get(&wildcard) {
                return stage;
            }
            if let Some(&stage) = guard.get(&parent) {
                return stage;
            }
        }
    }
    ctx.preferred_stage()
}

/// Recommends the best vdpi transport mode (`"proxy"`, `"tun"`, or `"packet"`) from
/// per-host Auto-Probe results.
///
/// - Suggests `"packet"` ONLY when at least one host exhibited direct TLS blocking and
///   pure-userspace stages failed on every blocked host.
/// - Suggests `"tun"` when direct TLS blocking was detected and pure-userspace stages
///   succeeded on at least one blocked host.
/// - Suggests `"proxy"` when no direct blocking was observed (clean network or offline).
pub fn recommend_auto_probe_mode(hosts: &[AutoProbeHostResult]) -> &'static str {
    let blocked_total = hosts.iter().filter(|h| h.direct_blocked).count();
    let blocked_recovered = hosts
        .iter()
        .filter(|h| h.direct_blocked && h.reachable)
        .count();

    if blocked_total > 0 && blocked_recovered == 0 {
        "packet"
    } else if blocked_recovered > 0 {
        "tun"
    } else {
        "proxy"
    }
}

fn select_report_winning_stage(hosts: &[AutoProbeHostResult]) -> (Option<u8>, Option<String>) {
    let pick_from = |only_blocked: bool| -> Option<(u8, String)> {
        let mut counts: HashMap<u8, (usize, u64, String)> = HashMap::new();
        for h in hosts {
            if !h.reachable || (only_blocked && !h.direct_blocked) {
                continue;
            }
            let Some(stage) = h.winning_stage else {
                continue;
            };
            let label = h
                .stage_label
                .clone()
                .unwrap_or_else(|| format!("Stage {stage}"));
            counts
                .entry(stage)
                .and_modify(|(count, min_lat, _)| {
                    *count += 1;
                    if h.latency_ms < *min_lat {
                        *min_lat = h.latency_ms;
                    }
                })
                .or_insert((1, h.latency_ms, label));
        }
        counts
            .into_iter()
            .max_by(|(sa, (ca, la, _)), (sb, (cb, lb, _))| {
                ca.cmp(cb).then_with(|| lb.cmp(la)).then_with(|| sb.cmp(sa))
            })
            .map(|(stage, (_, _, label))| (stage, label))
    };

    match pick_from(true).or_else(|| pick_from(false)) {
        Some((stage, label)) => (Some(stage), Some(label)),
        None => (None, None),
    }
}

fn build_auto_probe_detail(
    hosts: &[AutoProbeHostResult],
    recommended_mode: &str,
    winning_stage: Option<u8>,
    stage_label: Option<&str>,
) -> String {
    let total = hosts.len();
    let reachable = hosts.iter().filter(|h| h.reachable).count();
    let blocked = hosts.iter().filter(|h| h.direct_blocked).count();
    let stage_note = match (winning_stage, stage_label) {
        (Some(stage), Some(label)) => format!(" via Stage {stage} ({label})"),
        (Some(stage), None) => format!(" via Stage {stage}"),
        _ => String::new(),
    };
    match recommended_mode {
        "packet" => format!(
            "{blocked}/{total} probed hosts blocked directly and pure-userspace stages failed; consider Packet mode as last resort"
        ),
        "tun" => format!(
            "{reachable}/{total} hosts reachable ({blocked} direct-blocked recovered{stage_note}); TUN mode recommended"
        ),
        _ if reachable > 0 => format!(
            "{reachable}/{total} hosts reachable directly (no DPI blocking detected{stage_note}); Proxy mode is sufficient"
        ),
        _ => format!(
            "0/{total} hosts reachable (network or DNS unavailable; check connectivity before changing mode)"
        ),
    }
}

async fn connect_first_reachable(
    ctx: &EngineContext,
    addrs: &[SocketAddr],
    deadline: Instant,
) -> std::result::Result<(tokio::net::TcpStream, SocketAddr), String> {
    let mut last_err = String::from("no target addresses available");
    let candidates = addrs.len().min(3);
    for (idx, &addr) in addrs.iter().take(candidates).enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("TCP connect timed out (probe budget exhausted)".to_string());
        }
        let attempt_budget = if idx + 1 < candidates {
            remaining.min(Duration::from_millis(900))
        } else {
            remaining
        };
        match tokio::time::timeout(attempt_budget, ctx.connect_upstream_addr(addr)).await {
            Ok(Ok(stream)) => return Ok((stream, addr)),
            Ok(Err(e)) => {
                last_err = redact_urls_in_detail(&format!("TCP connect failed: {e}"));
            }
            Err(_) => {
                last_err = format!("TCP connect timed out ({}ms)", attempt_budget.as_millis());
            }
        }
    }
    Err(last_err)
}

async fn probe_direct_tls(
    ctx: &EngineContext,
    addrs: &[SocketAddr],
    client_hello: &[u8],
    deadline: Instant,
) -> DirectProbeOutcome {
    let start = Instant::now();
    let connect_deadline = (start + Duration::from_millis(1200)).min(deadline);
    let (mut stream, _addr) = match connect_first_reachable(ctx, addrs, connect_deadline).await {
        Ok(pair) => pair,
        Err(reason) => return DirectProbeOutcome::TcpFailed { reason },
    };

    let write_remaining = deadline.saturating_duration_since(Instant::now());
    if write_remaining.is_zero() {
        return DirectProbeOutcome::TlsBlocked {
            reason: "direct TLS write timed out".to_string(),
        };
    }
    match tokio::time::timeout(write_remaining, stream.write_all(client_hello)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return DirectProbeOutcome::TlsBlocked {
                reason: format!("direct TLS write failed: {e}"),
            };
        }
        Err(_) => {
            return DirectProbeOutcome::TlsBlocked {
                reason: "direct TLS write timed out".to_string(),
            };
        }
    }

    let read_remaining = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_millis(1500));
    if read_remaining.is_zero() {
        return DirectProbeOutcome::TlsBlocked {
            reason: "direct TLS handshake timed out".to_string(),
        };
    }

    let read_res = read_tls_server_hello_head(&mut stream, read_remaining).await;
    let latency_ms = start.elapsed().as_millis() as u64;
    match read_res {
        Ok(Ok((head, filled))) if is_tls_server_hello_head(&head, filled) => {
            DirectProbeOutcome::ServerHello { latency_ms }
        }
        Ok(Ok((head, filled))) if filled > 0 => DirectProbeOutcome::TlsBlocked {
            reason: format!(
                "unexpected direct reply (type=0x{:02x}, len={filled})",
                head[0]
            ),
        },
        Ok(Ok(_)) => DirectProbeOutcome::TlsBlocked {
            reason: "direct connection closed before ServerHello (likely DPI reset)".to_string(),
        },
        Ok(Err(e)) => DirectProbeOutcome::TlsBlocked {
            reason: format!("direct TLS read error: {e}"),
        },
        Err(_) => DirectProbeOutcome::TlsBlocked {
            reason: "direct TLS handshake timed out (likely DPI drop)".to_string(),
        },
    }
}

async fn probe_desync_tls(
    ctx: &EngineContext,
    host: &str,
    addrs: &[SocketAddr],
    client_hello: &[u8],
    deadline: Instant,
) -> DesyncProbeOutcome {
    let start = Instant::now();
    let connect_deadline = (start + Duration::from_millis(1400)).min(deadline);
    let (remote, remote_addr) = match connect_first_reachable(ctx, addrs, connect_deadline).await {
        Ok(pair) => pair,
        Err(reason) => {
            return DesyncProbeOutcome::Failed {
                latency_ms: start.elapsed().as_millis() as u64,
                detail: reason,
            };
        }
    };

    let write_remaining = deadline.saturating_duration_since(Instant::now());
    if write_remaining.is_zero() {
        return DesyncProbeOutcome::Failed {
            latency_ms: start.elapsed().as_millis() as u64,
            detail: "TLS handshake timed out (probe budget exhausted)".to_string(),
        };
    }

    let (mut client_side, engine_side) = tokio::io::duplex(32 * 1024);
    let relay_ctx = ctx.clone();
    let host_owned = host.to_string();
    let relay_task = tokio::spawn(async move {
        relay_ctx
            .relay_stream(engine_side, remote, Some(&host_owned), remote_addr)
            .await
    });
    let mut relay_guard = AbortOnDrop::new(relay_task);

    match tokio::time::timeout(write_remaining, client_side.write_all(client_hello)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return DesyncProbeOutcome::Failed {
                latency_ms: start.elapsed().as_millis() as u64,
                detail: format!("write probe failed: {e}"),
            };
        }
        Err(_) => {
            return DesyncProbeOutcome::Failed {
                latency_ms: start.elapsed().as_millis() as u64,
                detail: "write probe timed out".to_string(),
            };
        }
    }

    let read_remaining = deadline.saturating_duration_since(Instant::now());
    if read_remaining.is_zero() {
        return DesyncProbeOutcome::Failed {
            latency_ms: start.elapsed().as_millis() as u64,
            detail: "TLS handshake timed out (probe budget exhausted)".to_string(),
        };
    }

    let read_res = read_tls_server_hello_head(&mut client_side, read_remaining).await;
    let latency_ms = start.elapsed().as_millis() as u64;

    match read_res {
        Ok(Ok((head, filled))) if is_tls_server_hello_head(&head, filled) => {
            let _ = client_side.shutdown().await;
            tokio::task::yield_now().await;
            drop(client_side);

            // Allow `relay_stream` a brief window to finish recording the learned stage into
            // `adaptive_cache` before aborting the bidirectional relay loop.
            let drain_wait = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(60));
            if let Some(mut handle) = relay_guard.take() {
                if drain_wait.is_zero()
                    || tokio::time::timeout(drain_wait, &mut handle).await.is_err()
                {
                    handle.abort();
                    let _ = handle.await;
                }
            }

            if ctx.bypass.is_bypassed(Some(host), Some(remote_addr.ip())) {
                DesyncProbeOutcome::Reached {
                    winning_stage: None,
                    stage_label: None,
                    latency_ms,
                    detail: "TLS ServerHello via bypassed (direct)".to_string(),
                }
            } else {
                let learned = lookup_stage_for_host(ctx, host).await;
                let stage_num = learned.stage_number();
                let label = learned.label().to_string();
                DesyncProbeOutcome::Reached {
                    winning_stage: Some(stage_num),
                    stage_label: Some(label.clone()),
                    latency_ms,
                    detail: format!("TLS ServerHello via Stage {stage_num} ({label})"),
                }
            }
        }
        Ok(Ok((head, filled))) if filled > 0 => {
            drop(client_side);
            if let Some(handle) = relay_guard.take() {
                handle.abort();
                let _ = handle.await;
            }
            DesyncProbeOutcome::Failed {
                latency_ms,
                detail: format!("unexpected TLS reply (type=0x{:02x}, len={filled})", head[0]),
            }
        }
        Ok(Ok(_)) => {
            drop(client_side);
            if let Some(handle) = relay_guard.take() {
                handle.abort();
                let _ = handle.await;
            }
            DesyncProbeOutcome::Failed {
                latency_ms,
                detail: "connection closed before ServerHello (likely DPI reset)".to_string(),
            }
        }
        Ok(Err(e)) => {
            drop(client_side);
            if let Some(handle) = relay_guard.take() {
                handle.abort();
                let _ = handle.await;
            }
            DesyncProbeOutcome::Failed {
                latency_ms,
                detail: format!("TLS read error: {e}"),
            }
        }
        Err(_) => {
            drop(client_side);
            if let Some(handle) = relay_guard.take() {
                handle.abort();
                let _ = handle.await;
            }
            DesyncProbeOutcome::Failed {
                latency_ms,
                detail: "TLS handshake timed out (likely DPI drop)".to_string(),
            }
        }
    }
}

async fn probe_auto_host(
    ctx: &EngineContext,
    host: &str,
    port: u16,
    override_addr: Option<SocketAddr>,
    deadline: Instant,
) -> AutoProbeHostResult {
    let start = Instant::now();
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return AutoProbeHostResult {
            host: host.to_string(),
            reachable: false,
            winning_stage: None,
            stage_label: None,
            latency_ms: 0,
            direct_blocked: false,
            detail: "probe budget exhausted before DNS lookup".to_string(),
        };
    }

    let addrs: Vec<SocketAddr> = match override_addr {
        Some(addr) => vec![addr],
        None => {
            let dns_budget = remaining.min(Duration::from_millis(1600));
            match tokio::time::timeout(dns_budget, ctx.dns.resolve(host)).await {
                Ok(Ok(ips)) if !ips.is_empty() => ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect(),
                Ok(Ok(_)) => {
                    return AutoProbeHostResult {
                        host: host.to_string(),
                        reachable: false,
                        winning_stage: None,
                        stage_label: None,
                        latency_ms: start.elapsed().as_millis() as u64,
                        direct_blocked: false,
                        detail: "DNS returned no usable IP records".to_string(),
                    };
                }
                Ok(Err(e)) => {
                    return AutoProbeHostResult {
                        host: host.to_string(),
                        reachable: false,
                        winning_stage: None,
                        stage_label: None,
                        latency_ms: start.elapsed().as_millis() as u64,
                        direct_blocked: false,
                        detail: redact_urls_in_detail(&format!("DNS resolution failed: {e}")),
                    };
                }
                Err(_) => {
                    return AutoProbeHostResult {
                        host: host.to_string(),
                        reachable: false,
                        winning_stage: None,
                        stage_label: None,
                        latency_ms: start.elapsed().as_millis() as u64,
                        direct_blocked: false,
                        detail: format!("DNS resolution timed out ({}ms)", dns_budget.as_millis()),
                    };
                }
            }
        }
    };

    let ch = match build_real_tls_client_hello(host) {
        Ok(bytes) => bytes,
        Err(e) => {
            return AutoProbeHostResult {
                host: host.to_string(),
                reachable: false,
                winning_stage: None,
                stage_label: None,
                latency_ms: start.elapsed().as_millis() as u64,
                direct_blocked: false,
                detail: format!("ClientHello build failed: {e}"),
            };
        }
    };

    let (direct, desync) = tokio::join!(
        probe_direct_tls(ctx, &addrs, &ch, deadline),
        probe_desync_tls(ctx, host, &addrs, &ch, deadline),
    );

    match (direct, desync) {
        (
            DirectProbeOutcome::ServerHello { .. },
            DesyncProbeOutcome::Reached {
                winning_stage,
                stage_label,
                latency_ms,
                detail,
            },
        ) => AutoProbeHostResult {
            host: host.to_string(),
            reachable: true,
            winning_stage,
            stage_label,
            latency_ms,
            direct_blocked: false,
            detail: format!("direct ok; {detail}"),
        },
        (
            DirectProbeOutcome::ServerHello { latency_ms },
            DesyncProbeOutcome::Failed {
                detail: desync_err, ..
            },
        ) => AutoProbeHostResult {
            host: host.to_string(),
            reachable: true,
            winning_stage: None,
            stage_label: None,
            latency_ms,
            direct_blocked: false,
            detail: format!("direct TLS ServerHello ok (desync probe failed: {desync_err})"),
        },
        (
            DirectProbeOutcome::TlsBlocked { reason },
            DesyncProbeOutcome::Reached {
                winning_stage,
                stage_label,
                latency_ms,
                detail,
            },
        ) => AutoProbeHostResult {
            host: host.to_string(),
            reachable: true,
            winning_stage,
            stage_label,
            latency_ms,
            direct_blocked: true,
            detail: format!("direct blocked ({reason}); recovered: {detail}"),
        },
        (
            DirectProbeOutcome::TlsBlocked { reason },
            DesyncProbeOutcome::Failed { latency_ms, detail },
        ) => AutoProbeHostResult {
            host: host.to_string(),
            reachable: false,
            winning_stage: None,
            stage_label: None,
            latency_ms,
            direct_blocked: true,
            detail: format!("direct blocked ({reason}); userspace desync failed ({detail})"),
        },
        (
            DirectProbeOutcome::TcpFailed { .. },
            DesyncProbeOutcome::Reached {
                winning_stage,
                stage_label,
                latency_ms,
                detail,
            },
        ) => AutoProbeHostResult {
            host: host.to_string(),
            reachable: true,
            winning_stage,
            stage_label,
            latency_ms,
            direct_blocked: false,
            detail,
        },
        (
            DirectProbeOutcome::TcpFailed { reason },
            DesyncProbeOutcome::Failed { latency_ms, .. },
        ) => AutoProbeHostResult {
            host: host.to_string(),
            reachable: false,
            winning_stage: None,
            stage_label: None,
            latency_ms,
            direct_blocked: false,
            detail: reason,
        },
    }
}

async fn run_auto_probe_inner(
    cfg: &RuntimeConfig,
    binder: Option<Arc<dyn vdpi_core::binder::OutboundBinder>>,
    targets: &[AutoProbeTarget],
    budget: Duration,
    cache_path: Option<PathBuf>,
) -> AutoProbeReport {
    let probe_start = Instant::now();
    let hard_deadline = probe_start + budget;
    let margin = (budget / 10).min(Duration::from_millis(60));
    let work_deadline = probe_start + budget.saturating_sub(margin);

    let mut probe_cfg = cfg.clone();
    probe_cfg.quiet = true;
    let max_connect = (budget / 2)
        .max(Duration::from_millis(200))
        .min(Duration::from_millis(1500));
    if probe_cfg.connect_timeout > max_connect || probe_cfg.connect_timeout.is_zero() {
        probe_cfg.connect_timeout = max_connect;
    }
    if binder.is_some() {
        probe_cfg.disable_system_dns_fallback = true;
    }

    let ctx = match EngineContext::new_with_binder(probe_cfg, binder) {
        Ok(c) => c,
        Err(e) => {
            return AutoProbeReport {
                ok: false,
                hosts: Vec::new(),
                recommended_mode: "proxy".to_string(),
                elapsed_ms: probe_start.elapsed().as_millis() as u64,
                winning_stage: None,
                stage_label: None,
                detail: redact_urls_in_detail(&format!("failed to initialize engine: {e}")),
            };
        }
    };

    if let Some(path) = cache_path {
        let attach_budget = hard_deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(200));
        if !attach_budget.is_zero() {
            let _ = tokio::time::timeout(attach_budget, ctx.attach_cache_file(path)).await;
        }
    }

    let mut tasks: JoinSet<(usize, AutoProbeHostResult)> = JoinSet::new();
    for (idx, target) in targets.iter().enumerate() {
        let ctx_clone = ctx.clone();
        let host = target.host.clone();
        let port = target.port;
        let override_addr = target.override_addr;
        tasks.spawn(async move {
            let result =
                probe_auto_host(&ctx_clone, &host, port, override_addr, work_deadline).await;
            (idx, result)
        });
    }

    let mut slots: Vec<Option<AutoProbeHostResult>> = vec![None; targets.len()];
    loop {
        let remaining = hard_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, tasks.join_next()).await {
            Ok(Some(Ok((idx, result)))) => {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = Some(result);
                }
            }
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_) => break,
        }
    }
    tasks.abort_all();

    let fallback_elapsed = probe_start.elapsed().as_millis() as u64;
    let hosts: Vec<AutoProbeHostResult> = targets
        .iter()
        .zip(slots)
        .map(|(target, slot)| {
            slot.unwrap_or_else(|| AutoProbeHostResult {
                host: target.host.clone(),
                reachable: false,
                winning_stage: None,
                stage_label: None,
                latency_ms: fallback_elapsed,
                direct_blocked: false,
                detail: format!("probe timed out ({}ms budget)", budget.as_millis()),
            })
        })
        .collect();

    if hosts
        .iter()
        .any(|h| h.reachable && h.winning_stage.is_some())
        && ctx.has_cache_file().await
    {
        let flush_budget = hard_deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(200));
        if !flush_budget.is_zero() {
            let _ = tokio::time::timeout(flush_budget, ctx.flush_persisted_cache()).await;
        }
    }

    let recommended_mode = recommend_auto_probe_mode(&hosts);
    let (winning_stage, stage_label) = select_report_winning_stage(&hosts);
    let ok = !hosts.is_empty() && hosts.iter().any(|h| h.reachable) && recommended_mode != "packet";
    let detail = build_auto_probe_detail(
        &hosts,
        recommended_mode,
        winning_stage,
        stage_label.as_deref(),
    );

    AutoProbeReport {
        ok,
        hosts,
        recommended_mode: recommended_mode.to_string(),
        elapsed_ms: probe_start.elapsed().as_millis() as u64,
        winning_stage,
        stage_label,
        detail,
    }
}

/// Runs a fast (~5s hard wall-clock budget), 100% local ISP Auto-Probe across representative
/// TLS targets using `vdpi-core`'s adaptive desync engine and DoH resolver, recording any
/// winning adaptive stages into the local adaptive cache.
pub async fn run_auto_probe(cfg: &RuntimeConfig) -> AutoProbeReport {
    run_auto_probe_with_binder(cfg, None).await
}

/// Runs a fast (~5s hard wall-clock budget), 100% local ISP Auto-Probe with an optional
/// outbound socket [`vdpi_core::binder::OutboundBinder`] so Desktop TUN, Android `VpnService`,
/// and iOS `NEPacketTunnelProvider` can route probe sockets directly out the physical uplink.
pub async fn run_auto_probe_with_binder(
    cfg: &RuntimeConfig,
    binder: Option<Arc<dyn vdpi_core::binder::OutboundBinder>>,
) -> AutoProbeReport {
    let targets: Vec<AutoProbeTarget> = AUTO_PROBE_TARGETS
        .iter()
        .map(|&host| AutoProbeTarget {
            host: host.to_string(),
            port: 443,
            override_addr: None,
        })
        .collect();
    run_auto_probe_inner(
        cfg,
        binder,
        &targets,
        AUTO_PROBE_BUDGET,
        vdpi_core::desync::default_desktop_cache_path(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn real_tls_client_hello_completes_server_hello_against_rustls_server() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["doctor.test".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(sock).await;
        });

        let mut runtime_cfg = TunnelConfig::default().into_runtime_config();
        runtime_cfg.patterns = vec!["doctor\\.test$".into()];
        let ctx = EngineContext::new(runtime_cfg).unwrap();
        let remote = ctx.connect_upstream_addr(addr).await.unwrap();
        let check = probe_connected_tls_target(
            &ctx,
            "Local TLS",
            "doctor.test",
            addr.to_string(),
            remote,
            addr,
            Instant::now(),
        )
        .await;
        let _ = srv.await;

        assert!(check.passed, "expected TLS ServerHello to pass: {check:?}");
        assert!(check.detail.contains("TLS ServerHello"));
    }

    #[test]
    fn redact_dns_addr_masks_custom_doh_paths_and_queries() {
        assert_eq!(redact_dns_addr("1.1.1.1"), "1.1.1.1");
        assert_eq!(
            redact_dns_addr("2606:4700:4700::1111"),
            "2606:4700:4700::1111"
        );
        assert_eq!(
            redact_dns_addr("https://dns.nextdns.io/abc123"),
            "https://dns.nextdns.io/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("https://dns.nextdns.io/abc123/My-Desktop?foo=bar"),
            "https://dns.nextdns.io/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("https://freedns.controld.com/p2"),
            "https://freedns.controld.com/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("HTTPS://dns.nextdns.io?token=secret"),
            "https://dns.nextdns.io/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("https://user:pass@dns.example.com/secret-id"),
            "https://dns.example.com/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("https://[2606:4700:4700::1111]/dns-query"),
            "https://[2606:4700:4700::1111]/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("https://dns.nextdns.io"),
            "https://dns.nextdns.io"
        );
        assert_eq!(
            redact_dns_addr("https://dns.nextdns.io/"),
            "https://dns.nextdns.io"
        );
    }

    #[test]
    fn redact_dns_addr_handles_ipv6_bracketed_and_malformed_urls() {
        assert_eq!(
            redact_dns_addr("https://[2606:4700:4700::1111]/secret-token?k=v"),
            "https://[2606:4700:4700::1111]/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("https://[2606:4700:4700::1111]:8443/secret-token?k=v"),
            "https://[2606:4700:4700::1111]:8443/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("HTTPS://user:pass@[2606:4700:4700::1111]:8443/secret-token#frag"),
            "https://[2606:4700:4700::1111]:8443/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("https://[2606:4700:4700::1111]"),
            "https://[2606:4700:4700::1111]"
        );
        assert_eq!(
            redact_dns_addr("https://[2606:4700:4700::1111]/"),
            "https://[2606:4700:4700::1111]"
        );
        assert_eq!(
            redact_dns_addr("https://[2606:4700:4700::1111]?token=secret"),
            "https://[2606:4700:4700::1111]/[redacted]"
        );

        let malformed = [
            "https://",
            "https:///secret-token",
            "https://?token=secret",
            "https://user:secret@",
            "https://user:secret@/path",
            "https://[2606:4700:4700::1111/secret-token",
            "https://[not-ipv6-secret]/dns-query",
            "https://[2606:4700:4700::1111]extra-secret/dns-query",
            "https://[2606:4700:4700::1111]:notaport/secret",
            "https://dns.nextdns.io:secret-token/path",
            "https://dns.nextdns.io\\secret-token",
            "https://2606:4700:4700::1111/secret-token",
            "https://dns.nextdns.io secret-token",
        ];
        for raw in malformed {
            let redacted = redact_dns_addr(raw);
            assert_eq!(
                redacted, "https://[redacted]",
                "expected malformed URL {raw:?} to collapse to https://[redacted]"
            );
            assert!(!redacted.contains("secret"));
            assert!(!redacted.contains("notaport"));
        }
    }

    #[test]
    fn redact_urls_in_detail_masks_embedded_doh_urls_in_errors() {
        assert_eq!(
            redact_urls_in_detail("DNS resolution timed out (8s)"),
            "DNS resolution timed out (8s)"
        );
        assert_eq!(
            redact_urls_in_detail(
                "error sending request for url (https://dns.nextdns.io/abc123/My-Phone?token=xyz): connection refused"
            ),
            "error sending request for url (https://dns.nextdns.io/[redacted]): connection refused"
        );
        assert_eq!(
            redact_urls_in_detail(
                "HTTP status server error (500) for url (https://[2606:4700:4700::1111]/secret-token?k=v): upstream failed"
            ),
            "HTTP status server error (500) for url (https://[2606:4700:4700::1111]/[redacted]): upstream failed"
        );
        assert_eq!(
            redact_urls_in_detail(
                "error sending request for url (https://[2606:4700:4700::1111]): connection reset"
            ),
            "error sending request for url (https://[2606:4700:4700::1111]): connection reset"
        );
        assert_eq!(
            redact_urls_in_detail(
                "error sending request for url (https://[2606:4700:4700::1111]:8443/secret-token): timeout"
            ),
            "error sending request for url (https://[2606:4700:4700::1111]:8443/[redacted]): timeout"
        );
        assert_eq!(
            redact_urls_in_detail(
                "DoH failed for 'HTTPS://user:pass@dns.nextdns.io/prof1?a=1', fallback <https://[2606:4700:4700::1111]/prof2>."
            ),
            "DoH failed for 'https://dns.nextdns.io/[redacted]', fallback <https://[2606:4700:4700::1111]/[redacted]>."
        );
        assert_eq!(
            redact_urls_in_detail(
                "invalid DoH endpoint (https://[bad-ipv6/secret-token): parse error"
            ),
            "invalid DoH endpoint (https://[redacted]): parse error"
        );
        assert_eq!(
            redact_urls_in_detail(
                "invalid DoH endpoint (https:///top-secret): empty host"
            ),
            "invalid DoH endpoint (https://[redacted]): empty host"
        );
        assert_eq!(
            redact_urls_in_detail(
                "bağlantı hatası (https://dns.nextdns.io/gizli?k=1): reddedildi"
            ),
            "bağlantı hatası (https://dns.nextdns.io/[redacted]): reddedildi"
        );
    }

    #[test]
    fn redact_dns_addr_and_detail_mask_http_and_https_urls() {
        assert_eq!(
            redact_dns_addr("http://user:pass@proxy.local:8080/secret?k=v"),
            "http://proxy.local:8080/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("HTTP://dns.example.com/profile123"),
            "http://dns.example.com/[redacted]"
        );
        assert_eq!(
            redact_dns_addr("http://[2606:4700:4700::1111]:8080/secret"),
            "http://[2606:4700:4700::1111]:8080/[redacted]"
        );
        assert_eq!(redact_dns_addr("http://example.com"), "http://example.com");
        assert_eq!(redact_dns_addr("http://example.com/"), "http://example.com");
        assert_eq!(redact_dns_addr("http://"), "http://[redacted]");
        assert_eq!(redact_dns_addr("http:///secret-path"), "http://[redacted]");
        assert_eq!(
            redact_dns_addr("http://user:secret@/path"),
            "http://[redacted]"
        );

        assert_eq!(
            redact_urls_in_detail(
                "proxy connect error for url (http://user:secret@proxy.example.com:8080/auth?k=1): refused"
            ),
            "proxy connect error for url (http://proxy.example.com:8080/[redacted]): refused"
        );
        assert_eq!(
            redact_urls_in_detail(
                "mixed HTTP://alice:pw@a.test/tok1, fallback <https://bob:pw@b.test/tok2>."
            ),
            "mixed http://a.test/[redacted], fallback <https://b.test/[redacted]>."
        );
        assert_eq!(
            redact_urls_in_detail("bad endpoint (http:///top-secret): parse error"),
            "bad endpoint (http://[redacted]): parse error"
        );
    }

    #[tokio::test]
    async fn probe_connected_tls_target_reports_bypassed_direct_when_host_is_bypassed() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["doctor.test".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(sock).await;
        });

        let mut runtime_cfg = TunnelConfig {
            bypass_domains: vec!["doctor.test".into()],
            ..Default::default()
        }
        .into_runtime_config();
        runtime_cfg.patterns = vec!["doctor\\.test$".into()];
        let ctx = EngineContext::new(runtime_cfg).unwrap();
        let remote = ctx.connect_upstream_addr(addr).await.unwrap();
        let check = probe_connected_tls_target(
            &ctx,
            "Bypassed TLS",
            "doctor.test",
            addr.to_string(),
            remote,
            addr,
            Instant::now(),
        )
        .await;
        let _ = srv.await;

        assert!(check.passed, "expected bypassed TLS ServerHello to pass: {check:?}");
        assert!(
            check.detail.contains("bypassed (direct)"),
            "expected bypassed attribution, got: {}",
            check.detail
        );
        assert!(
            !check.detail.contains("Stage "),
            "bypassed host must not misattribute preferred stage: {}",
            check.detail
        );
    }

    #[tokio::test]
    async fn run_doctor_with_binder_routes_outbound_probes_through_binder() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct CountingRejectBinder(Arc<AtomicUsize>);

        impl vdpi_core::binder::OutboundBinder for CountingRejectBinder {
            fn bind_socket(
                &self,
                _sock: socket2::SockRef<'_>,
                _is_ipv4: bool,
            ) -> std::io::Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "synthetic binder reject",
                ))
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let binder: Arc<dyn vdpi_core::binder::OutboundBinder> =
            Arc::new(CountingRejectBinder(Arc::clone(&calls)));
        let cfg = TunnelConfig {
            dns_addr: "1.1.1.1".into(),
            enable_doh: true,
            ..Default::default()
        };

        let report = tokio::time::timeout(
            Duration::from_secs(5),
            run_doctor_with_binder(&cfg, Some(binder)),
        )
        .await
        .expect("run_doctor_with_binder should fail fast when binder rejects");

        assert!(!report.ok);
        assert_eq!(report.checks.len(), 4);
        assert!(
            calls.load(Ordering::SeqCst) > 0,
            "expected doctor probes to invoke OutboundBinder"
        );
    }

    #[test]
    fn auto_probe_report_serializes_and_roundtrips_all_fields() {
        let report = AutoProbeReport {
            ok: true,
            hosts: vec![
                AutoProbeHostResult {
                    host: "discord.com".to_string(),
                    reachable: true,
                    winning_stage: Some(2),
                    stage_label: Some("OobSniDesync".to_string()),
                    latency_ms: 145,
                    direct_blocked: true,
                    detail: "direct blocked (reset); recovered: Stage 2 (OobSniDesync)".to_string(),
                },
                AutoProbeHostResult {
                    host: "gateway.discord.gg".to_string(),
                    reachable: true,
                    winning_stage: Some(1),
                    stage_label: Some("ComboMultiRecord".to_string()),
                    latency_ms: 92,
                    direct_blocked: false,
                    detail: "direct ok; TLS ServerHello via Stage 1 (ComboMultiRecord)".to_string(),
                },
                AutoProbeHostResult {
                    host: "www.roblox.com".to_string(),
                    reachable: false,
                    winning_stage: None,
                    stage_label: None,
                    latency_ms: 4950,
                    direct_blocked: true,
                    detail: "direct blocked (drop); userspace desync failed (timeout)".to_string(),
                },
            ],
            recommended_mode: "tun".to_string(),
            elapsed_ms: 1480,
            winning_stage: Some(2),
            stage_label: Some("OobSniDesync".to_string()),
            detail: "2/3 hosts reachable (2 direct-blocked recovered via Stage 2 (OobSniDesync)); TUN mode recommended".to_string(),
        };

        let val = serde_json::to_value(&report).unwrap();
        assert_eq!(val["ok"].as_bool(), Some(true));
        assert_eq!(val["recommended_mode"].as_str(), Some("tun"));
        assert_eq!(val["elapsed_ms"].as_u64(), Some(1480));
        assert_eq!(val["winning_stage"].as_u64(), Some(2));
        assert_eq!(val["stage_label"].as_str(), Some("OobSniDesync"));
        assert!(val["detail"].as_str().is_some());

        let hosts = val["hosts"].as_array().unwrap();
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0]["host"].as_str(), Some("discord.com"));
        assert_eq!(hosts[0]["reachable"].as_bool(), Some(true));
        assert_eq!(hosts[0]["winning_stage"].as_u64(), Some(2));
        assert_eq!(hosts[0]["stage_label"].as_str(), Some("OobSniDesync"));
        assert_eq!(hosts[0]["latency_ms"].as_u64(), Some(145));
        assert_eq!(hosts[0]["direct_blocked"].as_bool(), Some(true));
        assert!(hosts[0]["detail"].as_str().unwrap().contains("OobSniDesync"));

        assert!(hosts[2]["winning_stage"].is_null());
        assert!(hosts[2]["stage_label"].is_null());
        assert_eq!(hosts[2]["reachable"].as_bool(), Some(false));
        assert_eq!(hosts[2]["direct_blocked"].as_bool(), Some(true));

        let raw = serde_json::to_string(&report).unwrap();
        let decoded: AutoProbeReport = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded, report);
    }

    #[test]
    fn recommend_auto_probe_mode_suggests_packet_only_when_userspace_fails_on_blocked_hosts() {
        let host = |name: &str,
                    reachable: bool,
                    direct_blocked: bool,
                    stage: Option<u8>,
                    label: Option<&str>,
                    latency_ms: u64| AutoProbeHostResult {
            host: name.to_string(),
            reachable,
            winning_stage: stage,
            stage_label: label.map(str::to_string),
            latency_ms,
            direct_blocked,
            detail: String::new(),
        };

        // Empty or offline networks must never recommend Packet mode.
        assert_eq!(recommend_auto_probe_mode(&[]), "proxy");
        assert_eq!(select_report_winning_stage(&[]), (None, None));

        let offline = vec![
            host("discord.com", false, false, None, None, 1600),
            host("www.roblox.com", false, false, None, None, 1600),
        ];
        assert_eq!(recommend_auto_probe_mode(&offline), "proxy");

        // Clean uncensored ISP recommends lightweight Proxy mode.
        let clean = vec![
            host("discord.com", true, false, Some(1), Some("ComboMultiRecord"), 80),
            host("www.roblox.com", true, false, Some(1), Some("ComboMultiRecord"), 95),
        ];
        assert_eq!(recommend_auto_probe_mode(&clean), "proxy");
        assert_eq!(
            select_report_winning_stage(&clean),
            (Some(1), Some("ComboMultiRecord".to_string()))
        );

        // Censored ISP recovered by pure-userspace stages recommends TUN, never Packet.
        let recovered = vec![
            host("discord.com", true, true, Some(5), Some("DeepRecordStorm"), 210),
            host("gateway.discord.gg", true, true, Some(5), Some("DeepRecordStorm"), 190),
            host("www.roblox.com", true, false, Some(1), Some("ComboMultiRecord"), 70),
        ];
        assert_eq!(recommend_auto_probe_mode(&recovered), "tun");
        assert_eq!(
            select_report_winning_stage(&recovered),
            (Some(5), Some("DeepRecordStorm".to_string()))
        );

        // Partial recovery on blocked hosts still prefers TUN over last-resort Packet mode.
        let partial = vec![
            host("discord.com", true, true, Some(9), Some("StageNine"), 260),
            host("www.roblox.com", false, true, None, None, 4900),
        ];
        assert_eq!(recommend_auto_probe_mode(&partial), "tun");

        // All blocked hosts failed pure-userspace stages -> suggest Packet mode.
        let strict_all = vec![
            host("discord.com", false, true, None, None, 4900),
            host("gateway.discord.gg", false, true, None, None, 4900),
        ];
        assert_eq!(recommend_auto_probe_mode(&strict_all), "packet");
        assert_eq!(select_report_winning_stage(&strict_all), (None, None));

        // Even if an unblocked control host succeeds, total userspace failure on blocked hosts
        // still recommends Packet mode.
        let strict_mixed = vec![
            host("discord.com", false, true, None, None, 4900),
            host("www.roblox.com", true, false, Some(1), Some("ComboMultiRecord"), 85),
        ];
        assert_eq!(recommend_auto_probe_mode(&strict_mixed), "packet");
    }

    #[tokio::test]
    async fn run_auto_probe_bounds_wall_clock_time_on_stalled_targets() {
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();

        let stall1 = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener1.accept().await {
                held.push(sock);
            }
        });
        let stall2 = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener2.accept().await {
                held.push(sock);
            }
        });

        let cfg = RuntimeConfig {
            patterns: vec!["stall[12]\\.test$".into()],
            ..RuntimeConfig::default()
        };
        let targets = vec![
            AutoProbeTarget {
                host: "stall1.test".to_string(),
                port: addr1.port(),
                override_addr: Some(addr1),
            },
            AutoProbeTarget {
                host: "stall2.test".to_string(),
                port: addr2.port(),
                override_addr: Some(addr2),
            },
        ];

        let budget = Duration::from_millis(350);
        let started = Instant::now();
        let report = run_auto_probe_inner(&cfg, None, &targets, budget, None).await;
        let wall = started.elapsed();

        stall1.abort();
        stall2.abort();

        assert!(
            wall < Duration::from_millis(1200),
            "expected stalled auto-probe to stay bounded near {:?}, took {:?}",
            budget,
            wall
        );
        assert!(report.elapsed_ms < 1200);
        assert!(!report.ok);
        assert_eq!(report.hosts.len(), 2);
        assert_eq!(report.recommended_mode, "packet");
        for host in &report.hosts {
            assert!(!host.reachable);
            assert!(host.direct_blocked);
            assert_eq!(host.winning_stage, None);
            assert_eq!(host.stage_label, None);
        }
    }

    #[tokio::test]
    async fn run_auto_probe_recovers_dpi_blocked_host_and_records_adaptive_cache() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "vdpi-auto-probe-cache-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache_file = dir.join("adaptive-cache.json");

        let full_ch = build_real_tls_client_hello("probe.test").unwrap();
        let full_ch_len = full_ch.len();
        let full_payload_len = u16::from_be_bytes([full_ch[3], full_ch[4]]) as usize;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let desync_attempts = Arc::new(AtomicUsize::new(0));
        let srv_attempts = Arc::clone(&desync_attempts);

        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let attempts = Arc::clone(&srv_attempts);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n < 5 || buf[0] != 0x16 {
                        return;
                    }
                    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    // Drop unmodified single-write direct ClientHello (simulate DPI RST).
                    if n >= full_ch_len && rec_len == full_payload_len {
                        return;
                    }
                    // Reject first desync attempt once so EngineContext escalates and persists
                    // a learned host override into the adaptive cache.
                    if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        return;
                    }
                    let mut server_hello = [0u8; 45];
                    server_hello[0] = 0x16;
                    server_hello[1] = 0x03;
                    server_hello[2] = 0x03;
                    server_hello[3] = 0x00;
                    server_hello[4] = 40;
                    server_hello[5] = 0x02;
                    server_hello[6] = 0x00;
                    server_hello[7] = 0x00;
                    server_hello[8] = 36;
                    server_hello[9] = 0x03;
                    server_hello[10] = 0x03;
                    let _ = sock.write_all(&server_hello).await;
                    let _ = sock.flush().await;
                    let mut drain = [0u8; 64];
                    let _ = tokio::time::timeout(Duration::from_millis(200), sock.read(&mut drain))
                        .await;
                });
            }
        });

        let cfg = RuntimeConfig {
            patterns: vec!["probe\\.test$".into()],
            ..RuntimeConfig::default()
        };
        let targets = vec![AutoProbeTarget {
            host: "probe.test".to_string(),
            port: addr.port(),
            override_addr: Some(addr),
        }];

        let report = run_auto_probe_inner(
            &cfg,
            None,
            &targets,
            Duration::from_secs(3),
            Some(cache_file.clone()),
        )
        .await;

        server.abort();

        assert!(report.ok, "expected DPI-blocked probe to recover: {report:?}");
        assert_eq!(report.recommended_mode, "tun");
        assert_eq!(report.hosts.len(), 1);
        let h = &report.hosts[0];
        assert_eq!(h.host, "probe.test");
        assert!(h.reachable);
        assert!(h.direct_blocked);
        assert!(h.winning_stage.is_some());
        assert!(h.stage_label.is_some());
        assert_eq!(report.winning_stage, h.winning_stage);
        assert_eq!(report.stage_label, h.stage_label);
        assert!(
            cache_file.exists(),
            "expected winning adaptive stage to be persisted to local cache"
        );

        let verify_ctx = EngineContext::new(cfg).unwrap();
        verify_ctx.attach_cache_file(cache_file).await;
        assert!(
            verify_ctx.learned_host_count().await >= 1,
            "expected persisted adaptive cache to contain learned probe host"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_auto_probe_with_binder_routes_probes_through_binder_and_never_suggests_packet_offline(
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct CountingRejectBinder(Arc<AtomicUsize>);

        impl vdpi_core::binder::OutboundBinder for CountingRejectBinder {
            fn bind_socket(
                &self,
                _sock: socket2::SockRef<'_>,
                _is_ipv4: bool,
            ) -> std::io::Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "synthetic binder reject",
                ))
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let binder: Arc<dyn vdpi_core::binder::OutboundBinder> =
            Arc::new(CountingRejectBinder(Arc::clone(&calls)));
        let cfg = RuntimeConfig {
            dns_addr: "1.1.1.1".into(),
            enable_doh: true,
            ..RuntimeConfig::default()
        };

        let report = tokio::time::timeout(
            AUTO_PROBE_BUDGET + Duration::from_secs(1),
            run_auto_probe_with_binder(&cfg, Some(binder)),
        )
        .await
        .expect("run_auto_probe_with_binder should finish within hard budget");

        assert!(!report.ok);
        assert_eq!(report.hosts.len(), AUTO_PROBE_TARGETS.len());
        assert_eq!(report.recommended_mode, "proxy");
        assert!(report.elapsed_ms <= AUTO_PROBE_BUDGET.as_millis() as u64 + 500);
        assert!(
            calls.load(Ordering::SeqCst) > 0,
            "expected auto-probe to invoke OutboundBinder"
        );
        for host in &report.hosts {
            assert!(!host.reachable);
            assert!(!host.direct_blocked);
        }
    }
}
