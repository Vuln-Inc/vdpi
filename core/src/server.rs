use crate::desync::EngineContext;
use crate::lan_share::{
    detect_primary_lan_ipv4, is_allowed_lan_peer, is_health_peer_allowed, is_health_request_path,
    is_loopback_target_host,
};
use crate::proxy::http::{handle_http_client, parse_authority};
use crate::proxy::socks::{handle_socks4_client, handle_socks5_client};
use anyhow::{Context, Result};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub const REPOSITORY_URL: &str = "https://github.com/Vuln-Inc/vdpi";
const PRIMARY_FALLBACK_PORTS: &[u16] = &[18080, 18081, 18082, 28080, 38080, 48080];
const SOCKS_FALLBACK_PORTS: &[u16] = &[11080, 11081, 11082, 21080, 31080, 41080];
const MAX_CLIENT_SESSIONS: usize = 2048;
const MAX_OVERLOAD_RESPONDERS: usize = 64;
const OVERLOAD_PEEK_TIMEOUT: Duration = Duration::from_millis(50);
const OVERLOAD_RESPONSE_TIMEOUT: Duration = Duration::from_millis(500);
const HTTP_403_RESPONSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_503_RESPONSE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn effective_bind_ip(ctx: &EngineContext) -> IpAddr {
    if ctx.config.lan_share {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        ctx.config.addr
    }
}

pub struct BoundListeners {
    pub primary_listener: TcpListener,
    pub primary_addr: SocketAddr,
    pub socks_listener: Option<TcpListener>,
    pub socks_addr: Option<SocketAddr>,
}

/// Binds the primary protocol-autodetecting listener (HTTP + HTTPS CONNECT + SOCKS5 + SOCKS4a)
/// and optional dedicated SOCKS5 listener, automatically rotating to a free port if the
/// requested port is already in use or reserved (e.g. Windows Hyper-V/WSL2 excluded ranges).
///
/// When `ctx.config.lan_share` is `true`, both listeners bind on `0.0.0.0` while preserving
/// configured ports; per-connection RFC 1918 / loopback ACL enforcement is performed on accept.
/// When `ctx.config.lan_share` is `false`, the configured loopback address is preserved identically.
pub fn bind_listeners(ctx: &EngineContext) -> Result<BoundListeners> {
    let bind_ip = effective_bind_ip(ctx);
    let (primary_listener, primary_addr) = bind_with_port_rotation(
        bind_ip,
        ctx.config.port,
        PRIMARY_FALLBACK_PORTS,
        None,
    )
    .with_context(|| {
        format!(
            "failed to bind primary listener on {}:{}",
            bind_ip, ctx.config.port
        )
    })?;

    if ctx.config.port == 0 {
        debug!(
            actual = primary_addr.port(),
            addr = %primary_addr,
            "bound primary listener on ephemeral port"
        );
    } else if primary_addr.port() != ctx.config.port {
        warn!(
            requested = ctx.config.port,
            actual = primary_addr.port(),
            "primary port unavailable; automatically rotated to {}",
            primary_addr
        );
    }

    let mut socks_listener = None;
    let mut socks_addr = None;

    if let Some(sp) = ctx.config.socks_port {
        match bind_with_port_rotation(
            bind_ip,
            sp,
            SOCKS_FALLBACK_PORTS,
            Some(primary_addr.port()),
        ) {
            Ok((listener, addr)) => {
                if sp == 0 {
                    debug!(
                        actual = addr.port(),
                        addr = %addr,
                        "bound SOCKS5 listener on ephemeral port"
                    );
                } else if addr.port() != sp {
                    warn!(
                        requested = sp,
                        actual = addr.port(),
                        "SOCKS5 port unavailable; automatically rotated to {}",
                        addr
                    );
                }
                socks_addr = Some(addr);
                socks_listener = Some(listener);
            }
            Err(e) => {
                warn!(
                    addr = %SocketAddr::new(bind_ip, sp),
                    error = %e,
                    "could not bind dedicated SOCKS5 port; SOCKS5 remains available via protocol auto-detection on primary port"
                );
            }
        }
    }

    Ok(BoundListeners {
        primary_listener,
        primary_addr,
        socks_listener,
        socks_addr,
    })
}

fn bind_with_port_rotation(
    ip: IpAddr,
    requested_port: u16,
    extra_fallbacks: &[u16],
    exclude_port: Option<u16>,
) -> std::io::Result<(TcpListener, SocketAddr)> {
    if requested_port == 0 {
        let listener = bind_reuse_tcp(SocketAddr::new(ip, 0))?;
        let addr = listener.local_addr()?;
        return Ok((listener, addr));
    }

    let mut candidates = Vec::with_capacity(28);
    candidates.push(requested_port);
    for delta in 1u16..=20 {
        if let Some(p) = requested_port.checked_add(delta) {
            if p != 0 && !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    }
    for &p in extra_fallbacks {
        if p != 0 && !candidates.contains(&p) {
            candidates.push(p);
        }
    }
    // Ultimate OS-assigned free port fallback so vdpi never crashes on port exhaustion.
    candidates.push(0);

    let mut last_err = None;
    for port in candidates {
        if port != 0 && exclude_port == Some(port) {
            continue;
        }
        match bind_reuse_tcp(SocketAddr::new(ip, port)) {
            Ok(listener) => {
                let bound_addr = listener.local_addr()?;
                return Ok((listener, bound_addr));
            }
            Err(e) if matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) => {
                debug!(%ip, port, error = %e, "port busy or reserved; trying next port");
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(ErrorKind::AddrInUse, "all candidate ports unavailable")
    }))
}

#[cfg(windows)]
fn set_exclusive_addr_use(sock: &Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
    };

    let enable: i32 = 1;
    // SAFETY: `sock` owns a valid WinSock handle, and `enable` is a valid 4-byte BOOL option value.
    let rc = unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&enable as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(unsafe {
            WSAGetLastError()
        }));
    }
    Ok(())
}

fn bind_reuse_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(windows)]
    set_exclusive_addr_use(&sock)?;
    #[cfg(not(windows))]
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

/// Runs the bound proxy listeners until `shutdown_rx` signals `true`.
pub async fn serve_until_shutdown(
    listeners: BoundListeners,
    ctx: EngineContext,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    if !ctx.config.quiet {
        let primary = listeners
            .primary_listener
            .local_addr()
            .unwrap_or(listeners.primary_addr);
        if ctx.config.lan_share {
            let lan_ip = detect_primary_lan_ipv4();
            info!(
                version = env!("CARGO_PKG_VERSION"),
                source = REPOSITORY_URL,
                primary = %primary,
                lan_share = true,
                ?lan_ip,
                "vdpi proxy listening (LAN share enabled; RFC1918/loopback peers only)"
            );
        } else {
            info!(
                version = env!("CARGO_PKG_VERSION"),
                source = REPOSITORY_URL,
                primary = %primary,
                "vdpi proxy listening"
            );
        }
    }
    serve_with_limit(listeners, ctx.clone(), shutdown_rx, MAX_CLIENT_SESSIONS).await;

    if let Err(e) = ctx.flush_persisted_cache().await {
        debug!(error = %e, "failed to flush adaptive cache on shutdown");
    }
    Ok(())
}

async fn serve_with_limit(
    listeners: BoundListeners,
    mut ctx: EngineContext,
    shutdown_rx: watch::Receiver<bool>,
    limit: usize,
) {
    let primary_addr = listeners
        .primary_listener
        .local_addr()
        .unwrap_or(listeners.primary_addr);
    let socks_addr = listeners
        .socks_listener
        .as_ref()
        .and_then(|listener| listener.local_addr().ok())
        .or(listeners.socks_addr);
    ctx.listener_addrs = [
        Some(primary_addr),
        socks_addr,
        ipv4_companion(&listeners.primary_listener, primary_addr),
        listeners
            .socks_listener
            .as_ref()
            .zip(socks_addr)
            .and_then(|(listener, addr)| ipv4_companion(listener, addr)),
    ];
    let slots = Arc::new(Semaphore::new(limit));
    let overload_slots = Arc::new(Semaphore::new(MAX_OVERLOAD_RESPONDERS));
    let primary_loop = serve_listener(
        listeners.primary_listener,
        ctx.clone(),
        shutdown_rx.clone(),
        slots.clone(),
        overload_slots.clone(),
        true,
    );
    let socks_loop = async move {
        if let Some(listener) = listeners.socks_listener {
            serve_listener(listener, ctx, shutdown_rx, slots, overload_slots, false).await;
        }
    };
    tokio::join!(primary_loop, socks_loop);
}

fn ipv4_companion(listener: &TcpListener, addr: SocketAddr) -> Option<SocketAddr> {
    (addr.is_ipv6()
        && addr.ip().is_unspecified()
        && SockRef::from(listener)
            .only_v6()
            .is_ok_and(|only_v6| !only_v6))
    .then(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, addr.port())))
}

async fn respond_overloaded(mut stream: TcpStream, is_http_listener: bool) {
    let _ = tokio::time::timeout(OVERLOAD_RESPONSE_TIMEOUT, async {
        if is_http_listener {
            let mut first = [0u8; 1];
            let is_socks = matches!(
                tokio::time::timeout(OVERLOAD_PEEK_TIMEOUT, stream.peek(&mut first)).await,
                Ok(Ok(1)) if matches!(first[0], 0x04 | 0x05)
            );
            // Drain already-buffered request bytes (HTTP or SOCKS) so BSD/macOS and
            // Windows do not emit TCP RST on close before the peer reads 503 or EOF.
            let mut drain = [0u8; 1024];
            for _ in 0..8 {
                match stream.try_read(&mut drain) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
            if !is_socks {
                let _ = stream.write_all(HTTP_503_RESPONSE).await;
                let _ = stream.flush().await;
            }
        }
        let _ = stream.shutdown().await;
    })
    .await;
}

async fn serve_listener(
    listener: TcpListener,
    ctx: EngineContext,
    mut stop: watch::Receiver<bool>,
    slots: Arc<Semaphore>,
    overload_slots: Arc<Semaphore>,
    is_http_listener: bool,
) {
    let mut sessions = JoinSet::new();
    let shutdown = async { drop(stop.wait_for(|stopped| *stopped).await) };
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(result) = sessions.join_next() => {
                if let Err(e) = result {
                    warn!(error = %e, "client session task failed");
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        if ctx.config.lan_share && !is_allowed_lan_peer(peer.ip()) {
                            warn!(
                                %peer,
                                "rejected non-LAN peer before reading request bytes"
                            );
                            drop(stream);
                            continue;
                        }
                        // Return HTTP 503 on the HTTP listener (or cleanly close SOCKS) rather than
                        // abruptly dropping the socket and triggering browser bad-proxy bans.
                        let Ok(slot) = slots.clone().try_acquire_owned() else {
                            if let Ok(overload_slot) = overload_slots.clone().try_acquire_owned() {
                                sessions.spawn(async move {
                                    let _overload_slot = overload_slot;
                                    respond_overloaded(stream, is_http_listener).await;
                                });
                            }
                            continue;
                        };
                        let conn_ctx = ctx.clone();
                        sessions.spawn(async move {
                            let _slot = slot;
                            if let Err(e) = dispatch_autodetect(stream, conn_ctx).await {
                                debug!(%peer, error = %e, "connection closed with error");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "proxy listener accept error");
                        tokio::select! {
                            _ = &mut shutdown => break,
                            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                        }
                    }
                }
            }
        }
    }
    drop(listener);
    sessions.shutdown().await;
}

/// Inspects a peeked HTTP request prefix from a non-loopback LAN peer.
/// Returns `true` when the request line targets a loopback-only health endpoint
/// (`/health`, `/vdpi-health`) or attempts to proxy/CONNECT to a host loopback
/// address (`127.0.0.0/8`, `::1`, `localhost`, `0.0.0.0`, `::`).
///
/// Incomplete request lines return `false` and fall through to `handle_http_client`,
/// which performs full framed header parsing and enforces the same loopback/SSRF
/// guards unconditionally.
fn should_reject_lan_http_prefix(prefix: &[u8]) -> bool {
    let line_end = prefix
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(prefix.len());
    let has_line_terminator = line_end < prefix.len();
    let Ok(first_line) = std::str::from_utf8(&prefix[..line_end]) else {
        return false;
    };
    let mut parts = first_line.split_whitespace();
    let Some(method) = parts.next() else {
        return false;
    };
    let Some(target) = parts.next() else {
        return false;
    };
    let target_complete = parts.next().is_some() || has_line_terminator;
    if !target_complete {
        return false;
    }

    if is_health_request_path(target) {
        return true;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        if let Ok((host, _)) = parse_authority(target, 443) {
            return is_loopback_target_host(&host);
        }
        return false;
    }

    let absolute_rest =
        if target.len() >= 7 && target.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
            Some(&target[7..])
        } else if target.len() >= 5 && target.as_bytes()[..5].eq_ignore_ascii_case(b"ws://") {
            Some(&target[5..])
        } else {
            None
        };
    if let Some(rest) = absolute_rest {
        let authority_raw = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let authority = authority_raw
            .rsplit_once('@')
            .map_or(authority_raw, |(_, hostport)| hostport);
        if let Ok((host, _)) = parse_authority(authority, 80) {
            return is_loopback_target_host(&host);
        }
    }

    false
}

/// Peeks the incoming TCP stream to enforce fail-closed LAN peer ACL and loopback-only
/// health/SSRF guards (when `lan_share` is enabled) and automatically route SOCKS5
/// (`0x05`), SOCKS4/4a (`0x04`), or HTTP/1.x (`CONNECT` / forward proxy).
pub async fn dispatch_autodetect(mut stream: TcpStream, ctx: EngineContext) -> Result<()> {
    let peer_ip = stream.peer_addr().ok().map(|addr| addr.ip());
    if ctx.config.lan_share {
        match peer_ip {
            Some(ip) if is_allowed_lan_peer(ip) => {}
            other => {
                warn!(peer = ?other, "rejected non-LAN peer in proxy dispatcher");
                return Ok(());
            }
        }
    }

    let mut peek_buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(15), stream.peek(&mut peek_buf)).await??;
    if n == 0 {
        return Ok(());
    }

    // Defense-in-depth for non-loopback LAN peers:
    // - Keep `/health` and `/vdpi-health` strictly loopback-only (`peer.ip().is_loopback()`).
    // - Block early HTTP `CONNECT` / forward requests to host loopback (`127.0.0.0/8`, `::1`, `localhost`).
    // Full framed checks (including DNS-resolved anti-SSRF and SOCKS5/SOCKS4 target checks) are
    // also enforced in `handle_http_client`, `handle_socks5_client`, and `handle_socks4_client`.
    if ctx.config.lan_share
        && !peer_ip.is_some_and(is_health_peer_allowed)
        && !matches!(peek_buf[0], 0x04 | 0x05)
        && should_reject_lan_http_prefix(&peek_buf[..n])
    {
        warn!(
            peer = ?peer_ip,
            "blocked non-loopback LAN peer from restricted health or loopback target request"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            stream.write_all(HTTP_403_RESPONSE).await?;
            stream.flush().await?;
            stream.shutdown().await
        })
        .await;
        return Ok(());
    }

    match peek_buf[0] {
        0x05 => handle_socks5_client(stream, ctx).await,
        0x04 => handle_socks4_client(stream, ctx).await,
        _ => handle_http_client(stream, ctx).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CliArgs;
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn test_context(addr: &str) -> EngineContext {
        let mut config =
            CliArgs::parse_from_iter(["vdpi", "--addr", addr, "--port", "0", "--no-system-proxy"])
                .unwrap()
                .into_runtime_config();
        config.socks_port = Some(0);
        EngineContext::new(config).unwrap()
    }

    #[tokio::test]
    async fn both_listeners_share_capacity_and_shutdown_closes_active_sessions() {
        timeout(TEST_TIMEOUT, async {
            let ctx = test_context("127.0.0.1");
            let bound = bind_listeners(&ctx).unwrap();
            let primary = bound.primary_addr;
            let socks = bound.socks_addr.unwrap();
            let (stop, rx) = watch::channel(false);
            let server = tokio::spawn(serve_with_limit(bound, ctx, rx, 1));

            let mut active = TcpStream::connect(primary).await.unwrap();
            active.write_all(&[5, 1, 0]).await.unwrap();
            let mut reply = [0; 2];
            active.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0]);

            let mut overflow = TcpStream::connect(socks).await.unwrap();
            assert!(matches!(overflow.read(&mut reply).await, Ok(0)));
            drop(active);

            // Permit release can race the next accept; wait for the other listener to serve.
            let mut active = loop {
                let mut stream = TcpStream::connect(socks).await.unwrap();
                if stream.write_all(&[5, 1, 0]).await.is_ok()
                    && stream.read_exact(&mut reply).await.is_ok()
                {
                    assert_eq!(reply, [5, 0]);
                    break stream;
                }
                tokio::task::yield_now().await;
            };

            drop(stop);
            server.await.unwrap();
            assert_eq!(active.read(&mut reply).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rejects_connects_to_both_listeners_including_wildcard_binds() {
        timeout(TEST_TIMEOUT, async {
            for ip in ["127.0.0.1", "0.0.0.0"] {
                let ctx = test_context(ip);
                let bound = bind_listeners(&ctx).unwrap();
                let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, bound.primary_addr.port()));
                let socks =
                    SocketAddr::from((Ipv4Addr::LOCALHOST, bound.socks_addr.unwrap().port()));
                let (stop, rx) = watch::channel(false);
                let server = tokio::spawn(serve_until_shutdown(bound, ctx, rx));

                for target in [primary, socks] {
                    let mut stream = TcpStream::connect(primary).await.unwrap();
                    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
                    stream.write_all(request.as_bytes()).await.unwrap();
                    let mut response = Vec::new();
                    stream.read_to_end(&mut response).await.unwrap();
                    assert!(response.starts_with(b"HTTP/1.1 502 "));
                }

                stop.send(true).unwrap();
                server.await.unwrap().unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn automatically_rotates_primary_and_socks_ports_when_busy() {
        let occupied_primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p0 = occupied_primary.local_addr().unwrap().port();
        let occupied_socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s0 = occupied_socks.local_addr().unwrap().port();

        let cli = CliArgs::parse_from_iter([
            "vdpi",
            "--no-system-proxy",
            "--port",
            &p0.to_string(),
            "--socks-port",
            &s0.to_string(),
        ])
        .unwrap();
        let ctx = EngineContext::new(cli.into_runtime_config()).unwrap();

        let bound = bind_listeners(&ctx).expect("should rotate past occupied ports");
        assert_ne!(bound.primary_addr.port(), p0);
        let socks_port = bound
            .socks_addr
            .expect("should also rotate dedicated SOCKS5 port")
            .port();
        assert_ne!(socks_port, s0);
        assert_ne!(socks_port, bound.primary_addr.port());
    }

    #[tokio::test]
    async fn ephemeral_port_zero_uses_os_assigned_ports_and_guards_self_loops() {
        timeout(TEST_TIMEOUT, async {
            let ctx = test_context("127.0.0.1");
            let mut bound = bind_listeners(&ctx).unwrap();
            let actual_primary = bound.primary_listener.local_addr().unwrap();
            let actual_socks = bound.socks_listener.as_ref().unwrap().local_addr().unwrap();

            assert_ne!(actual_primary.port(), 0);
            assert_eq!(bound.primary_addr, actual_primary);
            assert_ne!(actual_socks.port(), 0);
            assert_eq!(bound.socks_addr, Some(actual_socks));

            // Even if BoundListeners carries a stale 0 port, serve_with_limit must populate
            // listener_addrs from the live listener's local_addr() so self-loops are blocked.
            bound.primary_addr.set_port(0);
            let (stop, rx) = watch::channel(false);
            let server = tokio::spawn(serve_until_shutdown(bound, ctx, rx));

            let mut stream = TcpStream::connect(actual_primary).await.unwrap();
            let crlf = "\x0d\x0a";
            let request = format!(
                "CONNECT {actual_primary} HTTP/1.1{crlf}Host: {actual_primary}{crlf}{crlf}"
            );
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert!(response.starts_with(b"HTTP/1.1 502 "));

            stop.send(true).unwrap();
            server.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn max_client_sessions_supports_modern_browser_concurrency() {
        assert_eq!(MAX_CLIENT_SESSIONS, 2048);
    }

    #[tokio::test]
    async fn saturated_http_listener_returns_503_and_closes_cleanly_while_socks_eof() {
        timeout(TEST_TIMEOUT, async {
            let ctx = test_context("127.0.0.1");
            let bound = bind_listeners(&ctx).unwrap();
            let primary = bound.primary_addr;
            let socks = bound.socks_addr.unwrap();
            let (stop, rx) = watch::channel(false);
            let server = tokio::spawn(serve_with_limit(bound, ctx, rx, 1));

            // Occupy the sole session slot.
            let mut active = TcpStream::connect(primary).await.unwrap();
            active.write_all(&[5, 1, 0]).await.unwrap();
            let mut reply = [0; 2];
            active.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0]);

            // Saturated HTTP request on primary listener receives HTTP 503 + clean EOF.
            let mut http_overflow = TcpStream::connect(primary).await.unwrap();
            http_overflow
                .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            http_overflow.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, HTTP_503_RESPONSE);

            // Saturated SOCKS5 request on primary listener closes cleanly without HTTP bytes.
            let mut socks_on_primary = TcpStream::connect(primary).await.unwrap();
            socks_on_primary.write_all(&[5, 1, 0]).await.unwrap();
            let mut socks_resp = Vec::new();
            socks_on_primary.read_to_end(&mut socks_resp).await.unwrap();
            assert!(socks_resp.is_empty());

            // Saturated dedicated SOCKS listener closes cleanly with EOF.
            let mut socks_overflow = TcpStream::connect(socks).await.unwrap();
            let mut buf = [0u8; 16];
            assert_eq!(socks_overflow.read(&mut buf).await.unwrap(), 0);

            drop(active);
            stop.send(true).unwrap();
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn lan_share_binds_wildcard_when_enabled_and_preserves_loopback_when_disabled() {
        let disabled_cfg = crate::config::RuntimeConfig {
            port: 0,
            socks_port: Some(0),
            system_proxy: false,
            lan_share: false,
            ..Default::default()
        };
        let disabled_ctx = EngineContext::new(disabled_cfg).unwrap();
        let disabled_bound = bind_listeners(&disabled_ctx).unwrap();
        assert_eq!(disabled_bound.primary_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            disabled_bound.socks_addr.unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        let enabled_cfg = crate::config::RuntimeConfig {
            port: 0,
            socks_port: Some(0),
            system_proxy: false,
            lan_share: true,
            ..Default::default()
        };
        let enabled_ctx = EngineContext::new(enabled_cfg).unwrap();
        let enabled_bound = bind_listeners(&enabled_ctx).unwrap();
        assert_eq!(
            enabled_bound.primary_addr.ip(),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            enabled_bound.socks_addr.unwrap().ip(),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn lan_http_prefix_guard_blocks_health_and_loopback_targets_only() {
        for blocked in [
            b"GET /health HTTP/1.1\r\nHost: 192.168.1.10:8080\r\n\r\n".as_slice(),
            b"GET /vdpi-health HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".as_slice(),
            b"GET /health?verbose=1 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".as_slice(),
            b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n".as_slice(),
            b"CONNECT [::ffff:127.0.0.1]:443 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT localhost:22 HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT sub.localhost:80 HTTP/1.1\r\n\r\n".as_slice(),
            b"GET http://127.0.0.1:18089/vdpi-health HTTP/1.1\r\n\r\n".as_slice(),
            b"GET http://user:pass@localhost:8080/ HTTP/1.1\r\n\r\n".as_slice(),
        ] {
            assert!(
                should_reject_lan_http_prefix(blocked),
                "expected LAN prefix guard to block {:?}",
                String::from_utf8_lossy(blocked)
            );
        }

        for allowed in [
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".as_slice(),
            b"GET http://example.com/health HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"GET /he".as_slice(),
        ] {
            assert!(
                !should_reject_lan_http_prefix(allowed),
                "expected LAN prefix guard to allow {:?}",
                String::from_utf8_lossy(allowed)
            );
        }
    }
}
