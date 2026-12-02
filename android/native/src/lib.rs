#[cfg(target_os = "android")]
pub mod jni_bridge;

pub use vdpi_tun::config::TunnelConfig as AndroidConfig;
pub use vdpi_tun::TelemetrySnapshot;

#[cfg(unix)]
use anyhow::Context;
use anyhow::{anyhow, Result};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vdpi_core::binder::OutboundBinder;
use vdpi_core::desync::EngineContext;
#[cfg(unix)]
use vdpi_tun::config::TunProfile;
use vdpi_tun::doctor::{run_auto_probe_with_binder, run_doctor_with_binder};
use vdpi_tun::events::EventRing;
use vdpi_tun::pipeline::TunStats;

#[cfg(target_os = "android")]
mod android_protect {
    use crate::{start_tunnel_with_binder, AndroidConfig};
    use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
    use jni::sys::{jint, jstring};
    use jni::{JNIEnv, JavaVM};
    use std::fmt;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::io::{FromRawFd, OwnedFd};
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::Arc;
    use vdpi_core::binder::OutboundBinder;

    const MAX_CONFIG_JSON_BYTES: usize = 256 * 1024;

    /// Android [`OutboundBinder`] backed by a [`JavaVM`] and a [`GlobalRef`] to `VpnService`.
    /// Invokes `VpnService.protect(fd)` before `connect()`/`bind()` on every outbound TCP/UDP
    /// socket so traffic bypasses the TUN device even under Always-On VPN + Lockdown mode.
    pub struct AndroidProtectBinder {
        vm: JavaVM,
        vpn_service: GlobalRef,
    }

    impl fmt::Debug for AndroidProtectBinder {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("AndroidProtectBinder")
                .field("vpn_service", &"<GlobalRef(VpnService)>")
                .finish()
        }
    }

    impl AndroidProtectBinder {
        pub fn new(env: &JNIEnv, vpn_service: &JObject) -> jni::errors::Result<Self> {
            let vm = env.get_java_vm()?;
            let vpn_service = env.new_global_ref(vpn_service)?;
            Ok(Self { vm, vpn_service })
        }
    }

    impl OutboundBinder for AndroidProtectBinder {
        fn bind_socket(&self, sock: socket2::SockRef<'_>, _is_ipv4: bool) -> io::Result<()> {
            let fd: jint = sock.as_raw_fd();
            let mut env = self
                .vm
                .attach_current_thread_as_daemon()
                .map_err(|e| io::Error::other(format!("JNI attach_current_thread failed: {e}")))?;
            let protected = env
                .with_local_frame::<_, bool, jni::errors::Error>(8, |env| {
                    let res = env.call_method(
                        &self.vpn_service,
                        "protect",
                        "(I)Z",
                        &[JValue::Int(fd)],
                    );
                    match res {
                        Ok(val) => val.z(),
                        Err(err) => {
                            if env.exception_check().unwrap_or(false) {
                                let _ = env.exception_clear();
                            }
                            Err(err)
                        }
                    }
                })
                .map_err(|e| io::Error::other(format!("VpnService.protect({fd}) JNI error: {e}")))?;

            if protected {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("VpnService.protect({fd}) returned false"),
                ))
            }
        }
    }

    fn safe_jstring(env: &mut JNIEnv, value: &str) -> jstring {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        match env.new_string(value) {
            Ok(s) => s.into_raw(),
            Err(_) => {
                if env.exception_check().unwrap_or(false) {
                    let _ = env.exception_clear();
                }
                std::ptr::null_mut()
            }
        }
    }

    fn read_jstring_safe(env: &mut JNIEnv, input: &JString) -> Result<String, &'static str> {
        if input.is_null() {
            return Err("config JSON string is null");
        }
        match env.get_string(input) {
            Ok(s) => {
                if s.to_bytes().len() > MAX_CONFIG_JSON_BYTES {
                    return Err("config JSON exceeds 256 KiB limit");
                }
                let owned: String = s.into();
                if owned.len() > MAX_CONFIG_JSON_BYTES {
                    return Err("config JSON exceeds 256 KiB limit");
                }
                Ok(owned)
            }
            Err(_) => {
                if env.exception_check().unwrap_or(false) {
                    let _ = env.exception_clear();
                }
                Err("failed to read JNI config JSON string")
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeStartWithProtector(
        mut env: JNIEnv,
        _class: JClass,
        tun_fd: jint,
        config_json: JString,
        vpn_service: JObject,
    ) -> jstring {
        // Adopt TUN fd ownership immediately before any fallible JNI call so every
        // early error return or panic automatically closes the detached fd via Drop.
        let owned_fd = if tun_fd > 2 {
            // SAFETY: `tun_fd` is greater than stdio fds (0, 1, 2) and exclusively detached by
            // Android's `ParcelFileDescriptor.detachFd()` for transfer into native ownership.
            Some(unsafe { OwnedFd::from_raw_fd(tun_fd) })
        } else {
            None
        };

        let result = catch_unwind(AssertUnwindSafe(|| {
            let Some(fd) = owned_fd else {
                return format!("invalid TUN file descriptor: {tun_fd}");
            };
            let raw_cfg = match read_jstring_safe(&mut env, &config_json) {
                Ok(s) => s,
                Err(msg) => return msg.to_string(),
            };
            let cfg = match AndroidConfig::from_json_str(&raw_cfg) {
                Ok(c) => c,
                Err(e) => return format!("invalid config JSON: {e}"),
            };
            let binder: Option<Arc<dyn OutboundBinder>> = if vpn_service.is_null() {
                None
            } else {
                match AndroidProtectBinder::new(&env, &vpn_service) {
                    Ok(b) => Some(Arc::new(b)),
                    Err(e) => {
                        if env.exception_check().unwrap_or(false) {
                            let _ = env.exception_clear();
                        }
                        return format!("failed to bind VpnService protector: {e}");
                    }
                }
            };
            match start_tunnel_with_binder(fd, cfg, binder) {
                Ok(()) => String::new(),
                Err(e) => format!("{e:#}"),
            }
        }));

        let msg = match result {
            Ok(m) => m,
            Err(_) => "native engine panicked during start".to_string(),
        };
        safe_jstring(&mut env, &msg)
    }
}

#[cfg(target_os = "android")]
pub use android_protect::AndroidProtectBinder;

struct ActiveTunnel {
    ctx: EngineContext,
    tun_stats: Arc<TunStats>,
    started_at: Instant,
    shutdown_tx: watch::Sender<bool>,
    route_tx: watch::Sender<u64>,
    task: JoinHandle<()>,
}

struct TunnelManager {
    runtime: Runtime,
    /// Serializes start/stop lifecycle transitions without blocking telemetry reads.
    lifecycle_lock: Mutex<()>,
    active: Mutex<Option<ActiveTunnel>>,
    events: Arc<EventRing>,
}

static MANAGER: OnceLock<std::result::Result<TunnelManager, String>> = OnceLock::new();

#[cfg(unix)]
fn ignore_sigpipe_once() {
    // POSIX SIGPIPE = 13 and SIG_IGN = 1 on Linux/Android/Darwin Unix ABIs.
    // Bound via extern "C" so vdpi-android stays free of an extra libc dependency.
    const SIGPIPE: std::ffi::c_int = 13;
    const SIG_IGN: usize = 1;
    extern "C" {
        fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
    }
    // SAFETY: Setting SIGPIPE disposition to SIG_IGN is async-signal-safe and ensures
    // writes to peer-closed sockets return EPIPE instead of aborting the process.
    unsafe {
        signal(SIGPIPE, SIG_IGN);
    }
}

fn manager() -> Result<&'static TunnelManager> {
    let init = MANAGER.get_or_init(|| {
        #[cfg(unix)]
        ignore_sigpipe_once();

        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .max_blocking_threads(16)
            .thread_keep_alive(Duration::from_secs(30))
            .thread_name("vdpi-android")
            .enable_all()
            .build()
            .map(|runtime| TunnelManager {
                runtime,
                lifecycle_lock: Mutex::new(()),
                active: Mutex::new(None),
                events: Arc::new(EventRing::new()),
            })
            .map_err(|e| format!("failed to initialize tokio runtime: {e}"))
    });
    match init {
        Ok(mgr) => Ok(mgr),
        Err(msg) => Err(anyhow!("{msg}")),
    }
}

pub fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn stop_active_locked(mgr: &TunnelManager) {
    let active = mgr.active.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(tunnel) = active {
        let _ = tunnel.shutdown_tx.send(true);
        let mut handle = tunnel.task;
        // Wait boundedly for graceful teardown so `OwnedFd` closes before returning.
        let finished = mgr.runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(1500), &mut handle)
                .await
                .is_ok()
        });
        if !finished {
            handle.abort();
            mgr.runtime.block_on(async {
                let _ = tokio::time::timeout(Duration::from_millis(500), &mut handle).await;
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    vdpi_tun::flush_engine_cache(&tunnel.ctx),
                )
                .await;
            });
        }
        mgr.events
            .push_client("info", "tunnel", "disconnect completed");
    }
}

/// Starts the Android TUN engine on `owned_fd`, closing any prior session cleanly first.
/// Registers `owned_fd` with Tokio synchronously so invalid fds fail immediately and never leak.
#[cfg(unix)]
pub fn start_tunnel(owned_fd: std::os::unix::io::OwnedFd, cfg: AndroidConfig) -> Result<()> {
    start_tunnel_with_binder(owned_fd, cfg, None)
}

/// Starts the Android TUN engine on `owned_fd` with an optional [`OutboundBinder`] (such as
/// `AndroidProtectBinder` backed by `VpnService.protect(fd)`), closing any prior session cleanly first.
#[cfg(unix)]
pub fn start_tunnel_with_binder(
    owned_fd: std::os::unix::io::OwnedFd,
    cfg: AndroidConfig,
    binder: Option<Arc<dyn OutboundBinder>>,
) -> Result<()> {
    let mgr = manager()?;
    let _lifecycle = mgr.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());

    let mtu = cfg.clamped_mtu();
    let mode_label = format!("{:?}", cfg.mode);
    let doh_enabled = vdpi_core::dns::is_effective_doh_target(&cfg.dns_addr, cfg.enable_doh);
    let protected = binder.is_some();

    // Tear down any previous tunnel BEFORE loading `adaptive-cache.json` so the old session
    // flushes newly learned strategies and never overwrites the new session's cache.
    stop_active_locked(mgr);

    let ctx = mgr
        .runtime
        .block_on(vdpi_tun::build_engine_context_with_binder(cfg, binder))
        .inspect_err(|_| {
            mgr.events
                .push_client("error", "tunnel", "engine initialization failed")
        })?;

    let async_fd = {
        let _enter = mgr.runtime.enter();
        vdpi_tun::fd::register_tun_fd(owned_fd)
            .context("failed to register Android TUN fd")
            .inspect_err(|_| {
                mgr.events
                    .push_client("error", "tunnel", "TUN registration failed")
            })?
    };

    let tun_stats = Arc::new(TunStats::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (route_tx, route_rx) = watch::channel(0u64);

    mgr.events.push_client(
        "info",
        "tunnel",
        format!(
            "engine started (mode={mode_label}, doh={doh_enabled}, mtu={mtu}, protect={protected})"
        ),
    );

    let task_ctx = ctx.clone();
    let task_stats = Arc::clone(&tun_stats);
    let task_events = Arc::clone(&mgr.events);

    let task = mgr.runtime.spawn(async move {
        if let Err(e) = vdpi_tun::fd::run_registered_tun_fd_with_route_watch(
            async_fd,
            task_ctx,
            task_stats,
            Arc::clone(&task_events),
            mtu,
            TunProfile::STANDARD,
            shutdown_rx,
            Some(route_rx),
        )
        .await
        {
            task_events.push_client("error", "tunnel", vdpi_tun::events::console_io_error(&e));
        } else {
            task_events.push_client("info", "tunnel", "tunnel stopped cleanly");
        }
    });

    let mut guard = mgr.active.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(ActiveTunnel {
        ctx,
        tun_stats,
        started_at: Instant::now(),
        shutdown_tx,
        route_tx,
        task,
    });
    Ok(())
}

#[cfg(not(unix))]
pub fn start_tunnel(tun_fd: i32, cfg: AndroidConfig) -> Result<()> {
    start_tunnel_with_binder(tun_fd, cfg, None)
}

#[cfg(not(unix))]
pub fn start_tunnel_with_binder(
    _tun_fd: i32,
    _cfg: AndroidConfig,
    _binder: Option<Arc<dyn OutboundBinder>>,
) -> Result<()> {
    anyhow::bail!("raw TUN fd attachment requires Unix/Android")
}

/// Signals an uplink or route change (Wi-Fi <-> Cellular handoff) to immediately drain and
/// rebind stale UDP Cone-NAT sockets and clear stale DNS caches without wiping learned
/// adaptive TLS strategies.
pub fn notify_route_change() {
    let Ok(mgr) = manager() else {
        return;
    };
    let route_tx = mgr
        .active
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|t| t.route_tx.clone());
    if let Some(route_tx) = route_tx {
        route_tx.send_modify(|g| *g = g.wrapping_add(1));
        mgr.events
            .push_client("info", "tunnel", "route change notified");
    }
}

pub fn stop_tunnel() {
    let Ok(mgr) = manager() else {
        return;
    };
    let _lifecycle = mgr.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
    stop_active_locked(mgr);
}

pub fn clear_engine_cache() {
    let Ok(mgr) = manager() else {
        return;
    };
    let ctx = mgr
        .active
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|t| t.ctx.clone());
    if let Some(ctx) = ctx {
        mgr.runtime.block_on(async move {
            ctx.clear_adaptive_cache().await;
            ctx.dns.clear_cache().await;
        });
    }
    mgr.events
        .push_client("info", "cache", "cleared adaptive TLS and DNS caches");
}

pub fn console_text() -> String {
    manager()
        .map(|mgr| mgr.events.console_text())
        .unwrap_or_default()
}

pub fn snapshot_json() -> String {
    let Ok(mgr) = manager() else {
        return r#"{"running":false}"#.to_string();
    };
    // The Console sheet renders this event array; keep its wire shape but not raw telemetry.
    let events = mgr.events.client_snapshot();
    let snapshot = {
        let guard = mgr.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tunnel) = guard.as_ref() {
            let running = !tunnel.task.is_finished();
            TelemetrySnapshot::from_live(
                &tunnel.ctx,
                &tunnel.tun_stats,
                tunnel.started_at,
                running,
                events,
            )
        } else {
            TelemetrySnapshot::idle(events)
        }
    };

    serde_json::to_string(&snapshot).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
#[test]
fn console_does_not_expose_generic_snapshot_events() {
    let ring = &manager().unwrap().events;
    ring.push_client(
        "error",
        "tunnel",
        "android test: engine initialization failed",
    );
    ring.push("info", "tunnel", "connected to android-private.example");
    let snapshot: serde_json::Value = serde_json::from_str(&snapshot_json()).unwrap();
    let events = snapshot["events"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|event| event["message"] == "android test: engine initialization failed"));
    assert!(!events
        .iter()
        .any(|event| event.to_string().contains("android-private.example")));
    let export = console_text();
    assert!(export.contains("android test: engine initialization failed"));
    assert!(!export.contains("android-private.example"));
}

fn active_outbound_binder(mgr: &TunnelManager) -> Option<Arc<dyn OutboundBinder>> {
    mgr.active
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|t| t.ctx.outbound_binder.clone())
}

pub fn run_doctor_json(config_json: &str) -> String {
    let cfg = AndroidConfig::from_json_str(config_json).unwrap_or_default();
    let Ok(mgr) = manager() else {
        return r#"{"ok":false,"checks":[]}"#.to_string();
    };
    let binder = active_outbound_binder(mgr);
    mgr.events
        .push_client("info", "doctor", "running live connectivity diagnostics");
    let report = mgr.runtime.block_on(run_doctor_with_binder(&cfg, binder));
    mgr.events.push_client(
        if report.ok { "info" } else { "warn" },
        "doctor",
        if report.ok {
            "diagnostics passed"
        } else {
            "diagnostics reported an issue"
        },
    );
    serde_json::to_string(&report).unwrap_or_else(|_| r#"{"ok":false,"checks":[]}"#.to_string())
}

pub fn run_auto_probe_json(config_json: &str) -> String {
    const FALLBACK: &str = r#"{"ok":false,"hosts":[],"recommended_mode":"tun","elapsed_ms":0,"winning_stage":null,"stage_label":null,"detail":"runtime unavailable"}"#;
    let cfg = AndroidConfig::from_json_str(config_json).unwrap_or_default();
    let Ok(mgr) = manager() else {
        return FALLBACK.to_string();
    };
    let binder = active_outbound_binder(mgr);
    let mut runtime_cfg = cfg.into_runtime_config();
    runtime_cfg.disable_system_dns_fallback = true;
    mgr.events
        .push_client("info", "probe", "running ISP auto-probe");
    let report = mgr
        .runtime
        .block_on(run_auto_probe_with_binder(&runtime_cfg, binder));

    if report.ok {
        let active_ctx = mgr
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|t| t.ctx.clone());
        if let Some(ctx) = active_ctx {
            let winning = report.winning_stage;
            let host_wins: Vec<(String, u8)> = report
                .hosts
                .iter()
                .filter_map(|h| {
                    h.winning_stage
                        .filter(|&s| (1..=11).contains(&s))
                        .map(|s| (h.host.to_ascii_lowercase(), s))
                })
                .collect();
            mgr.runtime.block_on(async move {
                if !host_wins.is_empty() {
                    let mut guard = ctx.adaptive_cache.write().await;
                    for (host, stage_num) in host_wins {
                        guard.insert(
                            host,
                            vdpi_core::desync::LearnedStrategy::from_u8(stage_num - 1),
                        );
                    }
                    ctx.telemetry
                        .learned_hosts
                        .store(guard.len(), std::sync::atomic::Ordering::Relaxed);
                }
                if let Some(stage_num) = winning.filter(|&s| (1..=11).contains(&s)) {
                    let strat = vdpi_core::desync::LearnedStrategy::from_u8(stage_num - 1);
                    ctx.preferred_isp_stage
                        .store(strat as u8, std::sync::atomic::Ordering::Relaxed);
                }
                vdpi_tun::flush_engine_cache(&ctx).await;
            });
        }
    }

    mgr.events.push_client(
        if report.ok { "info" } else { "warn" },
        "probe",
        if report.ok {
            "auto-probe completed"
        } else {
            "auto-probe did not find a usable strategy"
        },
    );
    serde_json::to_string(&report).unwrap_or_else(|_| FALLBACK.to_string())
}
