use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use vdpi::config_file::{
    load_file_config_or_default, save_file_config_atomic, system_config_path, user_config_path,
    FileConfig, CONFIG_SCHEMA_VERSION,
};
use vdpi::service::{
    detect_installed_info, detect_service_state, installed_binary_path, vdpi_root_dir, ServiceState,
};
use vdpi::update::{
    check_latest_release_for_version, compare_versions, strip_windows_verbatim_prefix,
    ReleaseCheckResult, VersionRelation,
};
use vdpi_core::bypass::{BypassPolicy, IpNet};
use vdpi_core::config::{EngineMode, RuntimeConfig, VpnCoexistence};
use vdpi_core::dns::{
    effective_enable_doh, redact_dns_for_display, redact_urls_in_text, validate_custom_dns_input,
};

use crate::models::{
    ActionErrorCodeDto, ActionResultDto, DnsConfigUpdateDto, EngineModeDto, LanShareUpdateDto,
    UpdateCheckPayloadDto, VpnCoexistenceDto,
};
use crate::sidecar::{self, SelfResetOutcome, SidecarOutcome};
use crate::status::BundledVersionProbe;

const MAX_DOMAIN_ENTRY_LEN: usize = 255;
const MAX_DOMAIN_ENTRIES: usize = 512;
const MAX_EXTERNAL_URL_LEN: usize = 256;

const REPO_CANONICAL_URL: &str = "https://github.com/Vuln-Inc/vdpi";
const REPO_RELEASES_URL: &str = "https://github.com/Vuln-Inc/vdpi/releases";

const SIDECAR_TOGGLE_ELEVATED_TIMEOUT_SECS: u64 = 90;
const SIDECAR_TOGGLE_USER_TIMEOUT_SECS: u64 = 60;
const SIDECAR_ENGINE_TIMEOUT_SECS: u64 = 90;
const SIDECAR_INSTALL_TIMEOUT_SECS: u64 = 120;
const SIDECAR_UNINSTALL_TIMEOUT_SECS: u64 = 90;
const SIDECAR_NETWORK_RESET_TIMEOUT_SECS: u64 = 45;
const UPDATE_CHECK_CACHE_TTL: Duration = Duration::from_secs(30);

type UpdateCheckCacheSlot = tokio::sync::Mutex<Option<(Instant, UpdateCheckPayloadDto)>>;
static UPDATE_CHECK_CACHE: OnceLock<UpdateCheckCacheSlot> = OnceLock::new();

fn update_check_cache() -> &'static UpdateCheckCacheSlot {
    UPDATE_CHECK_CACHE.get_or_init(|| tokio::sync::Mutex::new(None))
}

const DISALLOWED_SCHEME_PREFIXES: &[&str] = &[
    "http",
    "https",
    "ftp",
    "ftps",
    "ws",
    "wss",
    "file",
    "data",
    "javascript",
    "mailto",
    "socks",
    "socks4",
    "socks5",
    "dns",
    "doh",
    "dot",
];

fn run_sidecar_cli(args: &[&str], elevated: bool, timeout_secs: u64) -> SidecarOutcome {
    if elevated {
        sidecar::run_vdpi_cli_elevated(args, timeout_secs)
    } else {
        sidecar::run_vdpi_cli(args, timeout_secs)
    }
}

#[cfg(target_os = "windows")]
fn refresh_interactive_windows_proxy_env() {
    vdpi::platform::windows::notify_wininet_refresh();
    vdpi::platform::windows::broadcast_environment_change();
}

#[cfg(any(target_os = "windows", test))]
const fn windows_post_mutation_actions(
    ok: bool,
    ran_elevated: bool,
    cleanup_user_proxies: bool,
    process_elevated: bool,
) -> (bool, bool) {
    if !ok {
        return (false, false);
    }
    let run_user_proxy_cleanup = cleanup_user_proxies && !process_elevated;
    let run_refresh = ran_elevated || cleanup_user_proxies;
    (run_user_proxy_cleanup, run_refresh)
}

#[cfg(target_os = "windows")]
fn finish_windows_sidecar_mutation(
    result: &ActionResultDto,
    ran_elevated: bool,
    cleanup_user_proxies: bool,
) {
    let (run_user_proxy_cleanup, run_refresh) = windows_post_mutation_actions(
        result.ok,
        ran_elevated,
        cleanup_user_proxies,
        vdpi::platform::windows_service::is_elevated(),
    );
    if run_user_proxy_cleanup {
        let _ = vdpi::platform::windows::clear_all_windows_proxies();
    }
    if run_refresh {
        refresh_interactive_windows_proxy_env();
    }
}

#[cfg(not(target_os = "windows"))]
fn finish_windows_sidecar_mutation(
    _result: &ActionResultDto,
    _ran_elevated: bool,
    _cleanup_user_proxies: bool,
) {
}

fn action_ok(message: impl Into<String>, needs_restart: Option<bool>) -> ActionResultDto {
    ActionResultDto {
        ok: true,
        message: message.into(),
        needs_restart,
        cancelled: None,
        code: None,
        snapshot: None,
    }
}

fn action_ok_with_code(
    message: impl Into<String>,
    needs_restart: Option<bool>,
    code: ActionErrorCodeDto,
) -> ActionResultDto {
    ActionResultDto {
        ok: true,
        message: message.into(),
        needs_restart,
        cancelled: None,
        code: Some(code),
        snapshot: None,
    }
}

fn action_err(message: impl Into<String>, needs_restart: Option<bool>) -> ActionResultDto {
    ActionResultDto {
        ok: false,
        message: message.into(),
        needs_restart,
        cancelled: None,
        code: None,
        snapshot: None,
    }
}

fn action_err_with_code(message: impl Into<String>, code: ActionErrorCodeDto) -> ActionResultDto {
    ActionResultDto {
        ok: false,
        message: message.into(),
        needs_restart: None,
        cancelled: None,
        code: Some(code),
        snapshot: None,
    }
}

fn action_cancelled() -> ActionResultDto {
    ActionResultDto {
        ok: false,
        message: "Elevation was cancelled.".to_string(),
        needs_restart: None,
        cancelled: Some(true),
        code: None,
        snapshot: None,
    }
}

const fn engine_mode_from_dto(mode: EngineModeDto) -> EngineMode {
    match mode {
        EngineModeDto::Tun => EngineMode::Tun,
        EngineModeDto::Proxy => EngineMode::Proxy,
        EngineModeDto::Packet => EngineMode::Packet,
    }
}

const fn vpn_coexistence_from_dto(mode: VpnCoexistenceDto) -> VpnCoexistence {
    match mode {
        VpnCoexistenceDto::AutoYield => VpnCoexistence::AutoYield,
        VpnCoexistenceDto::Warn => VpnCoexistence::Warn,
        VpnCoexistenceDto::Off => VpnCoexistence::Off,
    }
}

const fn engine_display_name(mode: EngineMode) -> &'static str {
    match mode {
        EngineMode::Tun => "TUN",
        EngineMode::Proxy => "Proxy",
        EngineMode::Packet => "Packet",
    }
}

const fn engine_cli_arg(mode: EngineMode) -> &'static str {
    match mode {
        EngineMode::Tun => "tun",
        EngineMode::Proxy => "proxy",
        EngineMode::Packet => "packet",
    }
}

const fn engine_install_flag(mode: EngineMode) -> &'static str {
    match mode {
        EngineMode::Tun => "--tun",
        EngineMode::Proxy => "--proxy",
        EngineMode::Packet => "--packet",
    }
}

const fn engine_requires_elevation(mode: EngineMode) -> bool {
    matches!(mode, EngineMode::Tun | EngineMode::Packet)
}

/// Cleanly stops and unloads the Packet Mode kernel driver (WinDivert on Windows,
/// NFQUEUE rules on Linux) on a best-effort basis so anti-cheat engines never see
/// a lingering driver after pause, stop, uninstall, network reset, or mode switch.
pub(crate) fn stop_packet_driver_best_effort() {
    if let Err(err) = vdpi_packet::stop_packet_driver_service() {
        tracing::warn!(
            error = %redact_urls_in_text(&format!("{err:#}")),
            "best-effort packet driver teardown reported an error"
        );
    }
}

fn evaluate_packet_driver_preflight(
    status: &vdpi_packet::PacketDriverStatus,
) -> Result<(), (ActionErrorCodeDto, String)> {
    if !status.supported {
        let reason = status
            .message
            .clone()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| {
                "Packet Mode is not supported on this platform. Use TUN or Proxy mode instead."
                    .to_string()
            });
        return Err((ActionErrorCodeDto::PacketUnsupported, reason));
    }
    if status.requires_driver_download {
        if !status.installed {
            let msg = status
                .message
                .clone()
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| {
                    "WinDivert packet driver is not installed. Download and install the packet driver first."
                        .to_string()
                });
            return Err((ActionErrorCodeDto::PacketDriverMissing, msg));
        }
        if !status.verified {
            let msg = status
                .message
                .clone()
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| {
                    "WinDivert packet driver failed SHA-256 verification. Remove and reinstall the packet driver."
                        .to_string()
                });
            return Err((ActionErrorCodeDto::PacketDriverInvalid, msg));
        }
    }
    Ok(())
}

fn check_packet_mode_preflight(engine: EngineMode) -> Result<(), (ActionErrorCodeDto, String)> {
    if engine != EngineMode::Packet {
        return Ok(());
    }
    let status = vdpi_packet::inspect_packet_driver_status(None);
    evaluate_packet_driver_preflight(&status)
}

fn persist_user_packet_warning_accepted() {
    let user_cfg_path = user_config_path();
    let sys_cfg_path = system_config_path();
    let fallback = (sys_cfg_path != user_cfg_path).then_some(sys_cfg_path.as_path());
    if let Ok((_, mut file_cfg)) = load_seed_file_config(&user_cfg_path, fallback, false) {
        if file_cfg.packet_warning_accepted != Some(true) {
            file_cfg.schema_version = Some(CONFIG_SCHEMA_VERSION);
            file_cfg.packet_warning_accepted = Some(true);
            let _ = save_file_config_atomic(&user_cfg_path, &file_cfg);
        }
    }
}

fn redact_message(msg: &str) -> String {
    redact_urls_in_text(msg.trim())
}

fn redact_error(err: &anyhow::Error) -> String {
    redact_urls_in_text(&format!("{err:#}"))
}

fn redact_root_cause(err: &anyhow::Error) -> String {
    redact_urls_in_text(&err.root_cause().to_string())
}

fn is_permission_denied(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == ErrorKind::PermissionDenied)
    })
}

fn permission_denied_message() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Administrator privileges are required to update settings."
    }
    #[cfg(target_os = "macos")]
    {
        "Administrator privileges are required to update settings."
    }
    #[cfg(target_os = "linux")]
    {
        "Root privileges are required to update settings."
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        "Elevated privileges are required to update settings."
    }
}

fn format_config_persistence_error(prefix: &str, err: &anyhow::Error) -> String {
    if is_permission_denied(err) {
        return permission_denied_message().to_string();
    }
    let detail = redact_root_cause(err);
    if detail.is_empty() {
        format!("{prefix}.")
    } else {
        format!("{prefix}: {detail}")
    }
}

fn is_system_service_installed() -> bool {
    #[cfg(target_os = "windows")]
    {
        detect_service_state() != ServiceState::NotInstalled
    }
    #[cfg(target_os = "macos")]
    {
        vdpi::service::launch_daemon_plist_path().exists()
    }
    #[cfg(target_os = "linux")]
    {
        vdpi::service::systemd_system_unit_path().exists()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

fn unix_system_bin_exists() -> bool {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        path_entry_exists(Path::new(vdpi::service::UNIX_SYSTEM_BIN_PATH))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

fn service_control_needs_elevation_for_os(
    os: &str,
    connect: bool,
    system_service_installed: bool,
    has_orphan_linux_tun: bool,
) -> bool {
    match os {
        "windows" => true,
        "macos" => system_service_installed,
        "linux" => system_service_installed || (!connect && has_orphan_linux_tun),
        _ => false,
    }
}

fn service_control_needs_elevation(connect: bool) -> bool {
    let system_installed = is_system_service_installed();
    #[cfg(target_os = "linux")]
    let has_orphan_linux_tun = vdpi::service::has_orphan_linux_tun_artifacts();
    #[cfg(not(target_os = "linux"))]
    let has_orphan_linux_tun = false;

    service_control_needs_elevation_for_os(
        std::env::consts::OS,
        connect,
        system_installed,
        has_orphan_linux_tun,
    )
}

fn engine_switch_needs_elevation(target: EngineMode) -> bool {
    #[cfg(target_os = "windows")]
    {
        let _ = target;
        true
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        engine_requires_elevation(target) || is_system_service_installed()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = target;
        false
    }
}

fn install_needs_elevation_for_os(
    os: &str,
    target: EngineMode,
    system_service_installed: bool,
    unix_system_bin_exists: bool,
) -> bool {
    match os {
        "windows" => true,
        "macos" | "linux" => {
            engine_requires_elevation(target) || system_service_installed || unix_system_bin_exists
        }
        _ => false,
    }
}

fn install_needs_elevation(target: EngineMode, system_service_installed: bool) -> bool {
    install_needs_elevation_for_os(
        std::env::consts::OS,
        target,
        system_service_installed,
        unix_system_bin_exists(),
    )
}

fn upgrade_needs_elevation_for_os(
    os: &str,
    engine: EngineMode,
    system_service_installed: bool,
    unix_system_bin_exists: bool,
) -> bool {
    match os {
        "windows" => true,
        "macos" | "linux" => {
            system_service_installed || engine_requires_elevation(engine) || unix_system_bin_exists
        }
        _ => false,
    }
}

fn upgrade_needs_elevation(engine: EngineMode, system_service_installed: bool) -> bool {
    upgrade_needs_elevation_for_os(
        std::env::consts::OS,
        engine,
        system_service_installed,
        unix_system_bin_exists(),
    )
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn path_entry_exists(path: &Path) -> bool {
    // Use `symlink_metadata` rather than `Path::exists` so broken symlinks at
    // privileged system paths still trigger elevation during uninstall.
    fs::symlink_metadata(path).is_ok()
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn uninstall_needs_elevation_for_paths(paths: &[&Path]) -> bool {
    paths.iter().any(|path| path_entry_exists(path))
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn uninstall_needs_elevation_for_os(
    os: &str,
    system_service_installed: bool,
    privileged_path_exists: bool,
    has_orphan_linux_tun: bool,
) -> bool {
    match os {
        "windows" => true,
        "macos" => system_service_installed || privileged_path_exists,
        "linux" => system_service_installed || privileged_path_exists || has_orphan_linux_tun,
        _ => false,
    }
}

fn uninstall_needs_elevation() -> bool {
    #[cfg(target_os = "windows")]
    {
        true
    }
    #[cfg(target_os = "macos")]
    {
        let daemon_plist = vdpi::service::launch_daemon_plist_path();
        let privileged_path_exists = uninstall_needs_elevation_for_paths(&[
            Path::new(vdpi::service::UNIX_SYSTEM_BIN_PATH),
            daemon_plist.as_path(),
        ]);
        uninstall_needs_elevation_for_os(
            "macos",
            is_system_service_installed(),
            privileged_path_exists,
            false,
        )
    }
    #[cfg(target_os = "linux")]
    {
        let systemd_unit = vdpi::service::systemd_system_unit_path();
        let privileged_path_exists = uninstall_needs_elevation_for_paths(&[
            Path::new(vdpi::service::UNIX_SYSTEM_BIN_PATH),
            systemd_unit.as_path(),
            Path::new("/etc/systemd/system/vdpi.service"),
        ]);
        uninstall_needs_elevation_for_os(
            "linux",
            is_system_service_installed(),
            privileged_path_exists,
            vdpi::service::has_orphan_linux_tun_artifacts(),
        )
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

#[cfg(any(target_os = "windows", test))]
fn split_windows_service_cmdline(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let chars: Vec<char> = cmdline.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            let mut backslashes = 0usize;
            while i < chars.len() && chars[i] == '\\' {
                backslashes += 1;
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                for _ in 0..(backslashes / 2) {
                    current.push('\\');
                }
                if backslashes % 2 == 1 {
                    current.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
                has_token = true;
                i += 1;
            } else {
                for _ in 0..backslashes {
                    current.push('\\');
                }
                has_token = true;
            }
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            has_token = true;
            i += 1;
            continue;
        }
        if !in_quotes && ch.is_ascii_whitespace() {
            if has_token {
                args.push(std::mem::take(&mut current));
                has_token = false;
            }
            i += 1;
            continue;
        }
        current.push(ch);
        has_token = true;
        i += 1;
    }
    if has_token {
        args.push(current);
    }
    args
}

#[cfg(any(target_os = "windows", test))]
fn engine_from_windows_service_binary_path(binary_path: Option<&str>) -> Option<EngineMode> {
    let cmdline = binary_path?;
    let tokens = split_windows_service_cmdline(cmdline);
    let mut detected = None;
    for token in tokens.iter().skip(1) {
        match token.as_str() {
            "--tun" => detected = Some(EngineMode::Tun),
            "--proxy" => detected = Some(EngineMode::Proxy),
            "--packet" => detected = Some(EngineMode::Packet),
            _ => {}
        }
    }
    detected
}

#[cfg(any(target_os = "windows", test))]
fn default_engine_for_windows_service_binary_path(
    system_service_installed: bool,
    binary_path: Option<&str>,
) -> EngineMode {
    if system_service_installed {
        if let Some(engine) = engine_from_windows_service_binary_path(binary_path) {
            return engine;
        }
    }
    EngineMode::Tun
}

fn default_engine_for_service_mode(system_service_installed: bool) -> EngineMode {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if system_service_installed {
        return EngineMode::Tun;
    }
    #[cfg(target_os = "windows")]
    if system_service_installed {
        let svc = vdpi::platform::windows_service::query_windows_service_status();
        return default_engine_for_windows_service_binary_path(
            system_service_installed,
            svc.binary_path.as_deref(),
        );
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    let _ = system_service_installed;
    EngineMode::Tun
}

fn load_seed_file_config(
    primary_path: &Path,
    fallback_path: Option<&Path>,
    use_system: bool,
) -> anyhow::Result<(bool, FileConfig)> {
    match load_file_config_or_default(Some(primary_path), use_system)? {
        (Some(_), cfg) => Ok((true, cfg)),
        (None, _) => {
            if let Some(fallback) = fallback_path.filter(|fb| *fb != primary_path) {
                if let Ok((Some(_), cfg)) = load_file_config_or_default(Some(fallback), !use_system)
                {
                    return Ok((false, cfg));
                }
            }
            Ok((false, FileConfig::default()))
        }
    }
}

fn load_effective_runtime_config(use_system: bool) -> RuntimeConfig {
    let mut runtime = RuntimeConfig {
        engine: default_engine_for_service_mode(use_system),
        ..RuntimeConfig::default()
    };
    let sys_path = system_config_path();
    let user_path = user_config_path();
    let (primary, fallback) = if use_system {
        (sys_path.as_path(), None)
    } else {
        (user_path.as_path(), Some(sys_path.as_path()))
    };
    if let Ok((_, file_cfg)) = load_seed_file_config(primary, fallback, use_system) {
        file_cfg.apply_to_runtime(&mut runtime);
    }
    runtime
}

/// Validates, normalizes, and deduplicates a list of domain/wildcard/CIDR rules.
///
/// Rejects control characters, internal whitespace, URL schemes (such as `https://`
/// or `javascript:`), non-CIDR paths containing `/`, overly long entries, and lists
/// exceeding the maximum entry count. Empty/space-only entries are ignored.
pub fn sanitize_domain_list(domains: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(domains.len().min(MAX_DOMAIN_ENTRIES));
    let mut seen = HashSet::with_capacity(domains.len().min(MAX_DOMAIN_ENTRIES));

    for raw in domains {
        if raw.chars().any(char::is_control) {
            return Err("Domain entries cannot contain control characters.".to_string());
        }

        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }

        if trimmed.chars().any(char::is_whitespace) {
            return Err("Domain entries cannot contain whitespace.".to_string());
        }

        if trimmed.contains("://") {
            return Err(
                "Domain entries must not include a URL scheme (e.g. https://).".to_string(),
            );
        }

        if let Some((prefix, _)) = trimmed.split_once(':') {
            if DISALLOWED_SCHEME_PREFIXES
                .iter()
                .any(|scheme| prefix.eq_ignore_ascii_case(scheme))
            {
                return Err("Domain entries must not include a URL scheme.".to_string());
            }
        }

        if trimmed.contains('/') && IpNet::parse(trimmed).is_none() {
            return Err(
                "Domain entries cannot contain paths unless using valid CIDR notation (e.g. 203.0.113.0/24)."
                    .to_string(),
            );
        }

        if trimmed.len() > MAX_DOMAIN_ENTRY_LEN {
            return Err(format!(
                "Domain entry exceeds maximum length of {MAX_DOMAIN_ENTRY_LEN} characters."
            ));
        }

        let normalized = trimmed.to_ascii_lowercase();
        if seen.insert(normalized.clone()) {
            if out.len() >= MAX_DOMAIN_ENTRIES {
                return Err(format!(
                    "Domain list exceeds maximum of {MAX_DOMAIN_ENTRIES} entries."
                ));
            }
            out.push(normalized);
        }
    }

    Ok(out)
}

fn toggle_protection_with<FRun>(
    connect: bool,
    needs_elevation: bool,
    run_cli: FRun,
) -> ActionResultDto
where
    FRun: FnOnce(&[&str], bool) -> SidecarOutcome,
{
    let arg = if connect { "resume" } else { "pause" };
    match run_cli(&[arg], needs_elevation) {
        SidecarOutcome::Ok(_) => action_ok(
            if connect {
                "Protection enabled."
            } else {
                "Protection paused."
            },
            None,
        ),
        SidecarOutcome::SavedNeedsRestart(msg) => {
            let detail = redact_message(&msg);
            let message = if detail.is_empty() {
                "Settings saved. Restart protection to apply changes.".to_string()
            } else {
                detail
            };
            action_ok(message, Some(true))
        }
        SidecarOutcome::Cancelled => action_cancelled(),
        SidecarOutcome::Err(err) => {
            let verb = if connect { "enable" } else { "pause" };
            action_err(
                format!("Failed to {verb} protection: {}", redact_message(&err)),
                None,
            )
        }
    }
}

/// Enables (`connect = true`) or pauses (`connect = false`) the background `vdpi`
/// service by invoking the `vdpi` CLI sidecar (`resume` or `pause`), elevating
/// only when controlling a system-scoped service or cleaning up orphaned Linux
/// TUN artifacts on pause.
pub fn toggle_protection(connect: bool) -> ActionResultDto {
    if connect {
        let cfg = load_effective_runtime_config(is_system_service_installed());
        if let Err((code, err)) = check_packet_mode_preflight(cfg.engine) {
            return action_err_with_code(redact_message(&err), code);
        }
    }
    let elevated = service_control_needs_elevation(connect);
    let timeout = if elevated {
        SIDECAR_TOGGLE_ELEVATED_TIMEOUT_SECS
    } else {
        SIDECAR_TOGGLE_USER_TIMEOUT_SECS
    };
    let mut ran_elevated = false;
    let result = toggle_protection_with(connect, elevated, |args, need_elev| {
        if need_elev {
            ran_elevated = true;
        }
        run_sidecar_cli(args, need_elev, timeout)
    });
    if !connect && result.cancelled != Some(true) {
        stop_packet_driver_best_effort();
    }
    finish_windows_sidecar_mutation(&result, ran_elevated, !connect);
    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwitchEngineWintunPreflight {
    ReadyStandard,
    ReadyViaBundledCli,
}

#[cfg(any(target_os = "windows", test))]
fn resolve_windows_tun_switch_wintun_preflight<FProbe>(
    engine: EngineMode,
    service_installed: bool,
    mut probe: FProbe,
) -> Result<SwitchEngineWintunPreflight, (ActionErrorCodeDto, String)>
where
    FProbe: FnMut(bool) -> crate::status::WintunPreflightResult,
{
    if engine != EngineMode::Tun {
        return Ok(SwitchEngineWintunPreflight::ReadyStandard);
    }
    if !service_installed {
        return match probe(false) {
            crate::status::WintunPreflightResult::Ready => {
                Ok(SwitchEngineWintunPreflight::ReadyStandard)
            }
            crate::status::WintunPreflightResult::Missing(msg) => {
                Err((ActionErrorCodeDto::WintunMissing, msg))
            }
            crate::status::WintunPreflightResult::Invalid(msg) => {
                Err((ActionErrorCodeDto::WintunInvalid, msg))
            }
        };
    }
    match probe(true) {
        crate::status::WintunPreflightResult::Ready => {
            Ok(SwitchEngineWintunPreflight::ReadyStandard)
        }
        service_err => match probe(false) {
            crate::status::WintunPreflightResult::Ready => {
                Ok(SwitchEngineWintunPreflight::ReadyViaBundledCli)
            }
            bundle_err => match (service_err, bundle_err) {
                (crate::status::WintunPreflightResult::Invalid(msg), _)
                | (_, crate::status::WintunPreflightResult::Invalid(msg)) => {
                    Err((ActionErrorCodeDto::WintunInvalid, msg))
                }
                (crate::status::WintunPreflightResult::Missing(msg), _)
                | (_, crate::status::WintunPreflightResult::Missing(msg)) => {
                    Err((ActionErrorCodeDto::WintunMissing, msg))
                }
                (
                    crate::status::WintunPreflightResult::Ready,
                    crate::status::WintunPreflightResult::Ready,
                ) => unreachable!("checked above"),
            },
        },
    }
}

fn check_windows_tun_switch_wintun_preflight(
    engine: EngineMode,
    service_installed: bool,
) -> Result<SwitchEngineWintunPreflight, (ActionErrorCodeDto, String)> {
    #[cfg(target_os = "windows")]
    {
        resolve_windows_tun_switch_wintun_preflight(
            engine,
            service_installed,
            crate::status::probe_wintun_preflight,
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (engine, service_installed);
        Ok(SwitchEngineWintunPreflight::ReadyStandard)
    }
}

#[allow(clippy::too_many_arguments)]
fn switch_engine_with<FDetect, FWintun, FRun>(
    engine: EngineModeDto,
    user_cfg_path: &Path,
    fallback_cfg_path: Option<&Path>,
    needs_elevation: bool,
    detect_service: FDetect,
    check_wintun: FWintun,
    run_cli: FRun,
) -> ActionResultDto
where
    FDetect: FnOnce() -> ServiceState,
    FWintun: FnOnce(
        EngineMode,
        bool,
    ) -> Result<SwitchEngineWintunPreflight, (ActionErrorCodeDto, String)>,
    FRun: FnOnce(&[&str], bool, bool) -> SidecarOutcome,
{
    let target = engine_mode_from_dto(engine);
    let label = engine_display_name(target);
    let cli_mode = engine_cli_arg(target);
    let service_state = detect_service();
    let service_installed = service_state != ServiceState::NotInstalled;

    let wintun_plan = match check_wintun(target, service_installed) {
        Ok(plan) => plan,
        Err((code, err)) => return action_err_with_code(redact_message(&err), code),
    };

    if let Err((code, err)) = check_packet_mode_preflight(target) {
        return action_err_with_code(redact_message(&err), code);
    }

    if service_installed {
        let use_bundled_cli = wintun_plan == SwitchEngineWintunPreflight::ReadyViaBundledCli;
        let outcome = if target == EngineMode::Packet {
            run_cli(
                &["engine", cli_mode, "--ack-packet-disclaimer"],
                needs_elevation,
                use_bundled_cli,
            )
        } else {
            run_cli(&["engine", cli_mode], needs_elevation, use_bundled_cli)
        };
        return match outcome {
            SidecarOutcome::Ok(_) => {
                let message = if service_state == ServiceState::Running {
                    format!("Switched engine to {label} mode and restarted background service.")
                } else {
                    format!(
                        "Switched engine to {label} mode. It will take effect when protection is enabled."
                    )
                };
                action_ok(message, Some(false))
            }
            SidecarOutcome::SavedNeedsRestart(msg) => {
                let detail = redact_message(&msg);
                let message = if detail.is_empty() {
                    format!(
                        "Switched engine to {label} mode, but failed to restart the background service. Restart protection to apply changes."
                    )
                } else {
                    format!(
                        "Switched engine to {label} mode, but failed to restart the background service: {detail}"
                    )
                };
                action_ok(message, Some(true))
            }
            SidecarOutcome::Cancelled => action_cancelled(),
            SidecarOutcome::Err(err) => action_err(
                format!(
                    "Failed to switch engine to {label} mode: {}",
                    redact_message(&err)
                ),
                None,
            ),
        };
    }

    let mut file_cfg = match load_seed_file_config(user_cfg_path, fallback_cfg_path, false) {
        Ok((_, cfg)) => cfg,
        Err(err) => {
            return action_err(
                format_config_persistence_error(
                    "Failed to read configuration before switching engine",
                    &err,
                ),
                None,
            );
        }
    };
    file_cfg.schema_version = Some(CONFIG_SCHEMA_VERSION);
    file_cfg.engine = Some(target);
    if target == EngineMode::Packet {
        file_cfg.packet_warning_accepted = Some(true);
    }

    match save_file_config_atomic(user_cfg_path, &file_cfg) {
        Ok(()) => action_ok(
            format!(
                "Saved {label} mode. Background service is not installed yet; install the service to activate it."
            ),
            None,
        ),
        Err(err) => action_err(
            format_config_persistence_error(&format!("Failed to save {label} mode"), &err),
            None,
        ),
    }
}

/// Switches the active transport engine (`TUN`, `Proxy`, or `Packet`).
///
/// When the target is `TUN` on Windows, verifies `wintun.dll` integrity before
/// elevating or persisting (falling back to the portable bundle next to
/// `vdpi-desktop.exe` and running the bundled `vdpi.exe` so it copies the
/// verified DLL into `Program Files\vdpi\bin\` when needed). When the target is
/// `Packet`, verifies packet driver support/integrity first. When switching away
/// from Packet Mode back to TUN/Proxy, cleanly unloads the packet driver service.
/// When the background service is installed, delegates to the `vdpi` CLI sidecar
/// (`engine tun|proxy|packet`). Otherwise persists atomically to `config.toml`.
pub fn switch_engine(engine: EngineModeDto) -> ActionResultDto {
    let target = engine_mode_from_dto(engine);
    // Restarting SCM alone keeps its old executable, even when two builds share a version.
    #[cfg(windows)]
    if target == EngineMode::Packet && is_system_service_installed() {
        if let (Ok(bundled), Ok(installed)) = (
            sidecar::resolve_bundled_vdpi_cli_binary(),
            installed_binary_path(),
        ) {
            if let (Ok(a), Ok(b)) = (
                vdpi::update::sha256_file(&bundled),
                vdpi::update::sha256_file(&installed),
            ) {
                if a != b {
                    // Reuse the guarded repair flow (driver verification, UAC, rollback).
                    return repair_background_service(Some(engine));
                }
            }
        }
    }
    let user_cfg_path = user_config_path();
    let sys_cfg_path = system_config_path();
    let fallback = (sys_cfg_path != user_cfg_path).then_some(sys_cfg_path.as_path());
    let elevated = engine_switch_needs_elevation(target);
    let mut ran_elevated = false;
    let result = switch_engine_with(
        engine,
        &user_cfg_path,
        fallback,
        elevated,
        detect_service_state,
        check_windows_tun_switch_wintun_preflight,
        |args, need_elev, use_bundled_cli| {
            if need_elev {
                ran_elevated = true;
            }
            if use_bundled_cli {
                sidecar::run_bundled_vdpi_cli(args, need_elev, SIDECAR_ENGINE_TIMEOUT_SECS)
            } else {
                run_sidecar_cli(args, need_elev, SIDECAR_ENGINE_TIMEOUT_SECS)
            }
        },
    );
    if target != EngineMode::Packet && result.cancelled != Some(true) {
        stop_packet_driver_best_effort();
    }
    finish_windows_sidecar_mutation(&result, ran_elevated, false);
    result
}

fn normalized_domain_list_lossy(domains: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(domains.len());
    let mut seen = HashSet::with_capacity(domains.len());
    for raw in domains {
        let normalized = raw.trim().to_ascii_lowercase();
        if !normalized.is_empty() && seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn save_dns_and_rules_with<FDetect, FApplySystem>(
    update: DnsConfigUpdateDto,
    primary_config_path: &Path,
    fallback_config_path: Option<&Path>,
    use_system_config: bool,
    default_engine: EngineMode,
    detect_service: FDetect,
    apply_system_config: FApplySystem,
) -> ActionResultDto
where
    FDetect: FnOnce() -> ServiceState,
    FApplySystem: FnOnce(&FileConfig, bool, bool) -> SidecarOutcome,
{
    let validated_dns = match validate_custom_dns_input(&update.dns_addr) {
        Ok(dns) => dns,
        Err(msg) => {
            return action_err(redact_urls_in_text(&msg), None);
        }
    };

    let bypass_domains = match sanitize_domain_list(&update.bypass_domains) {
        Ok(list) => list,
        Err(msg) => {
            return action_err(format!("Invalid bypass domains: {msg}"), None);
        }
    };

    let include_domains = match sanitize_domain_list(&update.include_domains) {
        Ok(list) => list,
        Err(msg) => {
            return action_err(format!("Invalid include domains: {msg}"), None);
        }
    };

    if let Err(err) = BypassPolicy::new(&bypass_domains, &include_domains) {
        return action_err(format!("Invalid domain rule: {}", redact_error(&err)), None);
    }

    let effective_doh = effective_enable_doh(&validated_dns, update.doh_enabled);
    let new_vpn_coexistence = vpn_coexistence_from_dto(update.vpn_coexistence);
    let redacted_dns = redact_dns_for_display(&validated_dns);

    let service_state = detect_service();
    let service_installed = service_state != ServiceState::NotInstalled;
    let service_running = service_state == ServiceState::Running;

    let (seeded_from_primary, mut file_cfg) =
        match load_seed_file_config(primary_config_path, fallback_config_path, use_system_config) {
            Ok(loaded) => loaded,
            Err(err) => {
                return action_err(
                    format_config_persistence_error("Failed to load existing configuration", &err),
                    None,
                );
            }
        };

    let mut prev_runtime = RuntimeConfig {
        engine: default_engine,
        ..RuntimeConfig::default()
    };
    file_cfg.apply_to_runtime(&mut prev_runtime);
    let prev_dns = validate_custom_dns_input(&prev_runtime.dns_addr)
        .unwrap_or_else(|_| prev_runtime.dns_addr.clone());
    let prev_effective_doh = effective_enable_doh(&prev_dns, prev_runtime.enable_doh);
    let prev_bypass = normalized_domain_list_lossy(&prev_runtime.bypass_domains);
    let prev_include = normalized_domain_list_lossy(&prev_runtime.patterns);

    let dns_changed = prev_dns != validated_dns;
    let doh_changed = effective_doh != prev_effective_doh;
    let other_rules_changed = doh_changed
        || prev_runtime.block_quic != update.block_quic
        || prev_runtime.tun_ipv6 != update.tun_ipv6
        || prev_runtime.dns_ipv4_only != update.ipv4_only
        || prev_runtime.vpn_coexistence != new_vpn_coexistence
        || prev_bypass != bypass_domains
        || prev_include != include_domains;
    let anything_changed = dns_changed || other_rules_changed;

    file_cfg.schema_version = Some(CONFIG_SCHEMA_VERSION);
    file_cfg.engine.get_or_insert(default_engine);
    file_cfg.dns_addr = Some(validated_dns);
    file_cfg.doh = Some(effective_doh);
    file_cfg.block_quic = Some(update.block_quic);
    file_cfg.tun_ipv6 = Some(update.tun_ipv6);
    file_cfg.ipv4_only = Some(update.ipv4_only);
    file_cfg.vpn_coexistence = Some(new_vpn_coexistence);
    file_cfg.bypass_domains = Some(bypass_domains);
    file_cfg.include_domains = Some(include_domains);

    if !anything_changed && seeded_from_primary {
        return action_ok(
            "DNS and routing settings are already up to date.",
            Some(false),
        );
    }

    // When a system-scoped service is installed (or a user-scoped service is running and
    // needs an immediate restart), apply ALL changes atomically via a restricted temporary
    // config file through the sidecar so secret DoH URLs never appear on argv, non-DNS rule
    // edits never hit PermissionDenied, and running services restart automatically.
    if service_installed && (use_system_config || service_running) {
        return match apply_system_config(&file_cfg, use_system_config, service_running) {
            SidecarOutcome::Ok(_) => {
                let message = if service_running {
                    format!(
                        "Saved DNS ({redacted_dns}) and routing rules, and restarted background service."
                    )
                } else {
                    format!("Saved DNS ({redacted_dns}) and routing rules.")
                };
                action_ok(message, Some(false))
            }
            SidecarOutcome::SavedNeedsRestart(msg) => {
                let detail = redact_message(&msg);
                let message = if detail.is_empty() {
                    format!(
                        "Saved DNS ({redacted_dns}) and routing rules, but failed to restart the background service. Restart protection to apply changes."
                    )
                } else {
                    format!(
                        "Saved DNS ({redacted_dns}) and routing rules, but failed to restart the background service: {detail}"
                    )
                };
                action_ok(message, Some(true))
            }
            SidecarOutcome::Cancelled => action_cancelled(),
            SidecarOutcome::Err(err) => action_err(
                format!(
                    "Failed to save DNS and routing settings: {}",
                    redact_message(&err)
                ),
                None,
            ),
        };
    }

    if let Err(err) = save_file_config_atomic(primary_config_path, &file_cfg) {
        return action_err(
            format_config_persistence_error("Failed to save DNS and routing settings", &err),
            None,
        );
    }

    let needs_restart = service_running && anything_changed;
    let message = if needs_restart {
        format!(
            "Saved DNS ({redacted_dns}) and routing rules. Restart protection to apply changes."
        )
    } else if !anything_changed {
        "DNS and routing settings are already up to date.".to_string()
    } else {
        format!("Saved DNS ({redacted_dns}) and routing rules.")
    };

    action_ok(message, Some(needs_restart))
}

/// Validates DNS and routing rules, seeds from the active config fallback order,
/// and applies changes either via [`sidecar::apply_config_via_temp_file`] (when a
/// system-scoped service is installed or a user-scoped service is running) or
/// atomically to the user's `config.toml`.
pub fn save_dns_and_rules(update: DnsConfigUpdateDto) -> ActionResultDto {
    let use_system = is_system_service_installed();
    let default_engine = default_engine_for_service_mode(use_system);
    let sys_path = system_config_path();
    let user_path = user_config_path();
    let (primary, fallback) = if use_system {
        (sys_path.as_path(), None)
    } else {
        let fb = (sys_path != user_path).then_some(sys_path.as_path());
        (user_path.as_path(), fb)
    };
    let mut ran_elevated = false;
    let result = save_dns_and_rules_with(
        update,
        primary,
        fallback,
        use_system,
        default_engine,
        detect_service_state,
        |cfg, elevate, restart| {
            if elevate {
                ran_elevated = true;
            }
            sidecar::apply_config_via_temp_file(cfg, elevate, restart)
        },
    );
    finish_windows_sidecar_mutation(&result, ran_elevated, false);
    result
}

#[allow(clippy::too_many_arguments)]
fn save_lan_share_with<FDetect, FApplySystem>(
    update: LanShareUpdateDto,
    primary_config_path: &Path,
    fallback_config_path: Option<&Path>,
    use_system_config: bool,
    default_engine: EngineMode,
    detect_service: FDetect,
    apply_system_config: FApplySystem,
) -> ActionResultDto
where
    FDetect: FnOnce() -> ServiceState,
    FApplySystem: FnOnce(&FileConfig, bool, bool) -> SidecarOutcome,
{
    let service_state = detect_service();
    let service_installed = service_state != ServiceState::NotInstalled;
    let service_running = service_state == ServiceState::Running;

    let (seeded_from_primary, mut file_cfg) =
        match load_seed_file_config(primary_config_path, fallback_config_path, use_system_config) {
            Ok(loaded) => loaded,
            Err(err) => {
                return action_err(
                    format_config_persistence_error("Failed to load existing configuration", &err),
                    None,
                );
            }
        };

    let mut prev_runtime = RuntimeConfig {
        engine: default_engine,
        ..RuntimeConfig::default()
    };
    file_cfg.apply_to_runtime(&mut prev_runtime);
    let prev_enabled = file_cfg.lan_share.unwrap_or(prev_runtime.lan_share);
    let changed = prev_enabled != update.enabled;

    file_cfg.schema_version = Some(CONFIG_SCHEMA_VERSION);
    file_cfg.engine.get_or_insert(default_engine);
    file_cfg.lan_share = Some(update.enabled);

    if !changed && seeded_from_primary {
        return action_ok("LAN Share settings are already up to date.", Some(false));
    }

    let state_word = if update.enabled {
        "enabled"
    } else {
        "disabled"
    };

    if service_installed && (use_system_config || service_running) {
        return match apply_system_config(&file_cfg, use_system_config, service_running) {
            SidecarOutcome::Ok(_) => {
                let message = if service_running {
                    format!("LAN Share {state_word} and restarted background service.")
                } else {
                    format!("LAN Share {state_word}.")
                };
                action_ok(message, Some(false))
            }
            SidecarOutcome::SavedNeedsRestart(msg) => {
                let detail = redact_message(&msg);
                let message = if detail.is_empty() {
                    format!(
                        "LAN Share {state_word}, but failed to restart the background service. Restart protection to apply changes."
                    )
                } else {
                    format!(
                        "LAN Share {state_word}, but failed to restart the background service: {detail}"
                    )
                };
                action_ok(message, Some(true))
            }
            SidecarOutcome::Cancelled => action_cancelled(),
            SidecarOutcome::Err(err) => action_err(
                format!(
                    "Failed to save LAN Share settings: {}",
                    redact_message(&err)
                ),
                None,
            ),
        };
    }

    if let Err(err) = save_file_config_atomic(primary_config_path, &file_cfg) {
        return action_err(
            format_config_persistence_error("Failed to save LAN Share settings", &err),
            None,
        );
    }

    let needs_restart = service_running && changed;
    let message = if needs_restart {
        format!("LAN Share {state_word}. Restart protection to apply changes.")
    } else {
        format!("LAN Share {state_word}.")
    };

    action_ok(message, Some(needs_restart))
}

/// Saves the opt-in LAN Share (`lan_share`) setting atomically via the sidecar
/// when a system service is installed (or a user service is running) or directly
/// to the user `config.toml`.
pub fn save_lan_share(update: LanShareUpdateDto) -> ActionResultDto {
    let use_system = is_system_service_installed();
    let default_engine = default_engine_for_service_mode(use_system);
    let sys_path = system_config_path();
    let user_path = user_config_path();
    let (primary, fallback) = if use_system {
        (sys_path.as_path(), None)
    } else {
        let fb = (sys_path != user_path).then_some(sys_path.as_path());
        (user_path.as_path(), fb)
    };
    let mut ran_elevated = false;
    let result = save_lan_share_with(
        update,
        primary,
        fallback,
        use_system,
        default_engine,
        detect_service_state,
        |cfg, elevate, restart| {
            if elevate {
                ran_elevated = true;
            }
            sidecar::apply_config_via_temp_file(cfg, elevate, restart)
        },
    );
    finish_windows_sidecar_mutation(&result, ran_elevated, false);
    result
}

#[cfg(target_os = "windows")]
pub(crate) fn packet_driver_sidecar_result(
    outcome: SidecarOutcome,
    ok_message: &str,
    err_prefix: &str,
) -> ActionResultDto {
    match outcome {
        SidecarOutcome::Ok(_) => action_ok(ok_message, Some(true)),
        SidecarOutcome::SavedNeedsRestart(_) => action_ok(ok_message, Some(true)),
        SidecarOutcome::Cancelled => action_cancelled(),
        SidecarOutcome::Err(detail) => action_err(format!("{err_prefix}: {detail}"), Some(true)),
    }
}

/// Removes vdpi's verified WinDivert files and stopped registration.
/// A still-loaded driver can require a restart and another cleanup attempt.
pub fn remove_packet_driver() -> ActionResultDto {
    const REMOVED: &str = "vdpi's WinDivert cleanup is complete.";
    #[cfg(target_os = "windows")]
    if !vdpi::platform::windows_service::is_elevated() {
        return match sidecar::remove_win_divert_elevated() {
            Ok(SidecarOutcome::Ok(_)) => action_ok(REMOVED, Some(false)),
            Err(err) => action_err(err.to_string(), Some(true)),
            Ok(SidecarOutcome::Cancelled) => action_cancelled(),
            Ok(SidecarOutcome::SavedNeedsRestart(_)) => action_err("Unexpected config result during WinDivert cleanup.", None),
            Ok(SidecarOutcome::Err(detail)) => action_err(format!("Failed to remove packet driver: {detail}"), None),
        };
    }

    match vdpi_packet::remove_packet_driver(None) {
        Ok(()) => action_ok(REMOVED, Some(false)),
        Err(err) if err.is::<vdpi_packet::driver::PacketDriverRestartRequired>() => {
            action_err(err.to_string(), Some(true))
        }
        Err(err) => action_err(
            format_config_persistence_error("Failed to remove packet driver", &err),
            None,
        ),
    }
}

#[cfg(target_os = "windows")]
fn verified_wintun_archive_dll(
    archive: &[u8],
    archive_sha256: &str,
    member: &str,
    dll_sha256: &str,
    stage_archive: impl FnOnce(&[u8]) -> anyhow::Result<fs::File>,
) -> anyhow::Result<Vec<u8>> {
    use anyhow::{bail, Context};
    use std::os::windows::process::CommandExt;
    use vdpi::update::{sha256_hex, windows_system_tar_exe};
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    // Never send network bytes to the ZIP parser until the entire release archive matches.
    if sha256_hex(archive) != archive_sha256 {
        bail!("Wintun archive SHA-256 verification failed.");
    }
    let tar = windows_system_tar_exe()?;
    let system_dir = tar
        .parent()
        .context("Cannot find Windows system directory")?;
    // Windows tar needs seekable stdin for ZIPs. Pass an already-open file handle instead
    // of reopening a staging path; extract only the fixed member to stdout, never to disk.
    let staged_archive = stage_archive(archive)?;
    let output = Command::new(&tar)
        .current_dir(system_dir)
        .args(["-xOf", "-", "--", member])
        .stdin(Stdio::from(staged_archive))
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("Could not run Windows system tar.exe to extract verified Wintun")?;
    if !output.status.success() {
        bail!(
            "Could not extract the pinned Wintun DLL from its archive ({}).",
            output.status
        );
    }

    if sha256_hex(&output.stdout) != dll_sha256 {
        bail!("Wintun DLL SHA-256 verification failed.");
    }
    Ok(output.stdout)
}

const PROVISION_WINTUN_FLAG: &str = "--internal-provision-wintun";

#[cfg(target_os = "windows")]
fn provision_wintun_elevated() -> anyhow::Result<()> {
    use anyhow::{bail, Context};
    use vdpi::platform::windows_service::is_elevated;
    use vdpi::platform::windows_tun::{
        expected_wintun_dll_sha256, publish_verified_wintun_dll, stage_verified_wintun_archive,
        WINTUN_ZIP_SHA256,
    };

    const URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";
    const MAX_ARCHIVE_BYTES: usize = 4 * 1024 * 1024;
    if !is_elevated() {
        bail!("Administrator permission is required to provision Wintun.");
    }
    let expected_dll = expected_wintun_dll_sha256()?;
    let member = match std::env::consts::ARCH {
        "x86_64" => "wintun/bin/amd64/wintun.dll",
        "aarch64" => "wintun/bin/arm64/wintun.dll",
        _ => bail!("This Windows architecture is not supported by Wintun provisioning."),
    };

    let archive = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("Could not start the Wintun downloader")?
        .block_on(async {
            let client = reqwest::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(45))
                .build()?;
            let mut response = client.get(URL).send().await?;
            if response.status() != reqwest::StatusCode::OK {
                bail!("Wintun download returned HTTP {}.", response.status());
            }
            if response
                .content_length()
                .is_some_and(|n| n > MAX_ARCHIVE_BYTES as u64)
            {
                bail!("Wintun download exceeded the archive size limit.");
            }
            let mut archive = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if chunk.len() > MAX_ARCHIVE_BYTES - archive.len() {
                    bail!("Wintun download exceeded the archive size limit.");
                }
                archive.extend_from_slice(&chunk);
            }
            Ok(archive)
        })?;
    let dll = verified_wintun_archive_dll(
        &archive,
        WINTUN_ZIP_SHA256,
        member,
        expected_dll,
        stage_verified_wintun_archive,
    )?;
    publish_verified_wintun_dll(&dll)
}

/// Handles the argument-only UAC child before Tauri/WebView startup.
/// No caller-provided URLs, digests, input paths or output paths are accepted.
pub fn try_run_internal_wintun_provision_cli() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new(PROVISION_WINTUN_FLAG)) {
        return None;
    }
    if args.next().is_some() {
        return Some(2);
    }
    #[cfg(target_os = "windows")]
    {
        Some(match provision_wintun_elevated() {
            Ok(()) => 0,
            Err(err) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "{}",
                    redact_urls_in_text(&format!("{err:#}"))
                );
                1
            }
        })
    }
    #[cfg(not(target_os = "windows"))]
    Some(2)
}

/// Downloads and provisions Wintun on explicit request. Run on a blocking worker.
pub fn provision_wintun() -> ActionResultDto {
    #[cfg(target_os = "windows")]
    {
        use crate::status::{probe_wintun_preflight, WintunPreflightResult};
        use std::path::Prefix;
        use vdpi::platform::windows_service::{is_elevated, relaunch_elevated_and_wait};

        const READY: &str = "Wintun is verified and ready for Full-PC (TUN) mode.";
        if matches!(probe_wintun_preflight(false), WintunPreflightResult::Ready) {
            return action_ok(READY, Some(false));
        }
        if let Err(err) = vdpi::platform::windows_tun::expected_wintun_dll_sha256() {
            return action_err(err.to_string(), None);
        }
        let result = if is_elevated() {
            provision_wintun_elevated()
        } else {
            (|| -> anyhow::Result<()> {
                let exe = strip_windows_verbatim_prefix(&std::env::current_exe()?);
                if !exe.is_absolute()
                    || !matches!(exe.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
                {
                    anyhow::bail!("Cannot elevate Desktop from a non-local executable path.");
                }
                verify_no_symlinks_in_path(&exe, false).map_err(anyhow::Error::msg)?;
                relaunch_elevated_and_wait(&[PROVISION_WINTUN_FLAG.to_string()])
            })()
        };
        if let Err(err) = result {
            let message = redact_urls_in_text(&format!("{err:#}"));
            if message.starts_with("UAC elevation was cancelled.") {
                return action_cancelled();
            }
            return action_err(format!("Could not provision Wintun: {message}"), None);
        }
        match probe_wintun_preflight(false) {
            WintunPreflightResult::Ready => action_ok(READY, Some(false)),
            WintunPreflightResult::Missing(message) => {
                action_err_with_code(message, ActionErrorCodeDto::WintunMissing)
            }
            WintunPreflightResult::Invalid(message) => {
                action_err_with_code(message, ActionErrorCodeDto::WintunInvalid)
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    action_err("Wintun provisioning is only supported on Windows.", None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VersionGuardMode {
    Install,
    Upgrade,
    Repair,
}

fn check_version_guard(
    mode: VersionGuardMode,
    service_installed: bool,
    installed_binary_present: bool,
    installed_version: Option<&str>,
    bundled_version: Option<&str>,
) -> Option<ActionResultDto> {
    match mode {
        VersionGuardMode::Install => {
            if !service_installed && !installed_binary_present && installed_version.is_none() {
                return None;
            }
            if let Some(inst) = installed_version {
                let Some(bundled) = bundled_version else {
                    return Some(action_err_with_code(
                        format!(
                            "Could not determine the bundled vdpi CLI version to compare against installed v{inst}."
                        ),
                        ActionErrorCodeDto::VersionUnknown,
                    ));
                };
                match compare_versions(bundled, inst) {
                    VersionRelation::Older => Some(action_err_with_code(
                        format!(
                            "Refusing to downgrade installed vdpi v{inst} to older bundled v{bundled}. Download the latest vdpi Desktop release or uninstall the newer CLI first."
                        ),
                        ActionErrorCodeDto::DowngradeBlocked,
                    )),
                    VersionRelation::Unknown => Some(action_err_with_code(
                        format!(
                            "Cannot safely compare installed vdpi version ({inst}) with bundled version ({bundled})."
                        ),
                        ActionErrorCodeDto::VersionUnknown,
                    )),
                    VersionRelation::Newer | VersionRelation::Same => None,
                }
            } else if installed_binary_present {
                Some(action_err_with_code(
                    "Could not determine the currently installed vdpi CLI version. Use Repair to overwrite the existing installation.",
                    ActionErrorCodeDto::VersionUnknown,
                ))
            } else {
                None
            }
        }
        VersionGuardMode::Upgrade => {
            if !service_installed && !installed_binary_present && installed_version.is_none() {
                return Some(action_err(
                    "Background service is not installed. Install the service first.",
                    None,
                ));
            }
            let (Some(inst), Some(bundled)) = (installed_version, bundled_version) else {
                return Some(action_err_with_code(
                    "Could not determine installed or bundled vdpi CLI version to perform a safe upgrade. Use Repair if the installed binary is missing or damaged.",
                    ActionErrorCodeDto::VersionUnknown,
                ));
            };
            match compare_versions(bundled, inst) {
                VersionRelation::Newer => None,
                VersionRelation::Same => Some(action_ok_with_code(
                    format!("Background service is already up to date (v{inst})."),
                    Some(false),
                    ActionErrorCodeDto::AlreadyUpToDate,
                )),
                VersionRelation::Older => Some(action_err_with_code(
                    format!(
                        "Refusing to downgrade installed vdpi v{inst} to older bundled v{bundled}. Download the latest vdpi Desktop release instead."
                    ),
                    ActionErrorCodeDto::DowngradeBlocked,
                )),
                VersionRelation::Unknown => Some(action_err_with_code(
                    format!(
                        "Cannot safely compare installed vdpi version ({inst}) with bundled version ({bundled})."
                    ),
                    ActionErrorCodeDto::VersionUnknown,
                )),
            }
        }
        VersionGuardMode::Repair => {
            let Some(inst) = installed_version else {
                // Missing or unreadable installed binary is explicitly allowed to be repaired.
                return None;
            };
            let Some(bundled) = bundled_version else {
                return Some(action_err_with_code(
                    format!(
                        "Could not determine the bundled vdpi CLI version to compare against installed v{inst}."
                    ),
                    ActionErrorCodeDto::VersionUnknown,
                ));
            };
            match compare_versions(bundled, inst) {
                VersionRelation::Older => Some(action_err_with_code(
                    format!(
                        "Refusing to downgrade installed vdpi v{inst} to older bundled v{bundled} during repair. Download the latest vdpi Desktop release instead."
                    ),
                    ActionErrorCodeDto::DowngradeBlocked,
                )),
                VersionRelation::Unknown => Some(action_err_with_code(
                    format!(
                        "Cannot safely compare installed vdpi version ({inst}) with bundled version ({bundled})."
                    ),
                    ActionErrorCodeDto::VersionUnknown,
                )),
                VersionRelation::Newer | VersionRelation::Same => None,
            }
        }
    }
}

fn installed_binary_exists_on_disk() -> bool {
    let user_or_win = installed_binary_path().ok().is_some_and(|p| p.is_file());
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        user_or_win || Path::new(vdpi::service::UNIX_SYSTEM_BIN_PATH).is_file()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        user_or_win
    }
}

fn check_windows_tun_wintun_preflight(
    engine: EngineMode,
    service_installed_runtime: bool,
) -> Result<(), (ActionErrorCodeDto, String)> {
    #[cfg(target_os = "windows")]
    if engine == EngineMode::Tun {
        return match crate::status::probe_wintun_preflight(service_installed_runtime) {
            crate::status::WintunPreflightResult::Ready => Ok(()),
            crate::status::WintunPreflightResult::Missing(msg) => {
                Err((ActionErrorCodeDto::WintunMissing, msg))
            }
            crate::status::WintunPreflightResult::Invalid(msg) => {
                Err((ActionErrorCodeDto::WintunInvalid, msg))
            }
        };
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (engine, service_installed_runtime);
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
fn resolve_verified_user_config_for_fresh_install_in(
    user_cfg_path: &Path,
    validate_windows_syntax: bool,
) -> Option<String> {
    let clean = strip_windows_verbatim_prefix(user_cfg_path);
    let raw = clean.to_str()?;
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return None;
    }
    if validate_windows_syntax && validate_windows_path_syntax(raw).is_err() {
        return None;
    }
    verify_no_symlinks_in_path(&clean, false).ok()?;
    let meta = fs::symlink_metadata(&clean).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return None;
    }
    Some(raw.to_string())
}

#[cfg(any(target_os = "windows", test))]
fn resolve_windows_fresh_install_seed_config_from(
    service_state: ServiceState,
    user_cfg_path: &Path,
    system_cfg_path: &Path,
    validate_windows_syntax: bool,
) -> Option<String> {
    if service_state != ServiceState::NotInstalled {
        return None;
    }
    resolve_verified_user_config_for_fresh_install_in(user_cfg_path, validate_windows_syntax)
        .or_else(|| {
            if system_cfg_path != user_cfg_path {
                resolve_verified_user_config_for_fresh_install_in(
                    system_cfg_path,
                    validate_windows_syntax,
                )
            } else {
                None
            }
        })
}

#[cfg(target_os = "windows")]
fn resolve_windows_fresh_install_seed_config(service_state: ServiceState) -> Option<String> {
    let user_cfg = user_config_path();
    let sys_cfg = system_config_path();
    resolve_windows_fresh_install_seed_config_from(service_state, &user_cfg, &sys_cfg, true)
}

#[cfg(not(target_os = "windows"))]
fn resolve_windows_fresh_install_seed_config(_service_state: ServiceState) -> Option<String> {
    None
}

fn probe_bundled_cli_for_action() -> (Result<(), String>, Result<Option<String>, String>) {
    match sidecar::resolve_bundled_vdpi_cli_binary() {
        Ok(path) => match crate::status::probe_bundled_cli_version_detailed(&path) {
            BundledVersionProbe::Version(ver) => (Ok(()), Ok(Some(ver))),
            BundledVersionProbe::Unparseable => (Ok(()), Ok(None)),
            BundledVersionProbe::LaunchFailed(err) => (Ok(()), Err(err)),
        },
        Err(err) => (Err(err), Ok(None)),
    }
}

fn effective_installed_version_for_guard<FLive>(
    service_state: ServiceState,
    disk_installed_version: Option<String>,
    probe_live_version: FLive,
) -> Option<String>
where
    FLive: FnOnce() -> Option<String>,
{
    if disk_installed_version.is_some() {
        return disk_installed_version;
    }
    if service_state == ServiceState::Running {
        return probe_live_version();
    }
    None
}

fn install_background_service_with<FRun>(
    engine: EngineMode,
    needs_elevation: bool,
    seed_config_path: Option<&str>,
    run_cli: FRun,
) -> ActionResultDto
where
    FRun: FnOnce(&[&str], bool) -> SidecarOutcome,
{
    let flag = engine_install_flag(engine);
    let outcome = match (seed_config_path, engine == EngineMode::Packet) {
        (Some(cfg_path), true) => run_cli(
            &[
                "--config",
                cfg_path,
                "install",
                flag,
                "--ack-packet-disclaimer",
            ],
            needs_elevation,
        ),
        (None, true) => run_cli(
            &["install", flag, "--ack-packet-disclaimer"],
            needs_elevation,
        ),
        (Some(cfg_path), false) => {
            run_cli(&["--config", cfg_path, "install", flag], needs_elevation)
        }
        (None, false) => run_cli(&["install", flag], needs_elevation),
    };
    match outcome {
        SidecarOutcome::Ok(_) => action_ok(
            format!(
                "Installed and started vdpi background service ({} mode).",
                engine_display_name(engine)
            ),
            Some(false),
        ),
        SidecarOutcome::SavedNeedsRestart(msg) => {
            let detail = redact_message(&msg);
            let message = if detail.is_empty() {
                format!(
                    "Installed vdpi background service ({} mode), but failed to restart the background service. Restart protection to apply changes.",
                    engine_display_name(engine)
                )
            } else {
                format!(
                    "Installed vdpi background service ({} mode), but failed to restart the background service: {detail}",
                    engine_display_name(engine)
                )
            };
            action_ok(message, Some(true))
        }
        SidecarOutcome::Cancelled => action_cancelled(),
        SidecarOutcome::Err(err) => action_err(
            format!(
                "Failed to install background service: {}",
                redact_message(&err)
            ),
            None,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn install_background_service_checked_with<FRun>(
    engine: EngineMode,
    needs_elevation: bool,
    seed_config_path: Option<&str>,
    bundled_cli_result: Result<(), String>,
    bundled_version_probe: Result<Option<&str>, &str>,
    wintun_preflight: Result<(), (ActionErrorCodeDto, String)>,
    service_installed: bool,
    installed_binary_present: bool,
    installed_version: Option<&str>,
    run_cli: FRun,
) -> ActionResultDto
where
    FRun: FnOnce(&[&str], bool) -> SidecarOutcome,
{
    if let Err(err) = bundled_cli_result {
        return action_err_with_code(redact_message(&err), ActionErrorCodeDto::BundledCliMissing);
    }
    let bundled_version = match bundled_version_probe {
        Ok(ver) => ver,
        Err(launch_err) => return action_err(redact_message(launch_err), None),
    };
    if let Err((code, err)) = wintun_preflight {
        return action_err_with_code(redact_message(&err), code);
    }
    if let Some(blocked) = check_version_guard(
        VersionGuardMode::Install,
        service_installed,
        installed_binary_present,
        installed_version,
        bundled_version,
    ) {
        return blocked;
    }
    install_background_service_with(engine, needs_elevation, seed_config_path, run_cli)
}

/// Installs and starts the OS background `vdpi` service via ONLY the bundled
/// `vdpi` CLI sidecar (`install --tun` or `install --proxy`) so SCM/launchd/systemd
/// always registers the `vdpi` engine binary rather than `vdpi-desktop`.
///
/// Pre-checks bundled sidecar presence, AV/Win32 launch health, Wintun availability
/// and integrity on Windows for TUN mode, and strict semver downgrade prevention
/// (falling back to live daemon version when running) before requesting elevation.
/// On Windows fresh installs, passes `--config <user_config_path>` when verified so
/// over-the-shoulder UAC preserves pre-install user config without secrets on argv.
pub fn install_background_service(engine: Option<EngineModeDto>) -> ActionResultDto {
    let (bundled_cli_result, bundled_version_probe) = probe_bundled_cli_for_action();

    let service_state = detect_service_state();
    let service_installed = service_state != ServiceState::NotInstalled;
    let use_system = is_system_service_installed();
    let cfg = load_effective_runtime_config(use_system);
    let target_engine = engine.map(engine_mode_from_dto).unwrap_or(cfg.engine);
    let wintun_preflight = check_windows_tun_wintun_preflight(target_engine, false)
        .and_then(|()| check_packet_mode_preflight(target_engine));
    if target_engine == EngineMode::Packet && wintun_preflight.is_ok() {
        persist_user_packet_warning_accepted();
    }
    let installed_binary_present = installed_binary_exists_on_disk();
    let disk_installed_version = detect_installed_info().and_then(|info| info.installed_version);
    let installed_version =
        effective_installed_version_for_guard(service_state, disk_installed_version, || {
            crate::status::probe_live_version_quick(&cfg)
        });
    let seed_config_path = resolve_windows_fresh_install_seed_config(service_state);
    let elevated = install_needs_elevation(target_engine, use_system);

    let mut ran_elevated = false;
    let result = install_background_service_checked_with(
        target_engine,
        elevated,
        seed_config_path.as_deref(),
        bundled_cli_result,
        bundled_version_probe
            .as_ref()
            .map(|opt| opt.as_deref())
            .map_err(String::as_str),
        wintun_preflight,
        service_installed,
        installed_binary_present,
        installed_version.as_deref(),
        |args, need_elev| {
            if need_elev {
                ran_elevated = true;
            }
            sidecar::run_bundled_vdpi_cli(args, need_elev, SIDECAR_INSTALL_TIMEOUT_SECS)
        },
    );
    finish_windows_sidecar_mutation(&result, ran_elevated, false);
    result
}

#[allow(clippy::too_many_arguments)]
fn upgrade_background_service_with<FRun>(
    needs_elevation: bool,
    bundled_cli_result: Result<(), String>,
    bundled_version_probe: Result<Option<&str>, &str>,
    wintun_preflight: Result<(), (ActionErrorCodeDto, String)>,
    service_installed: bool,
    installed_binary_present: bool,
    installed_version: Option<&str>,
    run_cli: FRun,
) -> ActionResultDto
where
    FRun: FnOnce(&[&str], bool) -> SidecarOutcome,
{
    if let Err(err) = bundled_cli_result {
        return action_err_with_code(redact_message(&err), ActionErrorCodeDto::BundledCliMissing);
    }
    let bundled_version = match bundled_version_probe {
        Ok(ver) => ver,
        Err(launch_err) => return action_err(redact_message(launch_err), None),
    };
    if let Some(blocked) = check_version_guard(
        VersionGuardMode::Upgrade,
        service_installed,
        installed_binary_present,
        installed_version,
        bundled_version,
    ) {
        return blocked;
    }
    if let Err((code, err)) = wintun_preflight {
        return action_err_with_code(redact_message(&err), code);
    }

    let target_ver_suffix = bundled_version
        .map(|v| format!(" to v{}", v.trim_start_matches(['v', 'V'])))
        .unwrap_or_default();

    match run_cli(&["install", "--upgrade"], needs_elevation) {
        SidecarOutcome::Ok(_) => action_ok(
            format!("Upgraded vdpi background service{target_ver_suffix}."),
            Some(false),
        ),
        SidecarOutcome::SavedNeedsRestart(msg) => {
            let detail = redact_message(&msg);
            let message = if detail.is_empty() {
                format!(
                    "Upgraded vdpi background service{target_ver_suffix}, but failed to restart the background service. Restart protection to apply changes."
                )
            } else {
                format!(
                    "Upgraded vdpi background service{target_ver_suffix}, but failed to restart the background service: {detail}"
                )
            };
            action_ok(message, Some(true))
        }
        SidecarOutcome::Cancelled => action_cancelled(),
        SidecarOutcome::Err(err) => action_err(
            format!(
                "Failed to upgrade background service: {}",
                redact_message(&err)
            ),
            None,
        ),
    }
}

/// Upgrades an already-installed `vdpi` background service in-place using ONLY
/// the bundled `vdpi` CLI (`install --upgrade`), preserving existing `config.toml`.
///
/// Refuses downgrades when the installed/running version is newer than the bundled
/// version (`DowngradeBlocked`), verifies Windows Wintun integrity when configured
/// for TUN, and no-ops (`AlreadyUpToDate`) when versions match.
pub fn upgrade_background_service() -> ActionResultDto {
    let (bundled_cli_result, bundled_version_probe) = probe_bundled_cli_for_action();

    let service_state = detect_service_state();
    let service_installed = service_state != ServiceState::NotInstalled;
    let use_system = is_system_service_installed();
    let cfg = load_effective_runtime_config(use_system);
    let wintun_preflight = check_windows_tun_wintun_preflight(cfg.engine, false)
        .and_then(|()| check_packet_mode_preflight(cfg.engine));
    let installed_binary_present = installed_binary_exists_on_disk();
    let disk_installed_version = detect_installed_info().and_then(|info| info.installed_version);
    let installed_version =
        effective_installed_version_for_guard(service_state, disk_installed_version, || {
            crate::status::probe_live_version_quick(&cfg)
        });
    let elevated = upgrade_needs_elevation(cfg.engine, use_system);

    let mut ran_elevated = false;
    let result = upgrade_background_service_with(
        elevated,
        bundled_cli_result,
        bundled_version_probe
            .as_ref()
            .map(|opt| opt.as_deref())
            .map_err(String::as_str),
        wintun_preflight,
        service_installed,
        installed_binary_present,
        installed_version.as_deref(),
        |args, need_elev| {
            if need_elev {
                ran_elevated = true;
            }
            sidecar::run_bundled_vdpi_cli(args, need_elev, SIDECAR_INSTALL_TIMEOUT_SECS)
        },
    );
    finish_windows_sidecar_mutation(&result, ran_elevated, false);
    result
}

#[allow(clippy::too_many_arguments)]
fn repair_background_service_with<FRun>(
    service_state: ServiceState,
    explicit_engine: Option<EngineMode>,
    effective_engine: EngineMode,
    needs_elevation: bool,
    seed_config_path: Option<&str>,
    bundled_cli_result: Result<(), String>,
    bundled_version_probe: Result<Option<&str>, &str>,
    wintun_preflight: Result<(), (ActionErrorCodeDto, String)>,
    installed_binary_present: bool,
    installed_version: Option<&str>,
    run_cli: FRun,
) -> ActionResultDto
where
    FRun: FnOnce(&[&str], bool) -> SidecarOutcome,
{
    if let Err(err) = bundled_cli_result {
        return action_err_with_code(redact_message(&err), ActionErrorCodeDto::BundledCliMissing);
    }
    let bundled_version = match bundled_version_probe {
        Ok(ver) => ver,
        Err(launch_err) => return action_err(redact_message(launch_err), None),
    };
    if let Err((code, err)) = wintun_preflight {
        return action_err_with_code(redact_message(&err), code);
    }
    let service_installed = service_state != ServiceState::NotInstalled;
    if let Some(blocked) = check_version_guard(
        VersionGuardMode::Repair,
        service_installed,
        installed_binary_present,
        installed_version,
        bundled_version,
    ) {
        return blocked;
    }

    let flag = engine_install_flag(effective_engine);
    let is_packet = effective_engine == EngineMode::Packet;
    let outcome = if !service_installed {
        match (seed_config_path, is_packet) {
            (Some(cfg_path), true) => run_cli(
                &[
                    "--config",
                    cfg_path,
                    "install",
                    flag,
                    "--ack-packet-disclaimer",
                ],
                needs_elevation,
            ),
            (None, true) => run_cli(
                &["install", flag, "--ack-packet-disclaimer"],
                needs_elevation,
            ),
            (Some(cfg_path), false) => {
                run_cli(&["--config", cfg_path, "install", flag], needs_elevation)
            }
            (None, false) => run_cli(&["install", flag], needs_elevation),
        }
    } else if explicit_engine.is_some() {
        if is_packet {
            run_cli(
                &["install", "--upgrade", flag, "--ack-packet-disclaimer"],
                needs_elevation,
            )
        } else {
            run_cli(&["install", "--upgrade", flag], needs_elevation)
        }
    } else if is_packet {
        run_cli(
            &["install", "--upgrade", "--ack-packet-disclaimer"],
            needs_elevation,
        )
    } else {
        run_cli(&["install", "--upgrade"], needs_elevation)
    };

    let restarted_or_installed = !service_installed || service_state == ServiceState::Running;
    match outcome {
        SidecarOutcome::Ok(_) => {
            let message = if restarted_or_installed {
                format!(
                    "Repaired and restarted vdpi background service ({} mode).",
                    engine_display_name(effective_engine)
                )
            } else {
                format!(
                    "Repaired vdpi background service ({} mode).",
                    engine_display_name(effective_engine)
                )
            };
            action_ok(message, Some(false))
        }
        SidecarOutcome::SavedNeedsRestart(msg) => {
            let detail = redact_message(&msg);
            let message = if detail.is_empty() {
                format!(
                    "Repaired vdpi background service ({} mode), but failed to restart the background service. Restart protection to apply changes.",
                    engine_display_name(effective_engine)
                )
            } else {
                format!(
                    "Repaired vdpi background service ({} mode), but failed to restart the background service: {detail}",
                    engine_display_name(effective_engine)
                )
            };
            action_ok(message, Some(true))
        }
        SidecarOutcome::Cancelled => action_cancelled(),
        SidecarOutcome::Err(err) => action_err(
            format!(
                "Failed to repair background service: {}",
                redact_message(&err)
            ),
            None,
        ),
    }
}

/// Repairs or reinstalls the `vdpi` background service using ONLY the bundled
/// `vdpi` CLI (`install --upgrade`, or fresh `install --tun|--proxy` if not yet
/// installed), refusing downgrades when the installed or running daemon version
/// is newer than bundled.
pub fn repair_background_service(engine: Option<EngineModeDto>) -> ActionResultDto {
    let (bundled_cli_result, bundled_version_probe) = probe_bundled_cli_for_action();

    let service_state = detect_service_state();
    let use_system = is_system_service_installed();
    let cfg = load_effective_runtime_config(use_system);
    let explicit_engine = engine.map(engine_mode_from_dto);
    let effective_engine = explicit_engine.unwrap_or(cfg.engine);
    let wintun_preflight = check_windows_tun_wintun_preflight(effective_engine, false)
        .and_then(|()| check_packet_mode_preflight(effective_engine));
    if effective_engine == EngineMode::Packet && wintun_preflight.is_ok() {
        persist_user_packet_warning_accepted();
    }
    let installed_binary_present = installed_binary_exists_on_disk();
    let disk_installed_version = detect_installed_info().and_then(|info| info.installed_version);
    let installed_version =
        effective_installed_version_for_guard(service_state, disk_installed_version, || {
            crate::status::probe_live_version_quick(&cfg)
        });
    let seed_config_path = resolve_windows_fresh_install_seed_config(service_state);
    let elevated = upgrade_needs_elevation(effective_engine, use_system);

    let mut ran_elevated = false;
    let result = repair_background_service_with(
        service_state,
        explicit_engine,
        effective_engine,
        elevated,
        seed_config_path.as_deref(),
        bundled_cli_result,
        bundled_version_probe
            .as_ref()
            .map(|opt| opt.as_deref())
            .map_err(String::as_str),
        wintun_preflight,
        installed_binary_present,
        installed_version.as_deref(),
        |args, need_elev| {
            if need_elev {
                ran_elevated = true;
            }
            sidecar::run_bundled_vdpi_cli(args, need_elev, SIDECAR_INSTALL_TIMEOUT_SECS)
        },
    );
    finish_windows_sidecar_mutation(&result, ran_elevated, false);
    result
}

fn uninstall_background_service_with<FRun>(needs_elevation: bool, run_cli: FRun) -> ActionResultDto
where
    FRun: FnOnce(&[&str], bool) -> SidecarOutcome,
{
    // Omitting `--purge` instructs `vdpi uninstall` to keep user/system `config.toml`
    // intact as promised in the desktop confirmation dialog.
    match run_cli(&["uninstall"], needs_elevation) {
        SidecarOutcome::Ok(_) => action_ok(
            "Uninstalled vdpi background service and restored system proxy settings.",
            Some(false),
        ),
        SidecarOutcome::SavedNeedsRestart(msg) => {
            let detail = redact_message(&msg);
            let message = if detail.is_empty() {
                "Uninstalled vdpi background service. Restart protection if needed.".to_string()
            } else {
                detail
            };
            action_ok(message, Some(true))
        }
        SidecarOutcome::Cancelled => action_cancelled(),
        SidecarOutcome::Err(err) => action_err(
            format!(
                "Failed to uninstall background service: {}",
                redact_message(&err)
            ),
            None,
        ),
    }
}

/// Starts a temporary ("Run for now") `vdpi` session using the bundled CLI binary
/// without installing any OS startup service. Defaults to TUN mode.
pub fn start_temporary_session(
    state: &crate::state::DesktopAppState,
    engine: Option<EngineModeDto>,
) -> ActionResultDto {
    let target_engine = engine.map(engine_mode_from_dto).unwrap_or(EngineMode::Tun);

    if let Err(err) = sidecar::resolve_bundled_vdpi_cli_binary() {
        return action_err_with_code(redact_message(&err), ActionErrorCodeDto::BundledCliMissing);
    }

    if let Err((code, err)) = check_windows_tun_wintun_preflight(target_engine, false) {
        return action_err_with_code(redact_message(&err), code);
    }

    if let Err((code, err)) = check_packet_mode_preflight(target_engine) {
        return action_err_with_code(redact_message(&err), code);
    }

    if target_engine == EngineMode::Packet {
        persist_user_packet_warning_accepted();
    }

    // Stop any previous temporary session cleanly before launching a new one.
    if state.temporary_session_active() {
        let _ = stop_temporary_session(state);
    }

    let root = match vdpi_root_dir() {
        Ok(dir) => dir,
        Err(err) => {
            return action_err(
                format!(
                    "Failed to locate vdpi data directory: {}",
                    redact_message(&format!("{err:#}"))
                ),
                None,
            );
        }
    };
    if let Err(err) = fs::create_dir_all(&root) {
        return action_err(
            format!(
                "Failed to prepare vdpi data directory: {}",
                redact_message(&err.to_string())
            ),
            None,
        );
    }

    static SESSION_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SESSION_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let gui_pid = std::process::id();
    let stop_file = root.join(format!("session-stop-{gui_pid}-{seq}.flag"));
    let _ = fs::remove_file(&stop_file);

    let stop_file_str = stop_file.to_string_lossy().into_owned();
    let parent_pid_str = gui_pid.to_string();
    let engine_flag = engine_install_flag(target_engine);
    let user_cfg = user_config_path();
    let user_cfg_str = user_cfg.to_string_lossy().into_owned();
    let mut args: Vec<&str> = vec![
        "start",
        engine_flag,
        "--quiet",
        "--stop-file",
        &stop_file_str,
        "--parent-pid",
        &parent_pid_str,
    ];
    if target_engine == EngineMode::Packet {
        args.push("--ack-packet-disclaimer");
    }
    if user_cfg.is_file() {
        args.push("--config");
        args.push(&user_cfg_str);
    }

    let needs_elevation = engine_requires_elevation(target_engine);
    match sidecar::spawn_bundled_vdpi_session(&args, needs_elevation) {
        sidecar::SpawnSessionOutcome::Started(child) => {
            state.set_temporary_session(Some(crate::state::TemporarySessionHandle {
                engine: target_engine,
                stop_file,
                child,
            }));
            let label = engine_display_name(target_engine);
            action_ok(
                format!("Temporary {label} session started for this session."),
                Some(false),
            )
        }
        sidecar::SpawnSessionOutcome::Cancelled => action_cancelled(),
        sidecar::SpawnSessionOutcome::Err(err) => action_err(
            format!(
                "Failed to start temporary session: {}",
                redact_message(&err)
            ),
            None,
        ),
    }
}

/// Stops an active GUI-managed temporary ("Run for now") session gracefully via its
/// stop sentinel file so routes/DNS/proxy settings are restored without a second
/// elevation prompt.
pub fn stop_temporary_session(state: &crate::state::DesktopAppState) -> ActionResultDto {
    let Some(mut handle) = state.take_temporary_session() else {
        if vdpi_packet::inspect_packet_driver_status(None).driver_active {
            stop_packet_driver_best_effort();
        }
        return action_ok("No temporary session is running.", Some(false));
    };

    let signal_res = sidecar::signal_session_stop_file(&handle.stop_file);
    let deadline = Instant::now() + Duration::from_secs(4);

    if let Some(ref mut child) = handle.child {
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
            let _ = child.wait();
        }
    } else {
        let probe_cfg = RuntimeConfig {
            engine: handle.engine,
            ..RuntimeConfig::default()
        };
        while Instant::now() < deadline {
            if crate::status::probe_live_version_quick(&probe_cfg).is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    let _ = fs::remove_file(&handle.stop_file);

    // Always cleanly unload WinDivert / NFQUEUE rules when stopping a temporary session.
    stop_packet_driver_best_effort();

    #[cfg(target_os = "windows")]
    if handle.engine == EngineMode::Proxy {
        let _ = vdpi::platform::windows::clear_all_windows_proxies();
        refresh_interactive_windows_proxy_env();
    }

    match signal_res {
        Ok(()) => action_ok("Temporary session stopped.", Some(false)),
        Err(err) => action_err(
            format!("Failed to stop temporary session: {}", redact_message(&err)),
            None,
        ),
    }
}

/// Stops and uninstalls the OS background `vdpi` service via the `vdpi` CLI
/// sidecar while preserving persisted configuration files.
pub fn uninstall_background_service() -> ActionResultDto {
    let elevated = uninstall_needs_elevation();
    let mut ran_elevated = false;
    let result = uninstall_background_service_with(elevated, |args, need_elev| {
        if need_elev {
            ran_elevated = true;
        }
        run_sidecar_cli(args, need_elev, SIDECAR_UNINSTALL_TIMEOUT_SECS)
    });
    if result.cancelled != Some(true) {
        stop_packet_driver_best_effort();
    }
    finish_windows_sidecar_mutation(&result, ran_elevated, true);
    result
}

fn validate_external_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err("External URL contains invalid characters.".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("External URL cannot be empty.".to_string());
    }
    if trimmed.len() > MAX_EXTERNAL_URL_LEN {
        return Err("External URL exceeds maximum allowed length.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("External URL contains invalid characters.".to_string());
    }
    if trimmed.contains(['\\', '@', '?', '#', '%']) {
        return Err("Refusing to open disallowed external URL.".to_string());
    }

    let Some(rest) = trimmed.strip_prefix(REPO_CANONICAL_URL) else {
        return Err(
            "Refusing to open URL outside the official vdpi GitHub repository.".to_string(),
        );
    };

    if rest.is_empty() || rest == "/" {
        return Ok(REPO_CANONICAL_URL.to_string());
    }

    let Some(after_releases) = rest.strip_prefix("/releases") else {
        return Err(
            "Refusing to open URL outside the official vdpi GitHub repository or releases."
                .to_string(),
        );
    };

    if after_releases.is_empty() || after_releases == "/" {
        return Ok(REPO_RELEASES_URL.to_string());
    }

    if after_releases == "/latest" || after_releases == "/latest/" {
        return Ok(format!("{REPO_RELEASES_URL}/latest"));
    }

    let Some(tag_with_opt_slash) = after_releases.strip_prefix("/tag/") else {
        return Err("External URL contains an invalid release path.".to_string());
    };

    let tag = tag_with_opt_slash
        .strip_suffix('/')
        .unwrap_or(tag_with_opt_slash);
    if tag.is_empty() || tag == "." || tag == ".." || tag.contains('/') {
        return Err("External URL contains an invalid release path.".to_string());
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err("External URL contains invalid characters in release path.".to_string());
    }

    Ok(format!("{REPO_RELEASES_URL}/tag/{tag}"))
}

fn release_check_to_dto_with_support(
    res: ReleaseCheckResult,
    support: &crate::app_update::SelfUpdateSupport,
) -> UpdateCheckPayloadDto {
    let release_url =
        validate_external_url(&res.release_url).unwrap_or_else(|_| REPO_RELEASES_URL.to_string());
    let has_update = res.relation == VersionRelation::Newer;
    let (self_update_supported, self_update_reason, asset_name) =
        crate::app_update::resolve_self_update_metadata(
            support,
            has_update,
            res.asset_url.as_deref(),
            res.sums_url.as_deref(),
        );
    UpdateCheckPayloadDto {
        current_version: res.current_version,
        latest_version: res.latest_version,
        has_update,
        release_url,
        release_notes: res.release_notes,
        self_update_supported,
        self_update_reason,
        asset_name,
    }
}

#[cfg(test)]
fn release_check_to_dto(res: ReleaseCheckResult) -> UpdateCheckPayloadDto {
    let support = crate::app_update::detect_self_update_support();
    release_check_to_dto_with_support(res, &support)
}

async fn check_for_updates_cached_with<F, Fut>(
    cache: &UpdateCheckCacheSlot,
    force: bool,
    now: Instant,
    fetch: F,
) -> Result<UpdateCheckPayloadDto, String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<UpdateCheckPayloadDto, String>>,
{
    let mut guard = cache.lock().await;
    if !force {
        if let Some((cached_at, payload)) = guard.as_ref() {
            if now
                .checked_duration_since(*cached_at)
                .is_some_and(|age| age < UPDATE_CHECK_CACHE_TTL)
            {
                return Ok(payload.clone());
            }
        }
    }

    let result = fetch().await?;
    *guard = Some((now, result.clone()));
    Ok(result)
}

/// Queries GitHub Releases for the latest `vdpi` Desktop version (always comparing
/// against `env!("CARGO_PKG_VERSION")`, never the installed CLI version) with a
/// 30-second deduplicated cache unless `force` is `true`.
pub async fn check_for_updates_with_force(force: bool) -> Result<UpdateCheckPayloadDto, String> {
    check_for_updates_cached_with(update_check_cache(), force, Instant::now(), || async {
        let support = crate::app_update::detect_self_update_support();
        let release_res = match &support {
            crate::app_update::SelfUpdateSupport::Supported { asset_name, .. } => {
                vdpi::update::check_latest_release_for_asset(env!("CARGO_PKG_VERSION"), asset_name)
                    .await
            }
            crate::app_update::SelfUpdateSupport::Unsupported { .. } => {
                check_latest_release_for_version(env!("CARGO_PKG_VERSION")).await
            }
        };
        release_res
            .map(|res| release_check_to_dto_with_support(res, &support))
            .map_err(|err| redact_error(&err))
    })
    .await
}

/// Queries GitHub Releases for the latest `vdpi` Desktop version using the
/// 30-second deduplicated cache and returns a frontend-ready update payload.
pub async fn check_for_updates() -> Result<UpdateCheckPayloadDto, String> {
    check_for_updates_with_force(false).await
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn spawn_child_reaper(mut child: Child) {
    let _ = std::thread::Builder::new()
        .name("vdpi-os-launcher-reaper".to_string())
        .spawn(move || {
            let _ = child.wait();
        });
}

#[cfg(any(target_os = "linux", test))]
const LINUX_LAUNCHER_REMOVED_ENV_VARS: &[&str] = &[
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LD_AUDIT",
    "APPDIR",
    "APPIMAGE",
    "GTK_PATH",
    "GIO_EXTRA_MODULES",
    "GIO_MODULE_DIR",
    "GDK_PIXBUF_MODULE_FILE",
    "GDK_PIXBUF_MODULEDIR",
    "GSETTINGS_SCHEMA_DIR",
    "GTK_IM_MODULE_FILE",
];

#[cfg(any(target_os = "linux", test))]
fn sanitize_linux_launcher_env(cmd: &mut std::process::Command) {
    for var in LINUX_LAUNCHER_REMOVED_ENV_VARS {
        cmd.env_remove(var);
    }
}

#[cfg(any(
    target_os = "linux",
    all(
        test,
        any(target_os = "windows", target_os = "macos", target_os = "linux")
    )
))]
const XDG_OPEN_EARLY_EXIT_WAIT: std::time::Duration = std::time::Duration::from_millis(150);

#[cfg(any(
    target_os = "linux",
    all(
        test,
        any(target_os = "windows", target_os = "macos", target_os = "linux")
    )
))]
const XDG_OPEN_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(15);

#[cfg(any(
    target_os = "linux",
    all(
        test,
        any(target_os = "windows", target_os = "macos", target_os = "linux")
    )
))]
fn wait_briefly_or_detach_launcher_with_timeout(
    mut child: Child,
    failure_message: &str,
    wait_duration: std::time::Duration,
) -> Result<(), String> {
    let base = failure_message.trim_end_matches('.');
    let deadline = std::time::Instant::now() + wait_duration;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return match status.code() {
                    Some(code) => Err(format!("{base} (exit code {code}).")),
                    None => Err(format!("{base}.")),
                };
            }
            Ok(None) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    spawn_child_reaper(child);
                    return Ok(());
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(XDG_OPEN_POLL_INTERVAL));
            }
            Err(_) => {
                spawn_child_reaper(child);
                return Err(format!("{base}."));
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn wait_briefly_or_detach_launcher(child: Child, failure_message: &str) -> Result<(), String> {
    wait_briefly_or_detach_launcher_with_timeout(child, failure_message, XDG_OPEN_EARLY_EXIT_WAIT)
}

#[cfg(target_os = "windows")]
fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn spawn_os_browser(url: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let op = wide_null("open");
        let target = wide_null(url);
        let result = unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if result > 32 {
            Ok(())
        } else {
            Err("Failed to launch default web browser.".to_string())
        }
    }
    #[cfg(target_os = "macos")]
    {
        let child = Command::new("/usr/bin/open")
            .arg("--")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Failed to launch default web browser.".to_string())?;
        spawn_child_reaper(child);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        // Standard `xdg-open` rejects `--` with exit code 1. `url` is strictly
        // validated to start with `https://github.com/Vuln-Inc/vdpi`, so it can
        // never be misinterpreted as a CLI flag.
        let mut cmd = Command::new("/usr/bin/xdg-open");
        sanitize_linux_launcher_env(&mut cmd);
        let child = cmd
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Failed to launch default web browser.".to_string())?;
        wait_briefly_or_detach_launcher(child, "Failed to launch default web browser")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = url;
        Err("Opening external URLs is not supported on this platform.".to_string())
    }
}

fn open_external_url_with<FOpen>(url: &str, open_fn: FOpen) -> ActionResultDto
where
    FOpen: FnOnce(&str) -> Result<(), String>,
{
    let safe_url = match validate_external_url(url) {
        Ok(valid) => valid,
        Err(message) => return action_err(message, None),
    };

    match open_fn(&safe_url) {
        Ok(()) => action_ok("Opened page in default browser.", None),
        Err(message) => action_err(redact_urls_in_text(&message), None),
    }
}

/// Strictly validates and opens an allowlisted `vdpi` GitHub URL
/// (`https://github.com/Vuln-Inc/vdpi`, `/releases`, `/releases/latest`, or
/// `/releases/tag/<tag>`) in the OS browser.
pub fn open_external_url(url: &str) -> ActionResultDto {
    open_external_url_with(url, spawn_os_browser)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowedDirectory {
    path: PathBuf,
    create_if_missing: bool,
}

#[cfg(any(target_os = "windows", test))]
fn validate_windows_path_syntax(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("Directory path cannot be empty.".to_string());
    }
    if raw.chars().any(char::is_control) {
        return Err("Directory path cannot contain control characters.".to_string());
    }
    let replaced = raw.replace('/', "\\");
    if replaced.starts_with(r"\\.\")
        || replaced.starts_with(r"\??\")
        || replaced.starts_with(r"\\?\")
    {
        return Err("Refusing to open a Windows device or verbatim namespace path.".to_string());
    }
    if replaced.starts_with(r"\\") {
        return Err("Refusing to open a UNC network path.".to_string());
    }
    let bytes = replaced.as_bytes();
    if !(bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\')
    {
        return Err("Directory path must be an absolute local drive path.".to_string());
    }
    // Reject Alternate Data Stream (ADS) colons anywhere after the drive letter prefix `X:`.
    if replaced[2..].contains(':') {
        return Err("Refusing to open path containing an alternate data stream colon.".to_string());
    }
    for seg in replaced[3..].split('\\') {
        if seg == ".." {
            return Err(
                "Refusing to open directory containing parent path traversal ('..').".to_string(),
            );
        }
        if seg.ends_with('.') && seg != "." {
            return Err("Directory path contains an invalid trailing dot segment.".to_string());
        }
        if seg.ends_with(' ') {
            return Err("Directory path contains an invalid trailing space segment.".to_string());
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn normalize_path_for_allowlist(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() {
        return None;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let raw = path.to_str()?;
    validate_windows_path_syntax(raw).ok()?;

    let replaced = raw.replace('/', "\\");
    let drive = (replaced.as_bytes()[0] as char).to_ascii_lowercase();
    let prefix = format!("{drive}:\\");
    let rest = &replaced[3..];

    let mut parts = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg.to_ascii_lowercase());
    }

    if parts.is_empty() {
        Some(prefix)
    } else {
        Some(format!("{prefix}{}", parts.join("\\")))
    }
}

#[cfg(not(target_os = "windows"))]
fn normalize_path_for_allowlist(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return None;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let raw = path.to_str()?;
    if raw.chars().any(char::is_control) {
        return None;
    }

    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }

    Some(format!("/{}", parts.join("/")))
}

fn paths_match_allowlist(a: &Path, b: &Path) -> bool {
    let (Some(na), Some(nb)) = (
        normalize_path_for_allowlist(a),
        normalize_path_for_allowlist(b),
    ) else {
        return false;
    };
    na == nb
}

#[cfg(target_os = "windows")]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(target_os = "windows"))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn is_allowed_os_system_symlink_path(path: &Path, uid: u32, is_linux: bool) -> bool {
    if uid != 0 {
        return false;
    }
    let Some(raw) = path.to_str() else {
        return false;
    };
    if is_linux {
        matches!(raw, "/home" | "/usr/local" | "/var" | "/tmp" | "/etc")
    } else {
        matches!(raw, "/var" | "/tmp" | "/etc")
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn is_allowed_os_system_symlink(path: &Path, meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    is_allowed_os_system_symlink_path(path, meta.uid(), cfg!(target_os = "linux"))
}

pub(crate) fn verify_no_symlinks_in_path(
    path: &Path,
    allow_missing_tail: bool,
) -> Result<(), String> {
    let components: Vec<Component<'_>> = path.components().collect();
    let last_normal_idx = components
        .iter()
        .rposition(|c| matches!(c, Component::Normal(_)));
    let mut current = PathBuf::new();
    for (idx, comp) in components.iter().enumerate() {
        match comp {
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
            }
            Component::RootDir => {
                current.push(comp.as_os_str());
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(
                    "Refusing to open directory containing parent path traversal ('..')."
                        .to_string(),
                );
            }
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta) {
                            #[cfg(any(target_os = "macos", target_os = "linux"))]
                            if Some(idx) != last_normal_idx
                                && is_allowed_os_system_symlink(&current, &meta)
                                && matches!(fs::metadata(&current), Ok(target) if target.is_dir())
                            {
                                continue;
                            }
                            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                            let _ = (idx, last_normal_idx);
                            return Err(
                                "Refusing to open directory containing a symbolic link or reparse point."
                                    .to_string(),
                            );
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        if allow_missing_tail {
                            return Ok(());
                        }
                        return Err("Directory does not exist yet.".to_string());
                    }
                    Err(_) => {
                        return Err("Failed to inspect target directory.".to_string());
                    }
                }
            }
        }
    }
    Ok(())
}

fn push_allowed_dir(dirs: &mut Vec<AllowedDirectory>, path: PathBuf, create_if_missing: bool) {
    let clean = strip_windows_verbatim_prefix(&path);
    if clean.as_os_str().is_empty() {
        return;
    }
    if let Some(existing) = dirs
        .iter_mut()
        .find(|entry| paths_match_allowlist(&entry.path, &clean))
    {
        if create_if_missing {
            existing.create_if_missing = true;
        }
        return;
    }
    dirs.push(AllowedDirectory {
        path: clean,
        create_if_missing,
    });
}

#[cfg(any(target_os = "macos", test))]
fn map_macos_var_log_alias(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    if !raw.starts_with('/') || raw.chars().any(char::is_control) {
        return path.to_path_buf();
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return path.to_path_buf();
        }
        parts.push(seg);
    }
    if parts.as_slice() == ["var", "log"] {
        PathBuf::from("/private/var/log")
    } else {
        path.to_path_buf()
    }
}

fn create_user_logs_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

fn allowed_vdpi_directories() -> Vec<AllowedDirectory> {
    let mut dirs = Vec::new();
    let user_cfg_dir = user_config_path()
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);

    if let Some(ref parent) = user_cfg_dir {
        push_allowed_dir(&mut dirs, parent.clone(), false);
    }
    if let Some(parent) = system_config_path()
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        push_allowed_dir(&mut dirs, parent.to_path_buf(), false);
    }
    if let Ok(root) = vdpi_root_dir() {
        // On Unix, `vdpi_root_dir()` is `~/.vdpi`, so `~/.vdpi/logs` is user-writable
        // and safe to create on demand if logs have not been written yet.
        let create_logs_if_missing = cfg!(not(target_os = "windows"));
        push_allowed_dir(&mut dirs, root.join("logs"), create_logs_if_missing);
    }
    if let Some(ref parent) = user_cfg_dir {
        push_allowed_dir(&mut dirs, parent.join("logs"), true);
    }
    #[cfg(target_os = "macos")]
    {
        push_allowed_dir(&mut dirs, PathBuf::from("/private/var/log"), false);
    }
    #[cfg(target_os = "linux")]
    {
        push_allowed_dir(&mut dirs, PathBuf::from("/var/log/vdpi"), false);
        push_allowed_dir(&mut dirs, PathBuf::from("/var/log"), false);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent().filter(|p| !p.as_os_str().is_empty()) {
            push_allowed_dir(&mut dirs, parent.to_path_buf(), false);
        }
    }
    if let Ok(installed_bin) = installed_binary_path() {
        if let Some(parent) = installed_bin.parent().filter(|p| !p.as_os_str().is_empty()) {
            push_allowed_dir(&mut dirs, parent.to_path_buf(), false);
        }
    }
    dirs
}

fn resolve_allowlisted_directory(
    requested: &Path,
    allowed_dirs: &[AllowedDirectory],
) -> Result<PathBuf, String> {
    if requested.as_os_str().is_empty() {
        return Err("Directory path cannot be empty.".to_string());
    }
    let Some(raw) = requested.to_str() else {
        return Err("Directory path contains invalid UTF-8.".to_string());
    };
    if raw.chars().any(char::is_control) {
        return Err("Directory path cannot contain control characters.".to_string());
    }
    if requested
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(
            "Refusing to open directory containing parent path traversal ('..').".to_string(),
        );
    }

    #[cfg(target_os = "windows")]
    validate_windows_path_syntax(raw)?;

    #[cfg(target_os = "macos")]
    let effective_requested = map_macos_var_log_alias(requested);
    #[cfg(not(target_os = "macos"))]
    let effective_requested = requested.to_path_buf();

    let Some(matched) = allowed_dirs
        .iter()
        .find(|allowed| {
            #[cfg(target_os = "macos")]
            let allowed_path = map_macos_var_log_alias(&allowed.path);
            #[cfg(not(target_os = "macos"))]
            let allowed_path = allowed.path.clone();
            paths_match_allowlist(&effective_requested, &allowed_path)
        })
        .cloned()
    else {
        return Err("Refusing to open directory outside vdpi's allowed directories.".to_string());
    };

    #[cfg(target_os = "macos")]
    let target_path = map_macos_var_log_alias(&matched.path);
    #[cfg(not(target_os = "macos"))]
    let target_path = matched.path;

    #[cfg(target_os = "windows")]
    {
        let Some(matched_raw) = target_path.to_str() else {
            return Err("Target directory path contains invalid UTF-8.".to_string());
        };
        validate_windows_path_syntax(matched_raw)?;
    }

    verify_no_symlinks_in_path(&target_path, matched.create_if_missing)?;

    match fs::symlink_metadata(&target_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(
                    "Refusing to open a symbolic link or reparse point directory.".to_string(),
                );
            }
            if !meta.is_dir() {
                return Err("Target path is not a directory.".to_string());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if matched.create_if_missing {
                create_user_logs_dir(&target_path)
                    .map_err(|_| "Failed to create logs directory.".to_string())?;
                verify_no_symlinks_in_path(&target_path, false)?;
                let meta = fs::symlink_metadata(&target_path)
                    .map_err(|_| "Failed to inspect target directory.".to_string())?;
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err("Target path is not a valid directory.".to_string());
                }
            } else {
                return Err("Directory does not exist yet.".to_string());
            }
        }
        Err(_) => {
            return Err("Failed to inspect target directory.".to_string());
        }
    }

    Ok(target_path)
}

#[cfg(target_os = "windows")]
fn windows_explorer_path() -> Result<PathBuf, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

    let mut buf = vec![0u16; 260];
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 {
        return Err("Failed to locate the Windows system directory.".to_string());
    }
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return Err("Failed to locate the Windows system directory.".to_string());
        }
        buf.truncate(len2);
    } else {
        buf.truncate(len);
    }
    let explorer = PathBuf::from(OsString::from_wide(&buf)).join("explorer.exe");
    if !explorer.is_file() {
        return Err("File Explorer executable could not be found.".to_string());
    }
    Ok(explorer)
}

fn spawn_os_file_manager(dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let explorer = windows_explorer_path()?;
        let child = Command::new(&explorer)
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Failed to open folder in File Explorer.".to_string())?;
        spawn_child_reaper(child);
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let child = Command::new("/usr/bin/open")
            .arg("--")
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Failed to open folder in Finder.".to_string())?;
        spawn_child_reaper(child);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        // Standard `xdg-open` rejects `--` with exit code 1. `dir` is strictly
        // validated to be an absolute path starting with `/`, so it can never be
        // misinterpreted as a CLI flag.
        let mut cmd = Command::new("/usr/bin/xdg-open");
        sanitize_linux_launcher_env(&mut cmd);
        let child = cmd
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Failed to open folder in file manager.".to_string())?;
        wait_briefly_or_detach_launcher(child, "Failed to open folder in file manager")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = dir;
        Err(
            "Opening directories in the OS file manager is not supported on this platform."
                .to_string(),
        )
    }
}

fn open_directory_in_os_with<FOpen>(
    path: &Path,
    allowed_dirs: &[AllowedDirectory],
    open_fn: FOpen,
) -> ActionResultDto
where
    FOpen: FnOnce(&Path) -> Result<(), String>,
{
    let target = match resolve_allowlisted_directory(path, allowed_dirs) {
        Ok(dir) => dir,
        Err(message) => return action_err(message, None),
    };

    match open_fn(&target) {
        Ok(()) => action_ok("Opened folder.", None),
        Err(message) => action_err(redact_urls_in_text(&message), None),
    }
}

/// Opens an allowlisted `vdpi` directory (config, logs, or app/install folder)
/// in the host OS file manager using absolute system binaries, after walking
/// every path component to reject symlinks, reparse points, and device paths.
pub fn open_directory_in_os(path: &Path) -> ActionResultDto {
    let allowed = allowed_vdpi_directories();
    open_directory_in_os_with(path, &allowed, spawn_os_file_manager)
}

fn parse_internal_network_reset_args<I, S>(args: I) -> Option<Result<Option<PathBuf>, String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let collected: Vec<OsString> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_os_string())
        .collect();
    if collected.first().and_then(|s| s.to_str()) != Some("--internal-reset-network") {
        return None;
    }
    match collected.as_slice() {
        [_flag] => Some(Ok(None)),
        [_flag, opt, path] if opt.to_str() == Some("--result-file") => {
            if path.is_empty() {
                Some(Err("Missing path for --result-file.".to_string()))
            } else {
                Some(Ok(Some(PathBuf::from(path))))
            }
        }
        _ => Some(Err(
            "Invalid arguments for --internal-reset-network.".to_string()
        )),
    }
}

#[cfg(any(target_os = "windows", test))]
fn is_windows_other_user_vdpi_config_dir(dir: &Path) -> bool {
    let Some(raw) = dir.to_str() else {
        return false;
    };
    if validate_windows_path_syntax(raw).is_err() {
        return false;
    }
    let replaced = raw.replace('/', "\\");
    let parts: Vec<&str> = replaced[3..]
        .split('\\')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    match parts.as_slice() {
        [users, user, appdata, local, vdpi] => {
            users.eq_ignore_ascii_case("users")
                && !user.is_empty()
                && *user != ".."
                && appdata.eq_ignore_ascii_case("appdata")
                && local.eq_ignore_ascii_case("local")
                && vdpi.eq_ignore_ascii_case("vdpi")
        }
        [users, user, dot_vdpi] => {
            users.eq_ignore_ascii_case("users")
                && !user.is_empty()
                && *user != ".."
                && dot_vdpi.eq_ignore_ascii_case(".vdpi")
        }
        _ => false,
    }
}

fn write_internal_network_reset_result_file_in(
    result_path: &Path,
    expected_user_config_dir: &Path,
    json_bytes: &[u8],
    allow_windows_other_user_dir: bool,
) -> Result<(), String> {
    if result_path.as_os_str().is_empty() {
        return Err("Result file path cannot be empty.".to_string());
    }
    let Some(raw) = result_path.to_str() else {
        return Err("Result file path contains invalid UTF-8.".to_string());
    };
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err("Result file path contains invalid characters.".to_string());
    }
    if result_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Refusing to write result file containing '..' traversal.".to_string());
    }

    #[cfg(target_os = "windows")]
    validate_windows_path_syntax(raw)?;
    #[cfg(not(target_os = "windows"))]
    if !result_path.is_absolute() {
        return Err("Result file path must be an absolute path.".to_string());
    }

    let Some(file_name) = result_path.file_name().and_then(OsStr::to_str) else {
        return Err("Result file path must include a valid file name.".to_string());
    };
    if !file_name.starts_with(".vdpi-netreset-") || !file_name.ends_with(".json") {
        return Err(
            "Refusing to write result file with unexpected filename prefix or extension."
                .to_string(),
        );
    }

    let Some(parent) = result_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err("Result file path must have a valid parent directory.".to_string());
    };
    let clean_expected_dir = strip_windows_verbatim_prefix(expected_user_config_dir);
    let in_expected_dir = paths_match_allowlist(parent, &clean_expected_dir);
    #[cfg(any(target_os = "windows", test))]
    let in_other_win_user_dir =
        allow_windows_other_user_dir && is_windows_other_user_vdpi_config_dir(parent);
    #[cfg(not(any(target_os = "windows", test)))]
    let in_other_win_user_dir = {
        let _ = allow_windows_other_user_dir;
        false
    };
    if !in_expected_dir && !in_other_win_user_dir {
        return Err(
            "Refusing to write network reset result file outside the user configuration directory."
                .to_string(),
        );
    }

    verify_no_symlinks_in_path(result_path, false)?;

    let pre_meta = fs::symlink_metadata(result_path)
        .map_err(|err| format!("Failed to inspect network reset result file: {err}"))?;
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Err(
            "Refusing to write to a symlink, reparse point, or non-regular result file."
                .to_string(),
        );
    }

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = open_opts
        .open(result_path)
        .map_err(|err| format!("Failed to open network reset result file: {err}"))?;
    let opened_meta = file
        .metadata()
        .map_err(|err| format!("Failed to inspect opened network reset result file: {err}"))?;
    if is_symlink_or_reparse(&opened_meta) || !opened_meta.is_file() {
        return Err(
            "Refusing to write to a symlink, reparse point, or non-regular result file."
                .to_string(),
        );
    }
    if opened_meta.len() != 0 {
        return Err("Refusing to overwrite non-empty network reset result file.".to_string());
    }

    file.write_all(json_bytes)
        .map_err(|err| format!("Failed to write network reset result file: {err}"))?;
    file.sync_all()
        .map_err(|err| format!("Failed to flush network reset result file: {err}"))?;
    Ok(())
}

/// Headless internal CLI entry point invoked before Tauri/WebView2 startup when
/// `vdpi-desktop` self-elevates with `--internal-reset-network [--result-file <path>]`.
///
/// Returns `None` for normal GUI launches, or `Some(exit_code)` after executing
/// `vdpi::platform::reset_network_defaults(ResetScope::Full)` and emitting JSON.
pub fn try_run_internal_network_reset_cli() -> Option<i32> {
    let parsed = parse_internal_network_reset_args(std::env::args_os().skip(1))?;
    let result_file = match parsed {
        Ok(path) => path,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "{err}");
            return Some(2);
        }
    };

    stop_packet_driver_best_effort();
    let report = vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::Full);
    let json_bytes = match serde_json::to_vec(&report) {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "Failed to serialize network reset report: {err}"
            );
            return Some(1);
        }
    };

    if let Some(result_path) = result_file {
        let user_cfg = user_config_path();
        let Some(expected_dir) = user_cfg.parent().filter(|p| !p.as_os_str().is_empty()) else {
            let _ = writeln!(
                std::io::stderr(),
                "Could not resolve user configuration directory for --result-file."
            );
            return Some(1);
        };
        if let Err(err) = write_internal_network_reset_result_file_in(
            &result_path,
            expected_dir,
            &json_bytes,
            cfg!(target_os = "windows"),
        ) {
            let _ = writeln!(std::io::stderr(), "{err}");
            return Some(1);
        }
    } else {
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(&json_bytes);
        let _ = stdout.write_all(b"\n");
        let _ = stdout.flush();
    }

    Some(if report.has_failures() { 1 } else { 0 })
}

fn format_network_reset_outcome(
    has_failures: bool,
    has_skipped_privileged: bool,
    force_skipped_message: bool,
) -> ActionResultDto {
    let skipped = force_skipped_message || has_skipped_privileged;
    if !has_failures {
        let message = if skipped {
            "User network settings reset to defaults (Administrator/root items skipped)."
        } else {
            "Network settings reset to defaults."
        };
        action_ok(message, Some(false))
    } else {
        let message = if skipped {
            "Failed to reset some user network settings (Administrator/root items skipped)."
        } else {
            "Failed to reset network settings."
        };
        ActionResultDto::error(message)
    }
}

fn reset_network_settings_with<FRun, FUserFallback>(
    run_elevated: FRun,
    run_user_fallback: FUserFallback,
) -> ActionResultDto
where
    FRun: FnOnce() -> SelfResetOutcome,
    FUserFallback: FnOnce() -> vdpi::platform::NetworkResetReport,
{
    match run_elevated() {
        SelfResetOutcome::Ok(report) => format_network_reset_outcome(
            report.has_failures(),
            report.has_skipped_privileged(),
            false,
        ),
        SelfResetOutcome::Cancelled => ActionResultDto::cancelled("Network reset was cancelled."),
        SelfResetOutcome::ElevationUnavailable(_) => {
            let report = run_user_fallback();
            format_network_reset_outcome(
                report.has_failures(),
                report.has_skipped_privileged(),
                true,
            )
        }
        SelfResetOutcome::Err(msg) => {
            let detail = redact_message(&msg);
            let message = if detail.is_empty() {
                "Failed to reset network settings.".to_string()
            } else {
                detail
            };
            ActionResultDto::error(message)
        }
    }
}

/// Resets OS network settings (proxy/PAC, WinHTTP, env vars, orphan TUN adapters/routes,
/// DNS cache) to defaults via self-elevation of `vdpi-desktop`, falling back to in-process
/// `ResetScope::UserOnly` recovery if elevation is unavailable. Works even if `vdpi.exe`
/// and `wintun.dll` were quarantined or deleted by antivirus.
pub fn reset_network_settings() -> ActionResultDto {
    let result = reset_network_settings_with(
        || sidecar::run_self_elevated_reset_network(SIDECAR_NETWORK_RESET_TIMEOUT_SECS),
        || vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::UserOnly),
    );
    if result.cancelled != Some(true) {
        stop_packet_driver_best_effort();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::{AtomicU64, Ordering};
    use vdpi::config_file::load_file_config;

    static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            #[cfg(not(target_os = "windows"))]
            let base =
                fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
            #[cfg(target_os = "windows")]
            let base = strip_windows_verbatim_prefix(&std::env::temp_dir());

            let dir = base.join(format!(
                "vdpi-desktop-actions-test-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn config_path(&self) -> PathBuf {
            self.0.join("config.toml")
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn wintun_provisioning_verifies_archive_before_extracting_the_pinned_dll() {
        use vdpi::update::{sha256_hex, windows_system_tar_exe};

        let root = TempDirGuard::new("wintun-archive");
        let member = "wintun/bin/amd64/wintun.dll";
        let dll = b"offline fixture, not a driver\n\r\n\0\x1a\xff";
        let dll_path = root.path().join(member);
        fs::create_dir_all(dll_path.parent().unwrap()).unwrap();
        fs::write(&dll_path, dll).unwrap();
        let zip = root.path().join("fixture.zip");
        assert!(Command::new(windows_system_tar_exe().unwrap())
            .args(["-caf", "fixture.zip", "wintun"])
            .current_dir(root.path())
            .status()
            .unwrap()
            .success());
        let archive = fs::read(&zip).unwrap();
        let archive_sha = sha256_hex(&archive);
        let dll_sha = sha256_hex(dll);
        let stage = |_: &[u8]| Ok(fs::File::open(&zip)?);
        assert_eq!(
            verified_wintun_archive_dll(&archive, &archive_sha, member, &dll_sha, stage).unwrap(),
            dll
        );
        assert!(verified_wintun_archive_dll(
            b"not a zip",
            &archive_sha,
            member,
            &dll_sha,
            |_| panic!("unverified archive reached staging")
        )
        .unwrap_err()
        .to_string()
        .contains("archive SHA-256"));
        assert!(
            verified_wintun_archive_dll(&archive, &archive_sha, member, &archive_sha, stage)
                .unwrap_err()
                .to_string()
                .contains("DLL SHA-256")
        );
        assert!(verified_wintun_archive_dll(
            &archive,
            &archive_sha,
            "wintun/bin/arm64/wintun.dll",
            &dll_sha,
            stage
        )
        .is_err());
    }

    fn base_dns_update() -> DnsConfigUpdateDto {
        DnsConfigUpdateDto {
            dns_addr: "1.1.1.1".to_string(),
            doh_enabled: true,
            block_quic: true,
            tun_ipv6: false,
            ipv4_only: false,
            vpn_coexistence: VpnCoexistenceDto::AutoYield,
            bypass_domains: vec![],
            include_domains: vec![],
        }
    }

    #[test]
    fn sanitize_domain_list_accepts_domains_wildcards_ips_and_cidrs() {
        let input = vec![
            "  Example.COM  ".to_string(),
            "*.Sub.Example.org".to_string(),
            ".legacy.example.net".to_string(),
            "example.com".to_string(),
            "   ".to_string(),
            "".to_string(),
            "203.0.113.0/24".to_string(),
            "2001:DB8::/32".to_string(),
            "1.1.1.1".to_string(),
        ];

        let sanitized = sanitize_domain_list(&input).expect("valid domain list");
        assert_eq!(
            sanitized,
            vec![
                "example.com",
                "*.sub.example.org",
                ".legacy.example.net",
                "203.0.113.0/24",
                "2001:db8::/32",
                "1.1.1.1",
            ]
        );
    }

    #[test]
    fn sanitize_domain_list_rejects_whitespace_control_chars_schemes_and_paths() {
        let err = sanitize_domain_list(&["bad domain.com".to_string()])
            .expect_err("whitespace must be rejected");
        assert!(err.contains("whitespace"));

        for bad in [
            "bad\ndomain.com",
            "bad\rdomain.com",
            "bad\tdomain.com",
            "bad\0domain.com",
            "\x1bexample.com",
        ] {
            let err = sanitize_domain_list(&[bad.to_string()])
                .expect_err("control chars must be rejected");
            assert!(
                err.contains("control characters"),
                "unexpected err for {bad:?}: {err}"
            );
        }

        for bad in [
            "https://example.com",
            "http://example.com",
            "HTTPS://user:supersecret@dns.example.com/token123",
            "ftp://files.example.com",
            "javascript:alert(1)",
            "http:example.com",
            "data:text/plain,hello",
        ] {
            let err =
                sanitize_domain_list(&[bad.to_string()]).expect_err("scheme must be rejected");
            assert!(err.contains("scheme"), "unexpected err for {bad:?}: {err}");
            assert!(
                !err.contains("supersecret") && !err.contains("token123"),
                "error must not echo sensitive URL tokens: {err}"
            );
        }

        let err = sanitize_domain_list(&["example.com/secret/path".to_string()])
            .expect_err("path must be rejected");
        assert!(err.contains("CIDR"));
        assert!(!err.contains("secret"));

        let long = format!("{}.com", "a".repeat(MAX_DOMAIN_ENTRY_LEN));
        let err = sanitize_domain_list(&[long]).expect_err("oversized entry must be rejected");
        assert!(err.contains("maximum length"));

        let many: Vec<String> = (0..=MAX_DOMAIN_ENTRIES)
            .map(|i| format!("host{i}.example.com"))
            .collect();
        let err = sanitize_domain_list(&many).expect_err("excessive list must be rejected");
        assert!(err.contains("maximum"));
    }

    #[test]
    fn toggle_protection_uses_sidecar_maps_cancellation_and_redacts_urls() {
        let on = toggle_protection_with(true, true, |args, elevated| {
            assert_eq!(args, &["resume"]);
            assert!(elevated);
            SidecarOutcome::Ok(String::new())
        });
        assert!(on.ok);
        assert!(on.message.contains("enabled"));
        assert_eq!(on.cancelled, None);

        let off = toggle_protection_with(false, false, |args, elevated| {
            assert_eq!(args, &["pause"]);
            assert!(!elevated);
            SidecarOutcome::Ok(String::new())
        });
        assert!(off.ok);
        assert!(off.message.contains("paused"));
        assert_eq!(off.cancelled, None);

        let cancelled = toggle_protection_with(true, true, |_, _| SidecarOutcome::Cancelled);
        assert!(!cancelled.ok);
        assert_eq!(cancelled.message, "Elevation was cancelled.");
        assert_eq!(cancelled.needs_restart, None);
        assert_eq!(cancelled.cancelled, Some(true));

        let failed = toggle_protection_with(true, true, |_, _| {
            SidecarOutcome::Err(
                "DoH probe failed for https://alice:topsecret@dns.nextdns.io/abc123?key=xyz"
                    .to_string(),
            )
        });
        assert!(!failed.ok);
        assert_eq!(failed.cancelled, None);
        assert!(failed.message.contains("https://dns.nextdns.io"));
        assert!(!failed.message.contains("topsecret"));
        assert!(!failed.message.contains("abc123"));
        assert!(!failed.message.contains("key=xyz"));
    }

    #[test]
    fn switch_engine_delegates_to_sidecar_when_installed_and_persists_when_not_installed() {
        let dir = TempDirGuard::new("switch-engine");
        let user_cfg_path = dir.path().join("user.toml");
        let sys_cfg_path = dir.path().join("system.toml");

        // Seed fallback system config to verify fallback seeding when user config is absent.
        let seed = FileConfig {
            dns_addr: Some("9.9.9.9".to_string()),
            block_quic: Some(false),
            ..Default::default()
        };
        save_file_config_atomic(&sys_cfg_path, &seed).expect("seed fallback config");

        // Not installed -> seeds from fallback, writes user config, omits raw path from toast.
        let res_uninstalled = switch_engine_with(
            EngineModeDto::Tun,
            &user_cfg_path,
            Some(&sys_cfg_path),
            true,
            || ServiceState::NotInstalled,
            |target, installed| {
                assert_eq!(target, EngineMode::Tun);
                assert!(!installed);
                Ok(SwitchEngineWintunPreflight::ReadyStandard)
            },
            |_, _, _| unreachable!("service not installed"),
        );
        assert!(
            res_uninstalled.ok,
            "unexpected error: {}",
            res_uninstalled.message
        );
        assert!(res_uninstalled.message.contains("TUN"));
        assert!(res_uninstalled.message.contains("not installed"));
        assert!(
            !res_uninstalled
                .message
                .contains(&user_cfg_path.display().to_string()),
            "toast must not expose raw config path: {}",
            res_uninstalled.message
        );
        assert_eq!(res_uninstalled.needs_restart, None);

        let (_, reloaded) = load_file_config(Some(&user_cfg_path), false).expect("reload config");
        assert_eq!(reloaded.engine, Some(EngineMode::Tun));
        assert_eq!(reloaded.dns_addr.as_deref(), Some("9.9.9.9"));
        assert_eq!(reloaded.block_quic, Some(false));

        // Switching to TUN fails closed BEFORE elevation when Wintun is missing or invalid.
        let res_wintun_missing = switch_engine_with(
            EngineModeDto::Tun,
            &user_cfg_path,
            Some(&sys_cfg_path),
            true,
            || ServiceState::Running,
            |target, installed| {
                assert_eq!(target, EngineMode::Tun);
                assert!(installed);
                Err((
                    ActionErrorCodeDto::WintunMissing,
                    "wintun.dll is missing".to_string(),
                ))
            },
            |_, _, _| unreachable!("must not elevate when Wintun is missing"),
        );
        assert!(!res_wintun_missing.ok);
        assert_eq!(
            res_wintun_missing.code,
            Some(ActionErrorCodeDto::WintunMissing)
        );

        let res_wintun_invalid = switch_engine_with(
            EngineModeDto::Tun,
            &user_cfg_path,
            Some(&sys_cfg_path),
            true,
            || ServiceState::Running,
            |_, _| {
                Err((
                    ActionErrorCodeDto::WintunInvalid,
                    "wintun.dll failed SHA-256 hash verification".to_string(),
                ))
            },
            |_, _, _| unreachable!("must not elevate when Wintun is corrupted"),
        );
        assert!(!res_wintun_invalid.ok);
        assert_eq!(
            res_wintun_invalid.code,
            Some(ActionErrorCodeDto::WintunInvalid)
        );

        // Installed & running -> delegates to sidecar `engine proxy` using standard CLI resolution.
        let called = Cell::new(false);
        let res_running = switch_engine_with(
            EngineModeDto::Proxy,
            &user_cfg_path,
            Some(&sys_cfg_path),
            true,
            || ServiceState::Running,
            |_, _| Ok(SwitchEngineWintunPreflight::ReadyStandard),
            |args, elevated, use_bundled_cli| {
                called.set(true);
                assert_eq!(args, &["engine", "proxy"]);
                assert!(elevated);
                assert!(!use_bundled_cli);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(called.get());
        assert!(res_running.ok);
        assert_eq!(res_running.needs_restart, Some(false));
        assert!(res_running.message.contains("Proxy"));

        // Portable Proxy -> TUN fallback: when service-side Wintun is missing/invalid but
        // bundled Wintun is verified, delegates via bundled CLI so `vdpi.exe` copies the DLL.
        let bundled_called = Cell::new(false);
        let res_bundled_tun = switch_engine_with(
            EngineModeDto::Tun,
            &user_cfg_path,
            Some(&sys_cfg_path),
            true,
            || ServiceState::Running,
            |target, installed| {
                assert_eq!(target, EngineMode::Tun);
                assert!(installed);
                Ok(SwitchEngineWintunPreflight::ReadyViaBundledCli)
            },
            |args, elevated, use_bundled_cli| {
                bundled_called.set(true);
                assert_eq!(args, &["engine", "tun"]);
                assert!(elevated);
                assert!(use_bundled_cli);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(bundled_called.get());
        assert!(res_bundled_tun.ok);
        assert_eq!(res_bundled_tun.needs_restart, Some(false));

        // Elevation cancelled maps to `cancelled: Some(true)`.
        let res_cancelled = switch_engine_with(
            EngineModeDto::Tun,
            &user_cfg_path,
            None,
            true,
            || ServiceState::Running,
            |_, _| Ok(SwitchEngineWintunPreflight::ReadyStandard),
            |_, _, _| SidecarOutcome::Cancelled,
        );
        assert!(!res_cancelled.ok);
        assert_eq!(res_cancelled.message, "Elevation was cancelled.");
        assert_eq!(res_cancelled.cancelled, Some(true));

        // Error redacts embedded URLs.
        let res_err = switch_engine_with(
            EngineModeDto::Tun,
            &user_cfg_path,
            None,
            true,
            || ServiceState::Stopped,
            |_, _| Ok(SwitchEngineWintunPreflight::ReadyStandard),
            |_, _, _| {
                SidecarOutcome::Err(
                    "failed against https://user:pw@dns.example.com/secretpath".to_string(),
                )
            },
        );
        assert!(!res_err.ok);
        assert!(res_err.message.contains("https://dns.example.com"));
        assert!(!res_err.message.contains("secretpath"));
        assert!(!res_err.message.contains("pw"));
    }

    #[test]
    fn windows_tun_switch_preflight_falls_back_to_bundled_wintun_and_preserves_invalid_errors() {
        use crate::status::WintunPreflightResult;

        // Proxy mode never probes Wintun.
        assert_eq!(
            resolve_windows_tun_switch_wintun_preflight(EngineMode::Proxy, true, |_| {
                unreachable!("Proxy mode must not probe Wintun")
            }),
            Ok(SwitchEngineWintunPreflight::ReadyStandard)
        );

        // Installed service with valid service-side Wintun uses standard CLI without probing bundle.
        let probed_standard = RefCell::new(Vec::new());
        assert_eq!(
            resolve_windows_tun_switch_wintun_preflight(EngineMode::Tun, true, |svc| {
                probed_standard.borrow_mut().push(svc);
                WintunPreflightResult::Ready
            }),
            Ok(SwitchEngineWintunPreflight::ReadyStandard)
        );
        assert_eq!(*probed_standard.borrow(), vec![true]);

        // Installed service missing service-side Wintun falls back to verified portable bundle.
        let probed_fallback = RefCell::new(Vec::new());
        assert_eq!(
            resolve_windows_tun_switch_wintun_preflight(EngineMode::Tun, true, |svc| {
                probed_fallback.borrow_mut().push(svc);
                if svc {
                    WintunPreflightResult::Missing("service wintun missing".to_string())
                } else {
                    WintunPreflightResult::Ready
                }
            }),
            Ok(SwitchEngineWintunPreflight::ReadyViaBundledCli)
        );
        assert_eq!(*probed_fallback.borrow(), vec![true, false]);

        // Installed service with corrupted service-side Wintun also recovers via verified bundle.
        assert_eq!(
            resolve_windows_tun_switch_wintun_preflight(EngineMode::Tun, true, |svc| {
                if svc {
                    WintunPreflightResult::Invalid("service wintun corrupt".to_string())
                } else {
                    WintunPreflightResult::Ready
                }
            }),
            Ok(SwitchEngineWintunPreflight::ReadyViaBundledCli)
        );

        // When both service and bundle fail, Invalid takes precedence over Missing.
        let invalid_err =
            resolve_windows_tun_switch_wintun_preflight(EngineMode::Tun, true, |svc| {
                if svc {
                    WintunPreflightResult::Invalid("service wintun corrupt".to_string())
                } else {
                    WintunPreflightResult::Missing("bundle wintun missing".to_string())
                }
            })
            .expect_err("must fail when both probes fail");
        assert_eq!(invalid_err.0, ActionErrorCodeDto::WintunInvalid);

        let missing_err =
            resolve_windows_tun_switch_wintun_preflight(EngineMode::Tun, true, |_| {
                WintunPreflightResult::Missing("wintun missing".to_string())
            })
            .expect_err("must fail when both probes are missing");
        assert_eq!(missing_err.0, ActionErrorCodeDto::WintunMissing);

        // Uninstalled service only probes bundle (`false`).
        let probed_uninstalled = RefCell::new(Vec::new());
        assert_eq!(
            resolve_windows_tun_switch_wintun_preflight(EngineMode::Tun, false, |svc| {
                probed_uninstalled.borrow_mut().push(svc);
                WintunPreflightResult::Ready
            }),
            Ok(SwitchEngineWintunPreflight::ReadyStandard)
        );
        assert_eq!(*probed_uninstalled.borrow(), vec![false]);
    }

    #[test]
    fn save_dns_and_rules_validates_seeds_applies_via_temp_file_and_tracks_restart() {
        let dir = TempDirGuard::new("save-dns");
        let cfg_path = dir.config_path();

        // Invalid DNS is rejected before touching disk or sidecar.
        let mut bad_dns = base_dns_update();
        bad_dns.dns_addr = "http://1.1.1.1/dns-query".to_string();
        let res = save_dns_and_rules_with(
            bad_dns,
            &cfg_path,
            None,
            false,
            EngineMode::Proxy,
            || ServiceState::Running,
            |_, _, _| unreachable!("invalid DNS must not invoke sidecar"),
        );
        assert!(!res.ok);
        assert!(!cfg_path.exists());

        // Invalid domain list is rejected before touching disk.
        let mut bad_domain = base_dns_update();
        bad_domain.bypass_domains = vec!["https://example.com".to_string()];
        let res = save_dns_and_rules_with(
            bad_domain,
            &cfg_path,
            None,
            false,
            EngineMode::Proxy,
            || ServiceState::Running,
            |_, _, _| unreachable!(),
        );
        assert!(!res.ok);
        assert!(res.message.contains("Invalid bypass domains"));
        assert!(!cfg_path.exists());

        // Invalid include regex is caught by BypassPolicy::new before touching disk.
        let mut bad_regex = base_dns_update();
        bad_regex.include_domains = vec!["[unclosed".to_string()];
        let res = save_dns_and_rules_with(
            bad_regex,
            &cfg_path,
            None,
            false,
            EngineMode::Proxy,
            || ServiceState::Running,
            |_, _, _| unreachable!(),
        );
        assert!(!res.ok);
        assert!(res.message.contains("Invalid domain rule"));
        assert!(!cfg_path.exists());

        // Fallback seeding preserves unrelated engine field when user config doesn't exist yet.
        let fallback_sys = dir.path().join("fallback-system.toml");
        save_file_config_atomic(
            &fallback_sys,
            &FileConfig {
                engine: Some(EngineMode::Tun),
                ..Default::default()
            },
        )
        .expect("seed fallback config");

        let update_not_installed = DnsConfigUpdateDto {
            dns_addr: "https://dns.nextdns.io/mysecretprofile".to_string(),
            doh_enabled: false,
            block_quic: false,
            tun_ipv6: true,
            ipv4_only: true,
            vpn_coexistence: VpnCoexistenceDto::Warn,
            bypass_domains: vec!["  Example.COM ".to_string(), "*.corp.local".to_string()],
            include_domains: vec!["discord.com".to_string()],
        };
        let res = save_dns_and_rules_with(
            update_not_installed,
            &cfg_path,
            Some(&fallback_sys),
            false,
            EngineMode::Proxy,
            || ServiceState::NotInstalled,
            |_, _, _| unreachable!("service not installed"),
        );
        assert!(res.ok, "expected save ok: {}", res.message);
        assert_eq!(res.needs_restart, Some(false));
        assert!(res.message.contains("https://dns.nextdns.io"));
        assert!(!res.message.contains("mysecretprofile"));
        assert!(!res.message.contains(&cfg_path.display().to_string()));

        let (_, reloaded) = load_file_config(Some(&cfg_path), false).expect("reload config");
        assert_eq!(reloaded.engine, Some(EngineMode::Tun));
        assert_eq!(
            reloaded.dns_addr.as_deref(),
            Some("https://dns.nextdns.io/mysecretprofile")
        );
        assert_eq!(reloaded.doh, Some(true));
        assert_eq!(reloaded.block_quic, Some(false));
        assert_eq!(reloaded.tun_ipv6, Some(true));
        assert_eq!(reloaded.ipv4_only, Some(true));
        assert_eq!(reloaded.vpn_coexistence, Some(VpnCoexistence::Warn));
        assert_eq!(
            reloaded.bypass_domains,
            Some(vec!["example.com".to_string(), "*.corp.local".to_string()])
        );
        assert_eq!(
            reloaded.include_domains,
            Some(vec!["discord.com".to_string()])
        );

        // User-scoped running service + rule change -> applies via non-elevated sidecar and
        // restarts immediately (`needs_restart = Some(false)`).
        let update_rule_only = DnsConfigUpdateDto {
            dns_addr: "https://dns.nextdns.io/mysecretprofile".to_string(),
            doh_enabled: true,
            block_quic: true,
            tun_ipv6: true,
            ipv4_only: true,
            vpn_coexistence: VpnCoexistenceDto::Warn,
            bypass_domains: vec!["example.com".to_string(), "*.corp.local".to_string()],
            include_domains: vec!["discord.com".to_string()],
        };
        let user_sidecar_called = Cell::new(false);
        let res = save_dns_and_rules_with(
            update_rule_only.clone(),
            &cfg_path,
            None,
            false,
            EngineMode::Proxy,
            || ServiceState::Running,
            |cfg, elevate, restart_if_running| {
                user_sidecar_called.set(true);
                assert!(!elevate, "user-scoped service must not elevate");
                assert!(
                    restart_if_running,
                    "running user-scoped service must restart"
                );
                assert_eq!(cfg.block_quic, Some(true));
                // Persist to cfg_path so subsequent no-op check sees updated config.
                save_file_config_atomic(&cfg_path, cfg).expect("simulate sidecar apply");
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(user_sidecar_called.get());
        assert!(res.ok);
        assert_eq!(res.needs_restart, Some(false));
        assert!(res.message.contains("restarted"));

        // Stopped user-scoped service writes directly without invoking sidecar.
        let mut update_stopped_user = update_rule_only.clone();
        update_stopped_user.block_quic = false;
        let res_stopped_user = save_dns_and_rules_with(
            update_stopped_user.clone(),
            &cfg_path,
            None,
            false,
            EngineMode::Proxy,
            || ServiceState::Stopped,
            |_, _, _| unreachable!("stopped user-scoped service saves directly"),
        );
        assert!(res_stopped_user.ok);
        assert_eq!(res_stopped_user.needs_restart, Some(false));
        assert!(!res_stopped_user.message.contains("restarted"));

        // Identical values on existing config -> no-op, no restart required.
        let res_noop = save_dns_and_rules_with(
            update_stopped_user,
            &cfg_path,
            None,
            false,
            EngineMode::Proxy,
            || ServiceState::Running,
            |_, _, _| unreachable!("nothing changed"),
        );
        assert!(res_noop.ok);
        assert_eq!(res_noop.needs_restart, Some(false));

        // System service installed with `engine` omitted in config.toml seeds `file_cfg.engine`
        // from `default_engine` so saving DNS/rules never flips a Windows TUN service to Proxy.
        let sys_no_engine_dir = TempDirGuard::new("save-dns-seed-engine");
        let sys_no_engine_path = sys_no_engine_dir.config_path();
        save_file_config_atomic(
            &sys_no_engine_path,
            &FileConfig {
                engine: None,
                dns_addr: Some("1.1.1.1".to_string()),
                ..Default::default()
            },
        )
        .expect("seed system config without engine");
        let seeded_engine = Cell::new(None::<EngineMode>);
        let mut seed_update = base_dns_update();
        seed_update.dns_addr = "9.9.9.9".to_string();
        let res_seed_engine = save_dns_and_rules_with(
            seed_update,
            &sys_no_engine_path,
            None,
            true,
            EngineMode::Tun,
            || ServiceState::Running,
            |cfg, elevate, restart| {
                assert!(elevate);
                assert!(restart);
                seeded_engine.set(cfg.engine);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(res_seed_engine.ok);
        assert_eq!(seeded_engine.get(), Some(EngineMode::Tun));

        // System service installed: BOTH DNS and non-DNS rule edits apply via temp-file sidecar
        // (never direct write PermissionDenied and never secret DoH URLs on argv).
        let sys_dir = TempDirGuard::new("save-dns-sys");
        let sys_cfg_path = sys_dir.config_path();
        save_file_config_atomic(
            &sys_cfg_path,
            &FileConfig {
                engine: Some(EngineMode::Tun),
                dns_addr: Some("1.1.1.1".to_string()),
                doh: Some(true),
                block_quic: Some(true),
                ..Default::default()
            },
        )
        .expect("seed system config");

        let captured_cfg = RefCell::new(None::<FileConfig>);
        let sys_update = DnsConfigUpdateDto {
            dns_addr: "https://dns.nextdns.io/supersecret99".to_string(),
            doh_enabled: false,
            block_quic: false,
            tun_ipv6: true,
            ipv4_only: true,
            vpn_coexistence: VpnCoexistenceDto::Off,
            bypass_domains: vec!["bank.local".to_string()],
            include_domains: vec!["discord.com".to_string()],
        };
        let res_sys = save_dns_and_rules_with(
            sys_update,
            &sys_cfg_path,
            None,
            true,
            EngineMode::Tun,
            || ServiceState::Running,
            |cfg, system_scope, restart_if_running| {
                assert!(system_scope);
                assert!(restart_if_running);
                *captured_cfg.borrow_mut() = Some(cfg.clone());
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(res_sys.ok, "unexpected error: {}", res_sys.message);
        assert_eq!(res_sys.needs_restart, Some(false));
        assert!(res_sys.message.contains("https://dns.nextdns.io"));
        assert!(!res_sys.message.contains("supersecret99"));
        assert!(!res_sys.message.contains("Administrator/root"));

        let applied = captured_cfg
            .into_inner()
            .expect("apply_config_via_temp_file must be invoked");
        assert_eq!(applied.engine, Some(EngineMode::Tun));
        assert_eq!(
            applied.dns_addr.as_deref(),
            Some("https://dns.nextdns.io/supersecret99")
        );
        assert_eq!(applied.doh, Some(true));
        assert_eq!(applied.block_quic, Some(false));
        assert_eq!(applied.tun_ipv6, Some(true));
        assert_eq!(applied.ipv4_only, Some(true));
        assert_eq!(applied.vpn_coexistence, Some(VpnCoexistence::Off));
        assert_eq!(applied.bypass_domains, Some(vec!["bank.local".to_string()]));
        assert_eq!(
            applied.include_domains,
            Some(vec!["discord.com".to_string()])
        );

        // System service installed + non-DNS rule edit ONLY still delegates via temp-file sidecar.
        let mut rule_only_sys = base_dns_update();
        rule_only_sys.block_quic = false;
        let called_rule_only = Cell::new(false);
        let res_sys_rule = save_dns_and_rules_with(
            rule_only_sys,
            &sys_cfg_path,
            None,
            true,
            EngineMode::Tun,
            || ServiceState::Stopped,
            |cfg, system_scope, restart_if_running| {
                called_rule_only.set(true);
                assert!(system_scope);
                assert!(!restart_if_running);
                assert_eq!(cfg.block_quic, Some(false));
                SidecarOutcome::Cancelled
            },
        );
        assert!(called_rule_only.get());
        assert!(!res_sys_rule.ok);
        assert_eq!(res_sys_rule.message, "Elevation was cancelled.");
        assert_eq!(res_sys_rule.cancelled, Some(true));

        // System service installed + unchanged values skips elevation completely.
        let res_sys_noop = save_dns_and_rules_with(
            base_dns_update(),
            &sys_cfg_path,
            None,
            true,
            EngineMode::Tun,
            || ServiceState::Running,
            |_, _, _| unreachable!("unchanged system settings must not prompt for elevation"),
        );
        assert!(res_sys_noop.ok);
        assert_eq!(res_sys_noop.needs_restart, Some(false));

        // System service installed + partial save where service restart failed ->
        // `ok: true`, `needs_restart: Some(true)`, `cancelled: None`, URLs redacted.
        let mut restart_fail_update = base_dns_update();
        restart_fail_update.block_quic = false;
        let res_saved_needs_restart = save_dns_and_rules_with(
            restart_fail_update.clone(),
            &sys_cfg_path,
            None,
            true,
            EngineMode::Tun,
            || ServiceState::Running,
            |_, system_scope, restart_if_running| {
                assert!(system_scope);
                assert!(restart_if_running);
                SidecarOutcome::SavedNeedsRestart(
                    "restart failed for https://u:pw@dns.nextdns.io/secret99".to_string(),
                )
            },
        );
        assert!(res_saved_needs_restart.ok);
        assert_eq!(res_saved_needs_restart.needs_restart, Some(true));
        assert_eq!(res_saved_needs_restart.cancelled, None);
        assert!(res_saved_needs_restart
            .message
            .contains("https://dns.nextdns.io"));
        assert!(!res_saved_needs_restart.message.contains("secret99"));
        assert!(!res_saved_needs_restart.message.contains("pw"));

        let res_saved_needs_restart_empty = save_dns_and_rules_with(
            restart_fail_update,
            &sys_cfg_path,
            None,
            true,
            EngineMode::Tun,
            || ServiceState::Running,
            |_, _, _| SidecarOutcome::SavedNeedsRestart(String::new()),
        );
        assert!(res_saved_needs_restart_empty.ok);
        assert_eq!(res_saved_needs_restart_empty.needs_restart, Some(true));
        assert_eq!(res_saved_needs_restart_empty.cancelled, None);
        assert!(res_saved_needs_restart_empty.message.contains("Restart"));
    }

    #[test]
    fn install_and_uninstall_use_sidecar_handle_cancel_and_redact_errors() {
        let ok_install_tun =
            install_background_service_with(EngineMode::Tun, true, None, |args, elev| {
                assert_eq!(args, &["install", "--tun"]);
                assert!(elev);
                SidecarOutcome::Ok(String::new())
            });
        assert!(ok_install_tun.ok);
        assert!(ok_install_tun.message.contains("TUN"));
        assert_eq!(ok_install_tun.needs_restart, Some(false));

        let ok_install_with_seed = install_background_service_with(
            EngineMode::Tun,
            true,
            Some(r"C:\Users\Standard\AppData\Roaming\vdpi\config.toml"),
            |args, elev| {
                assert_eq!(
                    args,
                    &[
                        "--config",
                        r"C:\Users\Standard\AppData\Roaming\vdpi\config.toml",
                        "install",
                        "--tun"
                    ]
                );
                assert!(elev);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(ok_install_with_seed.ok);

        let ok_install_proxy =
            install_background_service_with(EngineMode::Proxy, false, None, |args, elev| {
                assert_eq!(args, &["install", "--proxy"]);
                assert!(!elev);
                SidecarOutcome::Ok(String::new())
            });
        assert!(ok_install_proxy.ok);
        assert!(ok_install_proxy.message.contains("Proxy"));

        let cancel_install =
            install_background_service_with(EngineMode::Tun, true, None, |_, _| {
                SidecarOutcome::Cancelled
            });
        assert!(!cancel_install.ok);
        assert_eq!(cancel_install.message, "Elevation was cancelled.");
        assert_eq!(cancel_install.cancelled, Some(true));

        let err_install = install_background_service_with(EngineMode::Tun, true, None, |_, _| {
            SidecarOutcome::Err("install error https://tok:sec@example.com/private".to_string())
        });
        assert!(!err_install.ok);
        assert!(!err_install.message.contains("private"));
        assert!(!err_install.message.contains("sec"));

        let ok_uninstall = uninstall_background_service_with(true, |args, elev| {
            assert_eq!(args, &["uninstall"]);
            assert!(!args.contains(&"--purge"));
            assert!(elev);
            SidecarOutcome::Ok(String::new())
        });
        assert!(ok_uninstall.ok);
        assert_eq!(ok_uninstall.needs_restart, Some(false));

        let cancel_uninstall =
            uninstall_background_service_with(true, |_, _| SidecarOutcome::Cancelled);
        assert!(!cancel_uninstall.ok);
        assert_eq!(cancel_uninstall.message, "Elevation was cancelled.");
        assert_eq!(cancel_uninstall.cancelled, Some(true));

        let err_uninstall = uninstall_background_service_with(true, |_, _| {
            SidecarOutcome::Err("uninstall error https://u:pw@host.test/secret".to_string())
        });
        assert!(!err_uninstall.ok);
        assert!(!err_uninstall.message.contains("secret"));
    }

    #[test]
    fn release_check_to_dto_maps_version_relations_and_validates_release_url() {
        let make = |relation, url: &str| ReleaseCheckResult {
            current_version: "0.6.0".to_string(),
            latest_version: "v0.7.0".to_string(),
            release_url: url.to_string(),
            release_notes: vec!["- Faster TUN path".to_string()],
            relation,
            asset_name: None,
            asset_url: None,
            sums_url: None,
            installed_service_path: None,
        };

        let newer = release_check_to_dto(make(
            VersionRelation::Newer,
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0",
        ));
        assert!(newer.has_update);
        assert_eq!(newer.current_version, "0.6.0");
        assert_eq!(newer.latest_version, "v0.7.0");
        assert_eq!(
            newer.release_url,
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0"
        );
        assert_eq!(newer.release_notes, vec!["- Faster TUN path"]);

        // Disallowed or malicious release_url is neutralized to canonical releases URL.
        let unsafe_dto = release_check_to_dto(make(
            VersionRelation::Newer,
            "https://evil.example/Vuln-Inc/vdpi/releases/tag/v0.7.0",
        ));
        assert_eq!(unsafe_dto.release_url, REPO_RELEASES_URL);

        let js_dto = release_check_to_dto(make(VersionRelation::Newer, "javascript:alert(1)"));
        assert_eq!(js_dto.release_url, REPO_RELEASES_URL);

        assert!(!release_check_to_dto(make(VersionRelation::Same, REPO_RELEASES_URL)).has_update);
        assert!(!release_check_to_dto(make(VersionRelation::Older, REPO_RELEASES_URL)).has_update);
        assert!(
            !release_check_to_dto(make(VersionRelation::Unknown, REPO_RELEASES_URL)).has_update
        );
    }

    #[test]
    fn open_external_url_enforces_strict_github_allowlist() {
        for valid in [
            "https://github.com/Vuln-Inc/vdpi",
            "https://github.com/Vuln-Inc/vdpi/",
            "https://github.com/Vuln-Inc/vdpi/releases",
            "https://github.com/Vuln-Inc/vdpi/releases/",
            "https://github.com/Vuln-Inc/vdpi/releases/latest",
            "https://github.com/Vuln-Inc/vdpi/releases/latest/",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0/",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0-rc.1+build2",
        ] {
            let opened = RefCell::new(None::<String>);
            let res = open_external_url_with(valid, |u| {
                *opened.borrow_mut() = Some(u.to_string());
                Ok(())
            });
            assert!(res.ok, "expected valid URL {valid} ok: {}", res.message);
            assert!(opened.borrow().is_some());
        }

        for rejected in [
            "",
            "   ",
            "http://github.com/Vuln-Inc/vdpi",
            "http://github.com/Vuln-Inc/vdpi/releases",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ms-msdt:/id",
            "https://evil.com/Vuln-Inc/vdpi",
            "https://github.com.evil.com/Vuln-Inc/vdpi",
            "https://github.com@evil.com/Vuln-Inc/vdpi",
            "https://github.com/Vuln-Inc/vdpi-evil",
            "https://github.com/Vuln-Inc/vdpi/issues/1",
            "https://github.com/Vuln-Inc/vdpi/releases-evil",
            "https://github.com/Vuln-Inc/vdpi/releases/../issues",
            "https://github.com/Vuln-Inc/vdpi/releases//tag/v0.7.0",
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.7.0/vdpi-setup.exe",
            "https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi.exe",
            "https://github.com/Vuln-Inc/vdpi/releases/tag",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/.",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/..",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0/extra",
            "https://github.com/Vuln-Inc/vdpi/releases/edit/v0.7.0",
            "https://github.com/Vuln-Inc/vdpi/releases/new",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0?x=1",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0#frag",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/%2e%2e",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0\\evil",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0\n",
            "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0 extra",
        ] {
            let res = open_external_url_with(rejected, |_| {
                unreachable!("disallowed URL must never be opened: {rejected}")
            });
            assert!(!res.ok, "URL must be rejected: {rejected}");
        }
    }

    #[test]
    fn windows_path_syntax_rejects_device_prefixes_unc_ads_and_traversal() {
        assert!(validate_windows_path_syntax(r"C:\Users\Arda\AppData\Local\vdpi").is_ok());
        assert!(validate_windows_path_syntax(r"C:\Program Files\vdpi\bin").is_ok());

        for bad in [
            "",
            r"\\.\C:\Program Files\vdpi",
            r"//./PhysicalDrive0",
            r"\??\C:\Program Files\vdpi",
            r"\\?\C:\Program Files\vdpi",
            r"\\?\UNC\attacker\share",
            r"\\attacker\share\vdpi",
            r"C:\Users\Arda\AppData\Local\vdpi:evil",
            r"C:\Users\Arda\AppData\Local\vdpi\logs::$DATA",
            r"C:\Users\Arda\AppData\Local\vdpi\..\Windows",
            r"C:\Users\Arda\AppData\Local\vdpi.",
            r"C:\Users\Arda\AppData\Local\vdpi ",
            r"C:relative\vdpi",
            r"relative\vdpi",
            "C:\\vdpi\nlogs",
        ] {
            assert!(
                validate_windows_path_syntax(bad).is_err(),
                "expected Windows path syntax rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn open_directory_in_os_enforces_strict_allowlist_and_creates_user_logs() {
        let dir = TempDirGuard::new("open-dir");
        let cfg_dir = dir.path().join("config");
        let logs_dir = dir.path().join("logs");
        let app_dir = dir.path().join("app-bin");
        let other_dir = dir.path().join("other");
        let sub_dir = cfg_dir.join("nested");
        let file_path = dir.path().join("config-file");
        let missing_non_creatable = dir.path().join("missing-config");
        let missing_creatable_logs = dir.path().join("user-home").join(".vdpi").join("logs");

        fs::create_dir_all(&sub_dir).expect("create cfg & sub dir");
        fs::create_dir_all(&logs_dir).expect("create logs dir");
        fs::create_dir_all(&app_dir).expect("create app dir");
        fs::create_dir_all(&other_dir).expect("create other dir");
        fs::write(&file_path, b"not a dir").expect("create regular file");

        let allowed = vec![
            AllowedDirectory {
                path: cfg_dir.clone(),
                create_if_missing: false,
            },
            AllowedDirectory {
                path: logs_dir.clone(),
                create_if_missing: true,
            },
            AllowedDirectory {
                path: app_dir.clone(),
                create_if_missing: false,
            },
            AllowedDirectory {
                path: file_path.clone(),
                create_if_missing: false,
            },
            AllowedDirectory {
                path: missing_non_creatable.clone(),
                create_if_missing: false,
            },
            AllowedDirectory {
                path: missing_creatable_logs.clone(),
                create_if_missing: true,
            },
        ];

        // Allowlisted config dir succeeds and omits raw path from toast.
        let opened = RefCell::new(None::<PathBuf>);
        let res = open_directory_in_os_with(&cfg_dir, &allowed, |p| {
            *opened.borrow_mut() = Some(p.to_path_buf());
            Ok(())
        });
        assert!(res.ok, "expected allowlisted dir ok: {}", res.message);
        assert_eq!(opened.borrow().as_deref(), Some(cfg_dir.as_path()));
        assert!(!res.message.contains(&cfg_dir.display().to_string()));

        // Allowlisted logs and app/install dirs succeed.
        assert!(open_directory_in_os_with(&logs_dir, &allowed, |_| Ok(())).ok);
        assert!(open_directory_in_os_with(&app_dir, &allowed, |_| Ok(())).ok);

        // Missing user logs dir with `create_if_missing = true` is created and opened.
        assert!(!missing_creatable_logs.exists());
        let res_created = open_directory_in_os_with(&missing_creatable_logs, &allowed, |p| {
            assert_eq!(p, missing_creatable_logs.as_path());
            Ok(())
        });
        assert!(
            res_created.ok,
            "expected user logs auto-create ok: {}",
            res_created.message
        );
        assert!(missing_creatable_logs.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&missing_creatable_logs)
                .expect("stat created user logs dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "created user logs dir must be owner-only 0700");
        }

        // Non-allowlisted sibling, parent, and child directories are rejected.
        for rejected in [&other_dir, dir.path(), &sub_dir] {
            let res = open_directory_in_os_with(rejected, &allowed, |_| {
                unreachable!("non-allowlisted dir must never be opened")
            });
            assert!(!res.ok);
            assert!(res.message.contains("outside"));
        }

        // Parent traversal is explicitly rejected even if it would resolve to an allowed dir.
        let traversal = cfg_dir.join("..").join("logs");
        let res_trav = open_directory_in_os_with(&traversal, &allowed, |_| {
            unreachable!("traversal must never be opened")
        });
        assert!(!res_trav.ok);
        assert!(res_trav.message.contains("traversal"));

        // Regular file is rejected even if listed.
        let res_file = open_directory_in_os_with(&file_path, &allowed, |_| {
            unreachable!("file must not be opened as dir")
        });
        assert!(!res_file.ok);
        assert!(res_file.message.contains("not a directory"));

        // Missing non-creatable allowlisted directory returns clean error without invoking launcher.
        let res_missing = open_directory_in_os_with(&missing_non_creatable, &allowed, |_| {
            unreachable!("missing dir must not be opened")
        });
        assert!(!res_missing.ok);
        assert!(res_missing.message.contains("does not exist"));

        // Empty path and control characters are rejected.
        let res_empty = open_directory_in_os_with(Path::new(""), &allowed, |_| unreachable!());
        assert!(!res_empty.ok);
        let res_ctrl =
            open_directory_in_os_with(Path::new("/tmp/vdpi\nbad"), &allowed, |_| unreachable!());
        assert!(!res_ctrl.ok);
    }

    #[cfg(unix)]
    #[test]
    fn open_directory_in_os_rejects_leaf_and_intermediate_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = TempDirGuard::new("open-dir-symlink");
        let real_target = dir.path().join("real-target");
        fs::create_dir_all(&real_target).expect("create real target");

        let leaf_link = dir.path().join("leaf-link");
        symlink(&real_target, &leaf_link).expect("create leaf symlink");

        let parent_link = dir.path().join("parent-link");
        symlink(&real_target, &parent_link).expect("create parent symlink");
        let nested_under_link = parent_link.join("logs");

        let allowed = vec![
            AllowedDirectory {
                path: leaf_link.clone(),
                create_if_missing: false,
            },
            AllowedDirectory {
                path: nested_under_link.clone(),
                create_if_missing: true,
            },
        ];

        // Leaf symlink rejected even if listed in allowlist.
        let res_leaf = open_directory_in_os_with(&leaf_link, &allowed, |_| {
            unreachable!("symlink must never be opened")
        });
        assert!(!res_leaf.ok);
        assert!(res_leaf.message.contains("symbolic link"));

        // Intermediate symlink ancestor rejected before `create_if_missing` creates anything.
        let res_parent = open_directory_in_os_with(&nested_under_link, &allowed, |_| {
            unreachable!("path under symlink must never be opened")
        });
        assert!(!res_parent.ok);
        assert!(res_parent.message.contains("symbolic link"));
        assert!(!real_target.join("logs").exists());
    }

    #[test]
    fn sanitize_linux_launcher_env_strips_loader_and_gtk_injection_vars() {
        let mut cmd = std::process::Command::new("/usr/bin/xdg-open");
        sanitize_linux_launcher_env(&mut cmd);

        let removed: HashSet<String> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();

        for expected in [
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "LD_AUDIT",
            "APPDIR",
            "APPIMAGE",
            "GTK_PATH",
            "GIO_EXTRA_MODULES",
            "GIO_MODULE_DIR",
            "GDK_PIXBUF_MODULE_FILE",
            "GDK_PIXBUF_MODULEDIR",
            "GSETTINGS_SCHEMA_DIR",
            "GTK_IM_MODULE_FILE",
        ] {
            assert!(
                removed.contains(expected),
                "expected env var {expected} to be removed from Linux launcher"
            );
        }
    }

    #[test]
    fn allowed_os_system_symlink_paths_support_linux_ostree_and_macos_root_only() {
        for path in ["/home", "/usr/local", "/var", "/tmp", "/etc"] {
            assert!(
                is_allowed_os_system_symlink_path(Path::new(path), 0, true),
                "Linux must allow root-owned OS/ostree link {path}"
            );
            assert!(
                !is_allowed_os_system_symlink_path(Path::new(path), 1000, true),
                "Linux must reject non-root link {path}"
            );
        }

        for path in ["/var", "/tmp", "/etc"] {
            assert!(
                is_allowed_os_system_symlink_path(Path::new(path), 0, false),
                "macOS must allow root-owned OS link {path}"
            );
            assert!(
                !is_allowed_os_system_symlink_path(Path::new(path), 501, false),
                "macOS must reject non-root link {path}"
            );
        }
        assert!(!is_allowed_os_system_symlink_path(
            Path::new("/home"),
            0,
            false
        ));
        assert!(!is_allowed_os_system_symlink_path(
            Path::new("/usr/local"),
            0,
            false
        ));

        for rejected in [
            "/opt",
            "/usr/local/bin",
            "/home/alice",
            "/var/log",
            "/tmp/vdpi",
            "/etc/vdpi",
        ] {
            assert!(
                !is_allowed_os_system_symlink_path(Path::new(rejected), 0, true),
                "Linux must reject non-allowlisted link {rejected}"
            );
            assert!(
                !is_allowed_os_system_symlink_path(Path::new(rejected), 0, false),
                "macOS must reject non-allowlisted link {rejected}"
            );
        }
    }

    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    #[test]
    fn wait_briefly_or_detach_launcher_surfaces_early_failures_and_allows_ok() {
        assert_eq!(
            XDG_OPEN_EARLY_EXIT_WAIT,
            std::time::Duration::from_millis(150)
        );

        let spawn_exit = |code: i32| -> Child {
            #[cfg(target_os = "windows")]
            {
                Command::new("cmd")
                    .args(["/C", "exit", &code.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn cmd exit")
            }
            #[cfg(not(target_os = "windows"))]
            {
                Command::new("/bin/sh")
                    .args(["-c", &format!("exit {code}")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn sh exit")
            }
        };

        let ok_res = wait_briefly_or_detach_launcher_with_timeout(
            spawn_exit(0),
            "Failed to launch default web browser",
            std::time::Duration::from_millis(1000),
        );
        assert!(ok_res.is_ok(), "exit 0 must succeed: {ok_res:?}");

        let err_res = wait_briefly_or_detach_launcher_with_timeout(
            spawn_exit(1),
            "Failed to launch default web browser",
            std::time::Duration::from_millis(1000),
        );
        let err_msg = err_res.expect_err("non-zero early exit must surface as Err");
        assert!(err_msg.contains("Failed to launch default web browser"));
        assert!(err_msg.contains("exit code 1"));

        #[cfg(unix)]
        {
            let long_child = Command::new("/bin/sh")
                .args(["-c", "sleep 0.3"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sleeping child");
            let detached = wait_briefly_or_detach_launcher_with_timeout(
                long_child,
                "Failed to open folder in file manager",
                std::time::Duration::from_millis(40),
            );
            assert!(
                detached.is_ok(),
                "long-running launcher should detach cleanly: {detached:?}"
            );
        }
    }

    #[test]
    fn macos_var_log_alias_and_platform_log_allowlists_are_configured() {
        assert_eq!(
            map_macos_var_log_alias(Path::new("/var/log")),
            PathBuf::from("/private/var/log")
        );
        assert_eq!(
            map_macos_var_log_alias(Path::new("/var/log/")),
            PathBuf::from("/private/var/log")
        );
        assert_eq!(
            map_macos_var_log_alias(Path::new("/var/./log")),
            PathBuf::from("/private/var/log")
        );
        assert_eq!(
            map_macos_var_log_alias(Path::new("/private/var/log")),
            PathBuf::from("/private/var/log")
        );
        assert_eq!(
            map_macos_var_log_alias(Path::new("/var/log/vdpi")),
            PathBuf::from("/var/log/vdpi")
        );
        assert_eq!(
            map_macos_var_log_alias(Path::new("/var/log/../etc")),
            PathBuf::from("/var/log/../etc")
        );
        assert_eq!(
            map_macos_var_log_alias(Path::new("/var/log\n")),
            PathBuf::from("/var/log\n")
        );

        #[cfg(target_os = "macos")]
        {
            let allowed = allowed_vdpi_directories();
            let entry = allowed
                .iter()
                .find(|d| d.path == Path::new("/private/var/log"))
                .expect("macOS must allowlist /private/var/log");
            assert!(!entry.create_if_missing);
        }

        #[cfg(target_os = "linux")]
        {
            let allowed = allowed_vdpi_directories();
            for expected in ["/var/log/vdpi", "/var/log"] {
                let entry = allowed
                    .iter()
                    .find(|d| d.path == Path::new(expected))
                    .unwrap_or_else(|| panic!("Linux must allowlist {expected}"));
                assert!(!entry.create_if_missing);
            }
        }
    }

    #[test]
    fn uninstall_needs_elevation_detects_regular_files_and_broken_symlinks() {
        let dir = TempDirGuard::new("uninstall-elev");
        let missing = dir.path().join("does-not-exist");
        let regular = dir.path().join("vdpi");
        fs::write(&regular, b"bin").expect("create regular file");

        assert!(!uninstall_needs_elevation_for_paths(&[missing.as_path()]));
        assert!(uninstall_needs_elevation_for_paths(&[
            missing.as_path(),
            regular.as_path()
        ]));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let broken_link = dir.path().join("broken-vdpi-link");
            symlink(dir.path().join("missing-target"), &broken_link)
                .expect("create broken symlink");
            assert!(!broken_link.exists());
            assert!(uninstall_needs_elevation_for_paths(
                &[broken_link.as_path()]
            ));
        }
    }

    #[test]
    fn cross_os_install_and_upgrade_elevation_rules() {
        // Windows always elevates install, upgrade, pause/resume, and uninstall.
        assert!(install_needs_elevation_for_os(
            "windows",
            EngineMode::Proxy,
            false,
            false
        ));
        assert!(install_needs_elevation_for_os(
            "windows",
            EngineMode::Tun,
            false,
            false
        ));
        assert!(upgrade_needs_elevation_for_os(
            "windows",
            EngineMode::Proxy,
            false,
            false
        ));
        assert!(service_control_needs_elevation_for_os(
            "windows", false, false, false
        ));
        assert!(uninstall_needs_elevation_for_os(
            "windows", false, false, false
        ));

        // macOS and Linux: Proxy user-scoped install does not elevate unless system
        // service or privileged `/usr/local/bin/vdpi` already exists; TUN always elevates.
        for os in ["macos", "linux"] {
            assert!(!install_needs_elevation_for_os(
                os,
                EngineMode::Proxy,
                false,
                false
            ));
            assert!(install_needs_elevation_for_os(
                os,
                EngineMode::Tun,
                false,
                false
            ));
            assert!(install_needs_elevation_for_os(
                os,
                EngineMode::Proxy,
                true,
                false
            ));
            assert!(install_needs_elevation_for_os(
                os,
                EngineMode::Proxy,
                false,
                true
            ));

            assert!(!upgrade_needs_elevation_for_os(
                os,
                EngineMode::Proxy,
                false,
                false
            ));
            assert!(upgrade_needs_elevation_for_os(
                os,
                EngineMode::Tun,
                false,
                false
            ));
            assert!(upgrade_needs_elevation_for_os(
                os,
                EngineMode::Proxy,
                true,
                false
            ));
            assert!(upgrade_needs_elevation_for_os(
                os,
                EngineMode::Proxy,
                false,
                true
            ));
        }

        // Linux pause and uninstall elevate when orphan TUN artifacts exist, while
        // resume in user mode does not need elevation for orphan cleanup.
        assert!(!service_control_needs_elevation_for_os(
            "linux", false, false, false
        ));
        assert!(service_control_needs_elevation_for_os(
            "linux", false, false, true
        ));
        assert!(!service_control_needs_elevation_for_os(
            "linux", true, false, true
        ));
        assert!(service_control_needs_elevation_for_os(
            "linux", true, true, false
        ));
        assert!(!uninstall_needs_elevation_for_os(
            "linux", false, false, false
        ));
        assert!(uninstall_needs_elevation_for_os(
            "linux", false, false, true
        ));
        assert!(!uninstall_needs_elevation_for_os(
            "macos", false, false, true
        ));
    }

    #[test]
    fn install_preflight_blocks_missing_bundle_wintun_av_and_downgrade_before_elevation() {
        let missing_bundle = install_background_service_checked_with(
            EngineMode::Tun,
            true,
            None,
            Err("Bundled vdpi missing".to_string()),
            Ok(None),
            Ok(()),
            false,
            false,
            None,
            |_, _| unreachable!("must not elevate when bundled CLI is missing"),
        );
        assert!(!missing_bundle.ok);
        assert_eq!(
            missing_bundle.code,
            Some(ActionErrorCodeDto::BundledCliMissing)
        );

        // AV / Win32 launch failure from bundled `--version` surfaces directly (NOT VersionUnknown).
        let av_blocked = install_background_service_checked_with(
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Err("Windows Defender blocked launching vdpi.exe (Win32 error 225)."),
            Ok(()),
            false,
            false,
            None,
            |_, _| unreachable!("must not elevate when AV blocks bundled CLI"),
        );
        assert!(!av_blocked.ok);
        assert_eq!(av_blocked.code, None);
        assert!(av_blocked.message.contains("Win32 error 225"));

        let missing_wintun = install_background_service_checked_with(
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Ok(Some("0.6.1")),
            Err((
                ActionErrorCodeDto::WintunMissing,
                "wintun.dll is missing".to_string(),
            )),
            false,
            false,
            None,
            |_, _| unreachable!("must not elevate when Wintun is missing for TUN"),
        );
        assert!(!missing_wintun.ok);
        assert_eq!(missing_wintun.code, Some(ActionErrorCodeDto::WintunMissing));

        let invalid_wintun = install_background_service_checked_with(
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Ok(Some("0.6.1")),
            Err((
                ActionErrorCodeDto::WintunInvalid,
                "wintun.dll failed SHA-256 hash verification".to_string(),
            )),
            false,
            false,
            None,
            |_, _| unreachable!("must not elevate when Wintun hash is invalid"),
        );
        assert!(!invalid_wintun.ok);
        assert_eq!(invalid_wintun.code, Some(ActionErrorCodeDto::WintunInvalid));

        let downgrade = install_background_service_checked_with(
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            true,
            true,
            Some("0.7.0"),
            |_, _| unreachable!("must not elevate on semver downgrade"),
        );
        assert!(!downgrade.ok);
        assert_eq!(downgrade.code, Some(ActionErrorCodeDto::DowngradeBlocked));

        let unknown = install_background_service_checked_with(
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Ok(None),
            Ok(()),
            true,
            true,
            Some("0.6.0"),
            |_, _| unreachable!("must not elevate when bundled version is unknown"),
        );
        assert!(!unknown.ok);
        assert_eq!(unknown.code, Some(ActionErrorCodeDto::VersionUnknown));

        let fresh_proxy = install_background_service_checked_with(
            EngineMode::Proxy,
            false,
            None,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            false,
            false,
            None,
            |args, elev| {
                assert_eq!(args, &["install", "--proxy"]);
                assert!(!elev);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(fresh_proxy.ok);
        assert_eq!(fresh_proxy.code, None);
    }

    #[test]
    fn upgrade_and_repair_enforce_semver_guards_wintun_av_seed_config_and_cli_arguments() {
        // Upgrade succeeds when bundled > installed and passes `install --upgrade`.
        let upgraded = upgrade_background_service_with(
            true,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            true,
            true,
            Some("0.6.0"),
            |args, elev| {
                assert_eq!(args, &["install", "--upgrade"]);
                assert!(elev);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(upgraded.ok);
        assert_eq!(upgraded.code, None);
        assert!(upgraded.message.contains("v0.6.1"));

        // Upgrade surfaces AV launch error directly instead of VersionUnknown.
        let upgrade_av = upgrade_background_service_with(
            true,
            Ok(()),
            Err("Windows Defender blocked launching vdpi.exe (Win32 error 225)."),
            Ok(()),
            true,
            true,
            Some("0.6.0"),
            |_, _| unreachable!("must not elevate when AV blocks bundled CLI"),
        );
        assert!(!upgrade_av.ok);
        assert_eq!(upgrade_av.code, None);
        assert!(upgrade_av.message.contains("Win32 error 225"));

        // Upgrade enforces Wintun preflight (both Missing and Invalid) before elevation.
        let upgrade_wintun_invalid = upgrade_background_service_with(
            true,
            Ok(()),
            Ok(Some("0.6.1")),
            Err((
                ActionErrorCodeDto::WintunInvalid,
                "wintun.dll failed SHA-256 hash verification".to_string(),
            )),
            true,
            true,
            Some("0.6.0"),
            |_, _| unreachable!("must not elevate upgrade when Wintun is invalid"),
        );
        assert!(!upgrade_wintun_invalid.ok);
        assert_eq!(
            upgrade_wintun_invalid.code,
            Some(ActionErrorCodeDto::WintunInvalid)
        );

        // Upgrade no-ops with AlreadyUpToDate when versions match.
        let same = upgrade_background_service_with(
            true,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            true,
            true,
            Some("0.6.1"),
            |_, _| unreachable!("must not invoke sidecar when already up to date"),
        );
        assert!(same.ok);
        assert_eq!(same.code, Some(ActionErrorCodeDto::AlreadyUpToDate));

        // Upgrade blocks downgrade when installed > bundled.
        let downgrade = upgrade_background_service_with(
            true,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            true,
            true,
            Some("0.7.0"),
            |_, _| unreachable!("must not downgrade during upgrade"),
        );
        assert!(!downgrade.ok);
        assert_eq!(downgrade.code, Some(ActionErrorCodeDto::DowngradeBlocked));

        // Upgrade returns VersionUnknown when installed version is unavailable.
        let unknown = upgrade_background_service_with(
            true,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            true,
            true,
            None,
            |_, _| unreachable!("must not upgrade with unknown installed version"),
        );
        assert!(!unknown.ok);
        assert_eq!(unknown.code, Some(ActionErrorCodeDto::VersionUnknown));

        // Repair when NotInstalled runs fresh install with explicit engine flag and optional seed config.
        let repair_fresh = repair_background_service_with(
            ServiceState::NotInstalled,
            Some(EngineMode::Proxy),
            EngineMode::Proxy,
            false,
            Some(r"C:\Users\Alice\AppData\Roaming\vdpi\config.toml"),
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            false,
            None,
            |args, elev| {
                assert_eq!(
                    args,
                    &[
                        "--config",
                        r"C:\Users\Alice\AppData\Roaming\vdpi\config.toml",
                        "install",
                        "--proxy"
                    ]
                );
                assert!(!elev);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(repair_fresh.ok);
        assert_eq!(
            repair_fresh.message,
            "Repaired and restarted vdpi background service (Proxy mode)."
        );

        // Repair distinguishes WintunInvalid vs WintunMissing and surfaces AV launch errors.
        let repair_wintun_invalid = repair_background_service_with(
            ServiceState::Stopped,
            None,
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Ok(Some("0.6.1")),
            Err((
                ActionErrorCodeDto::WintunInvalid,
                "wintun.dll failed SHA-256 hash verification".to_string(),
            )),
            false,
            None,
            |_, _| unreachable!("must not elevate repair when Wintun is invalid"),
        );
        assert!(!repair_wintun_invalid.ok);
        assert_eq!(
            repair_wintun_invalid.code,
            Some(ActionErrorCodeDto::WintunInvalid)
        );

        let repair_av = repair_background_service_with(
            ServiceState::Stopped,
            None,
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Err("Windows Defender quarantined vdpi.exe (Win32 error 226)."),
            Ok(()),
            false,
            None,
            |_, _| unreachable!("must not elevate repair when AV blocks bundled CLI"),
        );
        assert!(!repair_av.ok);
        assert_eq!(repair_av.code, None);
        assert!(repair_av.message.contains("Win32 error 226"));

        // Repair when installed binary is missing/corrupted (`installed_version == None`) is allowed;
        // repairing a stopped service must NOT claim it was restarted.
        let repair_corrupt = repair_background_service_with(
            ServiceState::Stopped,
            None,
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            false,
            None,
            |args, elev| {
                assert_eq!(args, &["install", "--upgrade"]);
                assert!(elev);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(repair_corrupt.ok);
        assert_eq!(
            repair_corrupt.message,
            "Repaired vdpi background service (TUN mode)."
        );

        // Repair with explicit engine on running service passes `install --upgrade --proxy`
        // and reports restarted.
        let repair_explicit = repair_background_service_with(
            ServiceState::Running,
            Some(EngineMode::Proxy),
            EngineMode::Proxy,
            true,
            None,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            true,
            Some("0.6.1"),
            |args, elev| {
                assert_eq!(args, &["install", "--upgrade", "--proxy"]);
                assert!(elev);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(repair_explicit.ok);
        assert_eq!(
            repair_explicit.message,
            "Repaired and restarted vdpi background service (Proxy mode)."
        );

        // Repair blocks downgrade when installed > bundled (including via live version fallback).
        let live_fallback =
            effective_installed_version_for_guard(ServiceState::Running, None, || {
                Some("0.7.0".to_string())
            });
        assert_eq!(live_fallback.as_deref(), Some("0.7.0"));

        let repair_downgrade = repair_background_service_with(
            ServiceState::Running,
            None,
            EngineMode::Tun,
            true,
            None,
            Ok(()),
            Ok(Some("0.6.1")),
            Ok(()),
            false,
            live_fallback.as_deref(),
            |_, _| unreachable!("must not downgrade running newer daemon during repair"),
        );
        assert!(!repair_downgrade.ok);
        assert_eq!(
            repair_downgrade.code,
            Some(ActionErrorCodeDto::DowngradeBlocked)
        );

        // Stopped service does NOT query live daemon when disk version is None.
        let stopped_fallback =
            effective_installed_version_for_guard(ServiceState::Stopped, None, || {
                unreachable!("stopped service must not probe live daemon")
            });
        assert!(stopped_fallback.is_none());
    }

    #[test]
    fn verified_user_config_for_fresh_install_accepts_regular_file_and_rejects_dir_missing_and_symlink(
    ) {
        let dir = TempDirGuard::new("seed-cfg");
        let cfg_file = dir.config_path();
        let sub_dir = dir.path().join("subdir");
        fs::create_dir_all(&sub_dir).expect("create subdir");

        // Missing file returns None.
        assert!(resolve_verified_user_config_for_fresh_install_in(
            &cfg_file,
            cfg!(target_os = "windows")
        )
        .is_none());
        // Directory returns None.
        assert!(resolve_verified_user_config_for_fresh_install_in(
            &sub_dir,
            cfg!(target_os = "windows")
        )
        .is_none());

        // Regular file succeeds.
        fs::write(&cfg_file, "engine = \"tun\"\n").expect("write config.toml");
        let resolved = resolve_verified_user_config_for_fresh_install_in(
            &cfg_file,
            cfg!(target_os = "windows"),
        );
        assert_eq!(resolved.as_deref(), cfg_file.to_str());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_cfg = dir.path().join("link-config.toml");
            symlink(&cfg_file, &link_cfg).expect("create symlink config");
            assert!(resolve_verified_user_config_for_fresh_install_in(&link_cfg, false).is_none());
        }

        // Fresh install seed config prefers user_config_path, falls back to system_config_path,
        // and skips seeding once a service is already installed.
        let missing_user = dir.path().join("missing-user-config.toml");
        let sys_cfg = dir.path().join("system-config.toml");
        fs::write(&sys_cfg, "engine = \"proxy\"\n").expect("write system config.toml");

        let from_user = resolve_windows_fresh_install_seed_config_from(
            ServiceState::NotInstalled,
            &cfg_file,
            &sys_cfg,
            cfg!(target_os = "windows"),
        );
        assert_eq!(from_user.as_deref(), cfg_file.to_str());

        let from_sys_fallback = resolve_windows_fresh_install_seed_config_from(
            ServiceState::NotInstalled,
            &missing_user,
            &sys_cfg,
            cfg!(target_os = "windows"),
        );
        assert_eq!(from_sys_fallback.as_deref(), sys_cfg.to_str());

        assert!(resolve_windows_fresh_install_seed_config_from(
            ServiceState::Stopped,
            &cfg_file,
            &sys_cfg,
            cfg!(target_os = "windows"),
        )
        .is_none());
        assert!(resolve_windows_fresh_install_seed_config_from(
            ServiceState::Running,
            &missing_user,
            &sys_cfg,
            cfg!(target_os = "windows"),
        )
        .is_none());
    }

    #[test]
    fn windows_service_binary_path_engine_detection_and_post_mutation_refresh_rules() {
        assert_eq!(
            default_engine_for_windows_service_binary_path(
                true,
                Some(
                    r#""C:\Program Files\vdpi\bin\vdpi.exe" --service --tun --bind 127.0.0.1 --quiet"#
                ),
            ),
            EngineMode::Tun
        );
        assert_eq!(
            default_engine_for_windows_service_binary_path(
                true,
                Some(r#""C:\Program Files\vdpi\bin\vdpi.exe" --service --proxy --quiet"#),
            ),
            EngineMode::Proxy
        );
        // Quoted executable path containing `--tun` must not fool argv[1..] flag parsing.
        assert_eq!(
            default_engine_for_windows_service_binary_path(
                true,
                Some(r#""C:\Users\--tun\vdpi.exe" --service --proxy"#),
            ),
            EngineMode::Proxy
        );
        // Missing or flagless binary_path falls back to EngineMode::Tun (desktop default).
        assert_eq!(
            default_engine_for_windows_service_binary_path(true, None),
            EngineMode::Tun
        );
        assert_eq!(
            default_engine_for_windows_service_binary_path(
                true,
                Some(r#""C:\Program Files\vdpi\bin\vdpi.exe" --service --quiet"#),
            ),
            EngineMode::Tun
        );
        assert_eq!(
            default_engine_for_windows_service_binary_path(
                false,
                Some(r#""C:\Program Files\vdpi\bin\vdpi.exe" --service --tun"#),
            ),
            EngineMode::Tun
        );

        // Post-mutation Windows WinINET/env refresh and unelevated pause/uninstall cleanup rules.
        assert_eq!(
            windows_post_mutation_actions(false, true, true, false),
            (false, false)
        );
        assert_eq!(
            windows_post_mutation_actions(true, true, false, false),
            (false, true)
        );
        assert_eq!(
            windows_post_mutation_actions(true, true, true, false),
            (true, true)
        );
        assert_eq!(
            windows_post_mutation_actions(true, true, true, true),
            (false, true)
        );
        assert_eq!(
            windows_post_mutation_actions(true, false, false, false),
            (false, false)
        );
        assert_eq!(
            windows_post_mutation_actions(true, false, true, false),
            (true, true)
        );
    }

    #[tokio::test]
    async fn check_for_updates_caches_for_30s_allows_force_and_does_not_cache_errors() {
        let cache = tokio::sync::Mutex::new(None);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let t0 = Instant::now();

        let sample_payload = |latest: &str| UpdateCheckPayloadDto {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            latest_version: latest.to_string(),
            has_update: true,
            release_url: REPO_RELEASES_URL.to_string(),
            release_notes: vec![],
            self_update_supported: true,
            self_update_reason: None,
            asset_name: Some("vdpi-desktop-windows-x86_64-portable.zip".to_string()),
        };

        // First call populates cache.
        let r1 = check_for_updates_cached_with(&cache, false, t0, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(sample_payload("v0.7.0"))
        })
        .await
        .expect("first update check succeeds");
        assert_eq!(r1.latest_version, "v0.7.0");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Call within 30s TTL returns cached payload without hitting network.
        let r2 =
            check_for_updates_cached_with(&cache, false, t0 + Duration::from_secs(29), || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(sample_payload("v0.8.0"))
            })
            .await
            .expect("cached update check succeeds");
        assert_eq!(r2.latest_version, "v0.7.0");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Explicit `force = true` bypasses cache and updates it.
        let r3 =
            check_for_updates_cached_with(&cache, true, t0 + Duration::from_secs(5), || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(sample_payload("v0.8.0"))
            })
            .await
            .expect("forced update check succeeds");
        assert_eq!(r3.latest_version, "v0.8.0");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Expired TTL (>= 30s) fetches fresh result; errors are never cached.
        let t_exp = t0 + Duration::from_secs(5) + UPDATE_CHECK_CACHE_TTL;
        let err = check_for_updates_cached_with(&cache, false, t_exp, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Err("network timeout".to_string())
        })
        .await
        .expect_err("network error must propagate");
        assert_eq!(err, "network timeout");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Subsequent call after error retries immediately.
        let r4 = check_for_updates_cached_with(
            &cache,
            false,
            t_exp + Duration::from_secs(1),
            || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(sample_payload("v0.9.0"))
            },
        )
        .await
        .expect("retry after error succeeds");
        assert_eq!(r4.latest_version, "v0.9.0");
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn internal_network_reset_cli_arg_parsing_is_strict() {
        assert!(parse_internal_network_reset_args(Vec::<&str>::new()).is_none());
        assert!(parse_internal_network_reset_args(["--minimized"]).is_none());
        assert!(
            parse_internal_network_reset_args(["--other", "--internal-reset-network"]).is_none()
        );

        assert_eq!(
            parse_internal_network_reset_args(["--internal-reset-network"]),
            Some(Ok(None))
        );
        assert_eq!(
            parse_internal_network_reset_args([
                "--internal-reset-network",
                "--result-file",
                "C:/Users/Alice/AppData/Local/vdpi/.vdpi-netreset-1.json",
            ]),
            Some(Ok(Some(PathBuf::from(
                "C:/Users/Alice/AppData/Local/vdpi/.vdpi-netreset-1.json"
            ))))
        );

        assert!(matches!(
            parse_internal_network_reset_args(["--internal-reset-network", "--result-file"]),
            Some(Err(_))
        ));
        assert!(matches!(
            parse_internal_network_reset_args(["--internal-reset-network", "--result-file", ""]),
            Some(Err(_))
        ));
        assert!(matches!(
            parse_internal_network_reset_args(["--internal-reset-network", "--unexpected"]),
            Some(Err(_))
        ));
    }

    #[test]
    fn internal_network_reset_result_file_validation_and_write_enforcement() {
        let dir = TempDirGuard::new("netreset-write");
        let other_dir = TempDirGuard::new("netreset-other");

        let valid_file = dir.path().join(".vdpi-netreset-1.0.abcd.json");
        fs::write(&valid_file, b"").expect("create empty placeholder");

        write_internal_network_reset_result_file_in(
            &valid_file,
            dir.path(),
            b"{\"ok\":true}",
            false,
        )
        .expect("writing to valid 0-byte placeholder succeeds");
        assert_eq!(
            fs::read_to_string(&valid_file).expect("read written json"),
            "{\"ok\":true}"
        );

        // Non-empty file must be refused on subsequent write.
        assert!(
            write_internal_network_reset_result_file_in(&valid_file, dir.path(), b"{}", false)
                .is_err()
        );

        // Missing file must be refused (never created).
        let missing = dir.path().join(".vdpi-netreset-missing.json");
        assert!(
            write_internal_network_reset_result_file_in(&missing, dir.path(), b"{}", false)
                .is_err()
        );
        assert!(!missing.exists());

        // Unexpected filename or extension must be refused.
        let wrong_name = dir.path().join("config.toml");
        fs::write(&wrong_name, b"").expect("create config.toml");
        assert!(
            write_internal_network_reset_result_file_in(&wrong_name, dir.path(), b"{}", false)
                .is_err()
        );

        // File outside expected user config dir must be refused.
        let outside = other_dir.path().join(".vdpi-netreset-2.0.abcd.json");
        fs::write(&outside, b"").expect("create outside placeholder");
        assert!(
            write_internal_network_reset_result_file_in(&outside, dir.path(), b"{}", false)
                .is_err()
        );

        // Parent traversal and UNC paths must be refused.
        let traversal = dir.path().join("..").join(".vdpi-netreset-3.0.abcd.json");
        assert!(
            write_internal_network_reset_result_file_in(&traversal, dir.path(), b"{}", false)
                .is_err()
        );
        assert!(write_internal_network_reset_result_file_in(
            Path::new(r"\\server\share\.vdpi-netreset-4.0.abcd.json"),
            dir.path(),
            b"{}",
            true
        )
        .is_err());

        // Windows over-the-shoulder UAC path matcher accepts only local user vdpi dirs.
        assert!(is_windows_other_user_vdpi_config_dir(Path::new(
            r"C:\Users\Alice\AppData\Local\vdpi"
        )));
        assert!(is_windows_other_user_vdpi_config_dir(Path::new(
            r"C:\Users\Alice\.vdpi"
        )));
        assert!(!is_windows_other_user_vdpi_config_dir(Path::new(
            r"C:\Windows\System32"
        )));
        assert!(!is_windows_other_user_vdpi_config_dir(Path::new(
            r"\\server\share\Users\Alice\AppData\Local\vdpi"
        )));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.path().join(".vdpi-netreset-target.json");
            let link = dir.path().join(".vdpi-netreset-link.json");
            fs::write(&target, b"").expect("create target");
            symlink(&target, &link).expect("create symlink");
            assert!(
                write_internal_network_reset_result_file_in(&link, dir.path(), b"{}", false)
                    .is_err()
            );
        }
    }

    #[test]
    fn reset_network_settings_formatting_and_outcome_mapping() {
        let full_ok = format_network_reset_outcome(false, false, false);
        assert!(full_ok.ok);
        assert_eq!(full_ok.message, "Network settings reset to defaults.");
        assert_eq!(full_ok.needs_restart, Some(false));
        assert_eq!(full_ok.cancelled, None);

        let partial_ok = format_network_reset_outcome(false, true, false);
        assert!(partial_ok.ok);
        assert_eq!(
            partial_ok.message,
            "User network settings reset to defaults (Administrator/root items skipped)."
        );

        let forced_partial = format_network_reset_outcome(false, false, true);
        assert!(forced_partial.ok);
        assert_eq!(
            forced_partial.message,
            "User network settings reset to defaults (Administrator/root items skipped)."
        );

        let full_fail = format_network_reset_outcome(true, false, false);
        assert!(!full_fail.ok);
        assert_eq!(full_fail.message, "Failed to reset network settings.");

        let partial_fail = format_network_reset_outcome(true, true, false);
        assert!(!partial_fail.ok);
        assert_eq!(
            partial_fail.message,
            "Failed to reset some user network settings (Administrator/root items skipped)."
        );

        let cancelled = reset_network_settings_with(
            || SelfResetOutcome::Cancelled,
            || unreachable!("cancelled reset must not run UserOnly fallback"),
        );
        assert!(!cancelled.ok);
        assert_eq!(cancelled.cancelled, Some(true));
        assert_eq!(cancelled.message, "Network reset was cancelled.");

        let errored = reset_network_settings_with(
            || {
                SelfResetOutcome::Err(
                    "reset failed talking to https://secret.example/token".to_string(),
                )
            },
            || unreachable!("hard error must not run UserOnly fallback"),
        );
        assert!(!errored.ok);
        assert_eq!(errored.cancelled, None);
        assert!(!errored.message.contains("token"));
    }

    #[test]
    fn packet_mode_helpers_preflight_and_install_flags_work() {
        assert_eq!(
            engine_mode_from_dto(EngineModeDto::Packet),
            EngineMode::Packet
        );
        assert_eq!(engine_display_name(EngineMode::Packet), "Packet");
        assert_eq!(engine_cli_arg(EngineMode::Packet), "packet");
        assert_eq!(engine_install_flag(EngineMode::Packet), "--packet");
        assert!(engine_requires_elevation(EngineMode::Packet));
        assert!(engine_requires_elevation(EngineMode::Tun));
        assert!(!engine_requires_elevation(EngineMode::Proxy));
        assert!(install_needs_elevation_for_os(
            "linux",
            EngineMode::Packet,
            false,
            false
        ));
        assert!(upgrade_needs_elevation_for_os(
            "linux",
            EngineMode::Packet,
            false,
            false
        ));

        assert_eq!(
            default_engine_for_windows_service_binary_path(
                true,
                Some(r#""C:\Program Files\vdpi\bin\vdpi.exe" --service --packet --quiet"#),
            ),
            EngineMode::Packet
        );

        let unsupported = vdpi_packet::PacketDriverStatus {
            supported: false,
            backend: "unsupported".to_string(),
            requires_driver_download: false,
            installed: false,
            verified: false,
            driver_active: false,
            anticheat_warning: false,
            version: "2.2.2-A".to_string(),
            install_dir: None,
            message: Some("Not supported on macOS".to_string()),
        };
        let err_unsup = evaluate_packet_driver_preflight(&unsupported).unwrap_err();
        assert_eq!(err_unsup.0, ActionErrorCodeDto::PacketUnsupported);

        let missing = vdpi_packet::PacketDriverStatus {
            supported: true,
            backend: "windivert".to_string(),
            requires_driver_download: true,
            installed: false,
            verified: false,
            driver_active: false,
            anticheat_warning: true,
            version: "2.2.2-A".to_string(),
            install_dir: None,
            message: None,
        };
        let err_missing = evaluate_packet_driver_preflight(&missing).unwrap_err();
        assert_eq!(err_missing.0, ActionErrorCodeDto::PacketDriverMissing);

        let invalid = vdpi_packet::PacketDriverStatus {
            installed: true,
            verified: false,
            ..missing.clone()
        };
        let err_invalid = evaluate_packet_driver_preflight(&invalid).unwrap_err();
        assert_eq!(err_invalid.0, ActionErrorCodeDto::PacketDriverInvalid);

        let ready = vdpi_packet::PacketDriverStatus {
            installed: true,
            verified: true,
            ..missing
        };
        assert!(evaluate_packet_driver_preflight(&ready).is_ok());

        let install_res =
            install_background_service_with(EngineMode::Packet, true, None, |args, elevated| {
                assert_eq!(args, &["install", "--packet", "--ack-packet-disclaimer"]);
                assert!(elevated);
                SidecarOutcome::Ok(String::new())
            });
        assert!(install_res.ok);
        assert!(install_res.message.contains("Packet"));
    }

    #[test]
    fn save_lan_share_persists_user_config_and_delegates_when_service_installed() {
        let dir = TempDirGuard::new("save-lan-share");
        let cfg_path = dir.config_path();

        let res = save_lan_share_with(
            LanShareUpdateDto { enabled: true },
            &cfg_path,
            None,
            false,
            EngineMode::Tun,
            || ServiceState::NotInstalled,
            |_, _, _| unreachable!("service not installed"),
        );
        assert!(res.ok, "unexpected error: {}", res.message);
        let (_, reloaded) = load_file_config(Some(&cfg_path), false).expect("reload config");
        assert_eq!(reloaded.lan_share, Some(true));

        let applied = Cell::new(false);
        let res_svc = save_lan_share_with(
            LanShareUpdateDto { enabled: false },
            &cfg_path,
            None,
            true,
            EngineMode::Tun,
            || ServiceState::Running,
            |cfg, elevate, restart| {
                applied.set(true);
                assert_eq!(cfg.lan_share, Some(false));
                assert!(elevate);
                assert!(restart);
                SidecarOutcome::Ok(String::new())
            },
        );
        assert!(applied.get());
        assert!(res_svc.ok);
        assert!(res_svc.message.contains("restarted"));
    }
}
