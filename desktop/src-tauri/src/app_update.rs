use std::ffi::OsStr;
use std::fs;
use std::io;
#[cfg(any(target_os = "macos", target_os = "linux", test))]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use tauri::{AppHandle, Emitter, Manager};
use tracing::{debug, info, warn};
#[cfg(target_os = "windows")]
use vdpi::update::strip_windows_verbatim_prefix;
use vdpi::update::{
    check_latest_release_for_asset, download_and_verify_release_asset, VersionRelation,
};
use vdpi_core::dns::redact_urls_in_text;

use crate::models::{AppUpdateProgressDto, AppUpdateStageDto};
use crate::{tray, APP_UPDATE_PROGRESS_EVENT};

pub const WINDOWS_DESKTOP_ASSET: &str = "vdpi-desktop-windows-x86_64-portable.zip";
#[cfg(target_os = "windows")]
const WINDOWS_SETUP_ASSET: &str = "vdpi-desktop-windows-x86_64-setup.exe";
#[cfg(target_os = "windows")]
const WINDOWS_SETUP_UNINSTALL_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\vdpi Desktop";
#[cfg(target_os = "windows")]
const WINDOWS_SETUP_STAGE_PREFIX: &str = "vdpi-setup-update-";
pub const MACOS_DESKTOP_ASSET: &str = "vdpi-desktop-macos-universal.dmg";
pub const LINUX_APPIMAGE_ASSET: &str = "vdpi-desktop-linux-x86_64.AppImage";
pub const LINUX_DEB_ASSET: &str = "vdpi-desktop-linux-x86_64.deb";
pub const LINUX_FLATPAK_ASSET: &str = "vdpi-desktop-linux-x86_64.flatpak";
pub const FLATPAK_APP_ID: &str = "io.github.vuln_inc.vdpi";

const MAX_DESKTOP_ASSET_BYTES: u64 = 256 * 1024 * 1024;
const WAIT_PID_TIMEOUT: Duration = Duration::from_secs(15);
const WAIT_PID_SETTLE_DELAY: Duration = Duration::from_millis(100);
const PROGRESS_EMIT_MIN_INTERVAL: Duration = Duration::from_millis(120);
#[cfg(any(target_os = "windows", test))]
const MAX_ZIP_SEARCH_DEPTH: usize = 3;
#[cfg(any(target_os = "windows", test))]
const WINDOWS_RENAME_RETRY_DELAYS_MS: &[u64] = &[25, 50, 100, 200, 300, 500];
#[cfg(any(target_os = "macos", test))]
const MACOS_UPDATE_ELEVATION_PROMPT: &str =
    "vdpi Desktop needs administrator privileges to install the update.";
#[cfg(target_os = "linux")]
const LINUX_APPIMAGE_REMOVED_ENV_VARS: &[&str] = &[
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LD_AUDIT",
    "APPDIR",
    "APPIMAGE",
    "ARGV0",
    "OWD",
    "GTK_PATH",
    "GIO_EXTRA_MODULES",
    "GIO_MODULE_DIR",
    "GDK_PIXBUF_MODULE_FILE",
    "GDK_PIXBUF_MODULEDIR",
    "GSETTINGS_SCHEMA_DIR",
    "GTK_IM_MODULE_FILE",
];

/// Concrete installation layout detected for the running Desktop GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopInstallKind {
    #[cfg(target_os = "windows")]
    WindowsSetup {
        exe_dir: PathBuf,
    },
    WindowsPortable {
        exe_path: PathBuf,
        exe_dir: PathBuf,
    },
    MacOsAppBundle {
        app_bundle: PathBuf,
        parent_dir: PathBuf,
    },
    LinuxAppImage {
        appimage_path: PathBuf,
    },
    LinuxDeb {
        exe_path: PathBuf,
    },
    LinuxFlatpak {
        flatpak_id: String,
    },
}

/// Result of inspecting whether the currently running Desktop GUI supports
/// SHA-256-verified in-place self-updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfUpdateSupport {
    Supported {
        kind: DesktopInstallKind,
        asset_name: &'static str,
    },
    Unsupported {
        reason: String,
    },
}

/// Outcome returned by [`perform_app_self_update`] to the Tauri command layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppUpdateOutcome {
    /// Verified Windows Setup was started; the application must exit before it can install.
    #[cfg(target_os = "windows")]
    WindowsSetupStarted { latest_version: String },
    /// Update was verified, installed, and the replacement process was spawned.
    InstalledAndRelaunched { latest_version: String },
    /// Running version is already equal to or newer than the latest release.
    AlreadyUpToDate { current_version: String },
    /// User cancelled an OS elevation prompt (macOS authorization or Linux Polkit).
    Cancelled(String),
    /// Self-update could not complete; includes a user-facing redacted error message.
    Failed(String),
}

enum PlatformInstallError {
    #[allow(dead_code)]
    Cancelled(String),
    Failed(String),
}

/// Parses `--wait-pid <pid>` or `--wait-pid=<pid>` from process arguments,
/// ignoring invalid values, `0`, or the current process ID.
pub fn parse_wait_pid_from_args<I, S>(args: I, current_pid: u32) -> Option<u32>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let Some(raw) = arg.as_ref().to_str() else {
            continue;
        };
        let pid_str = if raw == "--wait-pid" {
            iter.next()
                .and_then(|v| v.as_ref().to_str().map(str::to_owned))?
        } else if let Some(rest) = raw.strip_prefix("--wait-pid=") {
            rest.to_owned()
        } else {
            continue;
        };

        let trimmed = pid_str.trim();
        if let Ok(pid) = trimmed.parse::<u32>() {
            if pid > 0 && pid != current_pid {
                return Some(pid);
            }
        }
        return None;
    }
    None
}

/// Called at the very top of `main()` before `vdpi_desktop_lib::run()` (and
/// therefore before `tauri-plugin-single-instance` acquires the OS instance
/// lock). Waits for any previous `--wait-pid` instance to exit and sweeps stale
/// backup binaries/bundles left behind by a prior in-place update.
pub fn handle_startup_wait_pid_and_cleanup() {
    let current_pid = std::process::id();
    let wait_pid = parse_wait_pid_from_args(std::env::args_os().skip(1), current_pid);
    if let Some(wait_pid) = wait_pid {
        wait_for_pid_exit(wait_pid, WAIT_PID_TIMEOUT);
    }
    cleanup_stale_old_app_artifacts(wait_pid);
    #[cfg(target_os = "windows")]
    cleanup_stale_windows_setup_downloads();
}

#[cfg(target_os = "windows")]
fn wait_for_pid_exit(pid: u32, timeout: Duration) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    if pid == 0 || pid == std::process::id() {
        return;
    }

    struct ProcessHandleGuard(HANDLE);
    impl Drop for ProcessHandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` is an owned Win32 process handle returned by `OpenProcess`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    // SAFETY: `OpenProcess` with `PROCESS_SYNCHRONIZE` safely opens a wait-only handle.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle == 0 {
        return;
    }
    let guard = ProcessHandleGuard(handle);
    let wait_ms = timeout.as_millis().min(60_000) as u32;
    // SAFETY: `guard.0` is a valid Win32 process handle and `wait_ms` is finite.
    let res = unsafe { WaitForSingleObject(guard.0, wait_ms) };
    drop(guard);
    if res == WAIT_OBJECT_0 {
        std::thread::sleep(WAIT_PID_SETTLE_DELAY);
    }
}

#[cfg(unix)]
fn wait_for_pid_exit(pid: u32, timeout: Duration) {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return;
    };
    if pid_i32 <= 0 || pid == std::process::id() {
        return;
    }

    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: `kill(pid, 0)` checks process liveness without sending a signal.
        let rc = unsafe { libc::kill(pid_i32, 0) };
        if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            std::thread::sleep(WAIT_PID_SETTLE_DELAY);
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(not(any(target_os = "windows", unix)))]
fn wait_for_pid_exit(_pid: u32, _timeout: Duration) {}

#[cfg(any(target_os = "windows", test))]
fn is_stale_windows_desktop_old_file(name: &str, previous_pid: u32) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(id) = lower
        .strip_prefix("vdpi-desktop.old.")
        .and_then(|s| s.strip_suffix(".exe"))
    else {
        return false;
    };
    let mut parts = id.split('-');
    parts.next().and_then(|pid| pid.parse::<u32>().ok()) == Some(previous_pid)
        && parts.next().is_some_and(|n| n.parse::<u128>().is_ok())
        && parts.next().is_some_and(|n| n.parse::<u32>().is_ok())
        && parts.next().is_none()
}

#[cfg(any(target_os = "macos", test))]
fn is_stale_macos_old_bundle_name(name: &str) -> bool {
    name.starts_with(".vdpi-desktop-old-") && name.ends_with(".app")
}

#[cfg(any(target_os = "linux", test))]
fn is_stale_linux_appimage_temp_file(name: &str) -> bool {
    name.starts_with(".vdpi-desktop.update.") && name.ends_with(".tmp")
}

/// Best-effort cleanup of stale backup binaries/bundles left by a previous
/// in-place desktop update.
fn cleanup_stale_old_app_artifacts(_previous_pid: Option<u32>) {
    #[cfg(target_os = "windows")]
    {
        // Plain startup must not delete backups left for recovery after a failed swap.
        let Some(previous_pid) = _previous_pid else {
            return;
        };
        let Ok(exe_raw) = std::env::current_exe() else {
            return;
        };
        let exe = fs::canonicalize(&exe_raw)
            .map(|p| strip_windows_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_windows_verbatim_prefix(&exe_raw));
        let Some(dir) = exe.parent() else {
            return;
        };
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if is_stale_windows_desktop_old_file(name_str, previous_pid) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let Ok(exe_raw) = std::env::current_exe() else {
            return;
        };
        let exe = fs::canonicalize(&exe_raw).unwrap_or(exe_raw);
        let Some(app_bundle) = detect_macos_app_bundle_from_exe(&exe) else {
            return;
        };
        let Some(parent) = app_bundle.parent() else {
            return;
        };
        let Ok(entries) = fs::read_dir(parent) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if is_stale_macos_old_bundle_name(name_str) {
                let path = entry.path();
                if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
                    let _ = fs::remove_dir_all(path);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let Some(appimage_raw) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) else {
            return;
        };
        let appimage_path = PathBuf::from(appimage_raw);
        let Some(parent) = appimage_path.parent() else {
            return;
        };
        let Ok(entries) = fs::read_dir(parent) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if is_stale_linux_appimage_temp_file(name_str) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Computes an integer percentage (0..=100) from downloaded and total byte counts.
pub fn compute_progress_percent(downloaded: u64, total: Option<u64>) -> Option<u8> {
    let total = total.filter(|&t| t > 0)?;
    let pct = ((u128::from(downloaded).saturating_mul(100)) / u128::from(total)).min(100);
    Some(pct as u8)
}

#[cfg(any(target_os = "macos", test))]
fn detect_macos_app_bundle_from_exe(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name()? != OsStr::new("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()? != OsStr::new("Contents") {
        return None;
    }
    let bundle = contents_dir.parent()?;
    let bundle_name = bundle.file_name()?.to_str()?;
    if bundle_name.ends_with(".app") && bundle_name.len() > 4 {
        Some(bundle.to_path_buf())
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn is_path_on_readonly_mount(path: &Path) -> Option<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is a valid out-pointer.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc == 0 {
        Some((stat.f_flags & (libc::MNT_RDONLY as u32)) != 0)
    } else {
        None
    }
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_readonly_dmg_path_with(path: &Path, readonly_mount: Option<bool>) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    if raw.contains("/AppTranslocation/") {
        return true;
    }
    if let Some(is_ro) = readonly_mount {
        return is_ro;
    }
    raw.starts_with("/Volumes/")
}

#[cfg(any(target_os = "linux", test))]
fn detect_linux_install_kind_with(
    arch: &str,
    flatpak_id: Option<&OsStr>,
    appimage_env: Option<&OsStr>,
    current_exe: Option<&Path>,
    dpkg_exists: bool,
) -> SelfUpdateSupport {
    if arch != "x86_64" {
        return SelfUpdateSupport::Unsupported {
            reason: format!(
                "Automatic desktop updates are currently available for Linux x86_64 only (detected {arch})."
            ),
        };
    }

    if let Some(raw_id) = flatpak_id.and_then(OsStr::to_str) {
        let trimmed = raw_id.trim();
        if !trimmed.is_empty() {
            return SelfUpdateSupport::Supported {
                kind: DesktopInstallKind::LinuxFlatpak {
                    flatpak_id: trimmed.to_string(),
                },
                asset_name: LINUX_FLATPAK_ASSET,
            };
        }
    }

    if let Some(raw_appimage) = appimage_env.filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(raw_appimage);
        if candidate.has_root()
            && !candidate
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            && candidate.parent().is_some()
        {
            return SelfUpdateSupport::Supported {
                kind: DesktopInstallKind::LinuxAppImage {
                    appimage_path: candidate,
                },
                asset_name: LINUX_APPIMAGE_ASSET,
            };
        }
    }

    if dpkg_exists {
        if let Some(exe) = current_exe {
            let under_usr_bin = exe.starts_with("/usr/bin")
                || (exe.starts_with("/bin") && Path::new("/usr/bin/vdpi-desktop").is_file());
            if under_usr_bin {
                return SelfUpdateSupport::Supported {
                    kind: DesktopInstallKind::LinuxDeb {
                        exe_path: exe.to_path_buf(),
                    },
                    asset_name: LINUX_DEB_ASSET,
                };
            }
        }
    }

    SelfUpdateSupport::Unsupported {
        reason: "Automatic desktop updates are supported for AppImage, .deb, and Flatpak packages on Linux x64."
            .to_string(),
    }
}

#[cfg(target_os = "windows")]
fn detect_windows_install_kind_with(
    exe_path: &Path,
    install_location: Option<&str>,
) -> SelfUpdateSupport {
    let Some(exe_dir) = exe_path.parent().map(Path::to_path_buf) else {
        return SelfUpdateSupport::Unsupported {
            reason: "Could not determine the vdpi Desktop installation directory.".to_string(),
        };
    };
    let registered_here = install_location.is_some_and(|value| {
        let dir = Path::new(value.trim_matches('"'));
        // NSIS stores a quoted path. Compare it against the running directory
        // without following any paths read from HKCU. The local uninstaller
        // below also covers installations reached through directory aliases.
        dir.components().count() == exe_dir.components().count()
            && dir
                .components()
                .zip(exe_dir.components())
                .all(|(registered, running)| {
                    registered
                        .as_os_str()
                        .eq_ignore_ascii_case(running.as_os_str())
                })
    });
    let has_uninstaller = !matches!(
        fs::symlink_metadata(exe_dir.join("uninstall.exe")),
        Err(err) if err.kind() == io::ErrorKind::NotFound
    );
    if registered_here {
        return SelfUpdateSupport::Supported {
            kind: DesktopInstallKind::WindowsSetup { exe_dir },
            asset_name: WINDOWS_SETUP_ASSET,
        };
    }
    if has_uninstaller {
        return SelfUpdateSupport::Unsupported {
            reason: "Windows Setup registration does not match this copy. Run Windows Setup to repair the installation before updating in the app.".to_string(),
        };
    }
    SelfUpdateSupport::Supported {
        kind: DesktopInstallKind::WindowsPortable {
            exe_path: exe_path.to_path_buf(),
            exe_dir,
        },
        asset_name: WINDOWS_DESKTOP_ASSET,
    }
}

/// Detects whether the currently running Desktop GUI supports in-place
/// SHA-256-verified self-updates and resolves its target release asset.
pub fn detect_self_update_support() -> SelfUpdateSupport {
    #[cfg(target_os = "windows")]
    {
        if cfg!(feature = "windows-portable-admin") {
            return SelfUpdateSupport::Unsupported {
                reason: "Update this administrator-only portable build manually. Standard releases do not include its administrator manifest.".to_string(),
            };
        }
        if std::env::consts::ARCH != "x86_64" {
            return SelfUpdateSupport::Unsupported {
                reason: format!(
                    "Automatic desktop updates are currently available for Windows x64 only (detected {}).",
                    std::env::consts::ARCH
                ),
            };
        }
        let Ok(exe_raw) = std::env::current_exe() else {
            return SelfUpdateSupport::Unsupported {
                reason: "Could not determine the current vdpi Desktop executable path.".to_string(),
            };
        };
        let exe_path = fs::canonicalize(&exe_raw)
            .map(|p| strip_windows_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_windows_verbatim_prefix(&exe_raw));
        let install_location = vdpi::platform::windows::query_reg_sz_native(
            WINDOWS_SETUP_UNINSTALL_KEY,
            "InstallLocation",
        );
        let support = detect_windows_install_kind_with(&exe_path, install_location.as_deref());
        if matches!(
            support,
            SelfUpdateSupport::Supported {
                kind: DesktopInstallKind::WindowsSetup { .. },
                ..
            }
        ) && vdpi::platform::windows_service::is_elevated()
        {
            return SelfUpdateSupport::Unsupported {
                reason: "Open vdpi Desktop normally, without administrator privileges, to update this per-user installation.".to_string(),
            };
        }
        support
    }

    #[cfg(target_os = "macos")]
    {
        if !matches!(std::env::consts::ARCH, "aarch64" | "x86_64") {
            return SelfUpdateSupport::Unsupported {
                reason: format!(
                    "Automatic desktop updates are not available for macOS {}.",
                    std::env::consts::ARCH
                ),
            };
        }
        let Ok(exe_raw) = std::env::current_exe() else {
            return SelfUpdateSupport::Unsupported {
                reason: "Could not determine the current vdpi Desktop executable path.".to_string(),
            };
        };
        let exe = fs::canonicalize(&exe_raw).unwrap_or(exe_raw);
        let readonly_mount = is_path_on_readonly_mount(&exe);
        if is_macos_readonly_dmg_path_with(&exe, readonly_mount) {
            return SelfUpdateSupport::Unsupported {
                reason: "Move vdpi Desktop.app into your Applications folder before updating."
                    .to_string(),
            };
        }
        let Some(app_bundle) = detect_macos_app_bundle_from_exe(&exe) else {
            return SelfUpdateSupport::Unsupported {
                reason: "Automatic updates require running vdpi Desktop from its .app bundle."
                    .to_string(),
            };
        };
        let Some(parent_dir) = app_bundle.parent().map(Path::to_path_buf) else {
            return SelfUpdateSupport::Unsupported {
                reason: "Could not determine the parent directory of vdpi Desktop.app.".to_string(),
            };
        };
        if is_macos_readonly_dmg_path_with(&parent_dir, is_path_on_readonly_mount(&parent_dir)) {
            return SelfUpdateSupport::Unsupported {
                reason: "Move vdpi Desktop.app into your Applications folder before updating."
                    .to_string(),
            };
        }
        SelfUpdateSupport::Supported {
            kind: DesktopInstallKind::MacOsAppBundle {
                app_bundle,
                parent_dir,
            },
            asset_name: MACOS_DESKTOP_ASSET,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let flatpak_id = std::env::var_os("FLATPAK_ID");
        let appimage_env = std::env::var_os("APPIMAGE");
        let current_exe = std::env::current_exe()
            .ok()
            .map(|p| fs::canonicalize(&p).unwrap_or(p));
        let dpkg_exists = Path::new("/usr/bin/dpkg").is_file();
        detect_linux_install_kind_with(
            std::env::consts::ARCH,
            flatpak_id.as_deref(),
            appimage_env.as_deref(),
            current_exe.as_deref(),
            dpkg_exists,
        )
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        SelfUpdateSupport::Unsupported {
            reason: format!(
                "Automatic desktop updates are not supported on {}.",
                std::env::consts::OS
            ),
        }
    }
}

/// Computes `(self_update_supported, self_update_reason, asset_name)` for
/// `UpdateCheckPayloadDto` given platform detection and release asset presence.
pub fn resolve_self_update_metadata(
    support: &SelfUpdateSupport,
    has_update: bool,
    asset_url: Option<&str>,
    sums_url: Option<&str>,
) -> (bool, Option<String>, Option<String>) {
    match support {
        SelfUpdateSupport::Unsupported { reason } => (false, Some(reason.clone()), None),
        SelfUpdateSupport::Supported { asset_name, .. } => {
            if has_update && (asset_url.is_none() || sums_url.is_none()) {
                let reason = if asset_url.is_none() {
                    format!(
                        "Release does not include package '{asset_name}'. Download from the release page instead."
                    )
                } else {
                    "Release is missing SHA256SUMS.txt. Automatic update is disabled for safety."
                        .to_string()
                };
                return (false, Some(reason), Some((*asset_name).to_string()));
            }
            (true, None, Some((*asset_name).to_string()))
        }
    }
}

struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn new_in(base: &Path, unix_mode: u32) -> Result<Self> {
        Self::new_with_prefix(base, unix_mode, "vdpi-desktop-update-")
    }

    #[cfg_attr(not(unix), allow(unused_variables))]
    fn new_with_prefix(base: &Path, unix_mode: u32, prefix: &str) -> Result<Self> {
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());

        for attempt in 0u32..32 {
            let candidate = base.join(format!("{prefix}{pid}-{nanos}-{attempt}"));
            #[cfg(unix)]
            let create_res = {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                fs::DirBuilder::new()
                    .mode(unix_mode)
                    .create(&candidate)
                    .and_then(|()| {
                        if let Err(err) =
                            fs::set_permissions(&candidate, fs::Permissions::from_mode(unix_mode))
                        {
                            let _ = fs::remove_dir(&candidate);
                            return Err(err);
                        }
                        Ok(())
                    })
            };
            #[cfg(not(unix))]
            let create_res = fs::create_dir(&candidate);

            match create_res {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to create staging directory {}", candidate.display())
                    });
                }
            }
        }

        bail!(
            "failed to allocate unique staging directory under {}",
            base.display()
        )
    }

    fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(target_os = "windows")]
    fn keep(mut self) {
        self.path.clear();
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn create_staging_dir_for_kind(kind: &DesktopInstallKind) -> Result<StagingDir> {
    match kind {
        #[cfg(target_os = "windows")]
        DesktopInstallKind::WindowsSetup { .. } => {
            let base = fs::canonicalize(std::env::temp_dir())?;
            StagingDir::new_with_prefix(&base, 0o700, WINDOWS_SETUP_STAGE_PREFIX)
        }
        DesktopInstallKind::LinuxDeb { .. } => {
            let base = if Path::new("/tmp").is_dir() {
                PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            };
            StagingDir::new_in(&base, 0o755)
        }
        DesktopInstallKind::LinuxFlatpak { flatpak_id } => {
            // Flatpak's `/tmp` is private to the sandbox; stage in the host-visible
            // per-app cache directory so `flatpak-spawn --host flatpak install` can read it.
            let base = std::env::var_os("XDG_CACHE_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .filter(|v| !v.is_empty())
                        .map(|home| {
                            PathBuf::from(home)
                                .join(".var")
                                .join("app")
                                .join(flatpak_id)
                                .join("cache")
                        })
                })
                .filter(|dir| fs::create_dir_all(dir).is_ok())
                .unwrap_or_else(std::env::temp_dir);
            StagingDir::new_in(&base, 0o700)
        }
        _ => StagingDir::new_in(&std::env::temp_dir(), 0o700),
    }
}

#[cfg(target_os = "windows")]
fn cleanup_stale_windows_setup_downloads() {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    if vdpi::platform::windows_service::is_elevated() {
        return;
    }
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(suffix) = name
            .to_str()
            .and_then(|s| s.strip_prefix(WINDOWS_SETUP_STAGE_PREFIX))
        else {
            continue;
        };
        let mut parts = suffix.split('-');
        if parts.next().and_then(|s| s.parse::<u32>().ok()).is_none()
            || parts.next().and_then(|s| s.parse::<u128>().ok()).is_none()
            || parts.next().and_then(|s| s.parse::<u32>().ok()).is_none()
            || parts.next().is_some()
        {
            continue;
        }
        let dir = entry.path();
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if !meta.is_dir()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || meta
                .modified()
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_none_or(|age| age < Duration::from_secs(24 * 60 * 60))
        {
            continue;
        }
        let _ = fs::remove_file(dir.join(WINDOWS_SETUP_ASSET));
        let _ = fs::remove_dir(dir);
    }
}

#[cfg(target_os = "windows")]
fn windows_setup_update_target(dir: &Path) -> Result<String> {
    use std::path::{Component, Prefix};

    let text = dir
        .to_str()
        .ok_or_else(|| anyhow!("Invalid Windows Setup install path."))?;
    if !dir.is_absolute()
        || !matches!(dir.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || text.chars().any(|c| c.is_control() || c == '"' || c == '/')
    {
        bail!("Invalid Windows Setup install path.");
    }
    Ok(format!("/D={text}"))
}

#[cfg(target_os = "windows")]
fn windows_setup_update_command(
    asset: &Path,
    dir: &Path,
    pid: u32,
) -> Result<std::process::Command> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(strip_windows_verbatim_prefix(asset));
    // NSIS requires an unquoted /D value as the final argument, including spaces.
    cmd.args(["/P", "/UPDATE", "/R"])
        .arg(format!("/VDPIPARENT={pid}"))
        .raw_arg(windows_setup_update_target(dir)?)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

#[cfg(target_os = "windows")]
fn launch_windows_setup_update(
    staging: StagingDir,
    asset_path: &Path,
    sums_text: &str,
    exe_dir: &Path,
) -> Result<()> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    };

    if vdpi::platform::windows_service::is_elevated() {
        bail!("Restart vdpi Desktop without administrator privileges to run Windows Setup.");
    }
    let stage_path = strip_windows_verbatim_prefix(staging.path());
    crate::actions::verify_no_symlinks_in_path(&stage_path, false).map_err(anyhow::Error::msg)?;
    crate::actions::verify_no_symlinks_in_path(exe_dir, false).map_err(anyhow::Error::msg)?;
    let guarded = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(asset_path)?;
    let metadata = guarded.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() == 0
        || metadata.len() > MAX_DESKTOP_ASSET_BYTES
    {
        bail!("Windows Setup download is not a regular installer file.");
    }
    // Keep the guard open across the digest check and process creation.
    vdpi::update::verify_archive_sha256(asset_path, sums_text, WINDOWS_SETUP_ASSET)?;
    windows_setup_update_command(asset_path, exe_dir, std::process::id())?
        .spawn()
        .context("Failed to start verified Windows Setup")?;
    // Setup still needs its own image. A later startup sweeps this one fixed file.
    staging.keep();
    Ok(())
}

fn emit_progress(
    app: &AppHandle,
    stage: AppUpdateStageDto,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
    message: impl Into<String>,
) {
    if stage != AppUpdateStageDto::Downloading {
        let level = if stage == AppUpdateStageDto::Failed {
            "warn"
        } else {
            "info"
        };
        crate::console::record(
            level,
            "updater",
            format!("phase={stage:?} bytes={downloaded_bytes} total={total_bytes:?}"),
        );
    }
    let payload = AppUpdateProgressDto {
        stage,
        downloaded_bytes,
        total_bytes,
        percent: compute_progress_percent(downloaded_bytes, total_bytes),
        message: message.into(),
    };
    if let Err(err) = app.emit_to(tray::MAIN_WINDOW_LABEL, APP_UPDATE_PROGRESS_EVENT, &payload) {
        debug!(error = %err, "failed to emit vdpi://app-update-progress event");
    }
}

#[cfg(any(target_os = "windows", test))]
fn validate_archive_entry(entry: &str) -> Result<()> {
    if entry.is_empty() {
        bail!("archive contains an empty entry path");
    }
    if entry.chars().any(char::is_control) {
        bail!("archive entry contains control characters: {entry:?}");
    }
    if entry.starts_with('/') || entry.starts_with('\\') {
        bail!("archive entry has absolute path: {entry}");
    }
    if entry.contains(':') {
        bail!("archive entry contains forbidden colon: {entry}");
    }
    if entry.contains("..") {
        bail!("archive entry contains parent directory traversal: {entry}");
    }
    if entry.contains(['*', '?', '[', ']']) {
        bail!("archive entry contains forbidden glob metacharacter: {entry}");
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsDesktopZipMembers {
    desktop_exe: String,
    cli_exe: Option<String>,
    wintun_dll: Option<String>,
    wintun_license: Option<String>,
}

#[cfg(any(target_os = "windows", test))]
impl WindowsDesktopZipMembers {
    fn all_members(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(4);
        out.push(self.desktop_exe.as_str());
        if let Some(ref cli) = self.cli_exe {
            out.push(cli.as_str());
        }
        if let Some(ref wintun) = self.wintun_dll {
            out.push(wintun.as_str());
        }
        if let Some(ref lic) = self.wintun_license {
            out.push(lic.as_str());
        }
        out
    }
}

#[cfg(any(target_os = "windows", test))]
fn same_windows_parent(a: &[&str], b: &[&str]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(lhs, rhs)| lhs.eq_ignore_ascii_case(rhs))
}

#[cfg(any(target_os = "windows", test))]
fn select_windows_desktop_zip_members(listing: &str) -> Result<WindowsDesktopZipMembers> {
    let mut desktop_exe: Option<(&str, Vec<&str>)> = None;
    let mut cli_exe: Option<(&str, Vec<&str>)> = None;
    let mut wintun_dll: Option<(&str, Vec<&str>)> = None;
    let mut wintun_license: Option<(&str, Vec<&str>)> = None;

    for raw_line in listing.lines() {
        let entry = raw_line.trim_end_matches('\r');
        if entry.is_empty() {
            continue;
        }
        validate_archive_entry(entry)?;

        if entry.ends_with('/') || entry.ends_with('\\') {
            continue;
        }

        let segments: Vec<&str> = entry
            .split(['/', '\\'])
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect();
        let Some((&last, parent)) = segments.split_last() else {
            continue;
        };

        let slot = if last.eq_ignore_ascii_case("vdpi-desktop.exe") {
            Some(("vdpi-desktop.exe", &mut desktop_exe))
        } else if last.eq_ignore_ascii_case("vdpi.exe") {
            Some(("vdpi.exe", &mut cli_exe))
        } else if last.eq_ignore_ascii_case("wintun.dll") {
            Some(("wintun.dll", &mut wintun_dll))
        } else if last.eq_ignore_ascii_case("WINTUN-LICENSE.txt") {
            Some(("WINTUN-LICENSE.txt", &mut wintun_license))
        } else {
            None
        };

        if let Some((label, target_slot)) = slot {
            if segments.len() > MAX_ZIP_SEARCH_DEPTH + 1 {
                bail!("archive entry '{entry}' exceeds maximum nesting depth");
            }
            if let Some((prev, _)) = target_slot {
                bail!("archive contains multiple '{label}' entries ('{prev}' and '{entry}')");
            }
            *target_slot = Some((entry, parent.to_vec()));
        }
    }

    let (desktop_entry, desktop_parent) =
        desktop_exe.ok_or_else(|| anyhow!("release zip does not contain 'vdpi-desktop.exe'"))?;

    let check_companion = |slot: Option<(&str, Vec<&str>)>| -> Result<Option<String>> {
        match slot {
            None => Ok(None),
            Some((entry, parent)) => {
                if !same_windows_parent(&desktop_parent, &parent) {
                    bail!(
                        "archive companion entry '{entry}' is not in the same directory as '{desktop_entry}'"
                    );
                }
                Ok(Some(entry.to_string()))
            }
        }
    };

    Ok(WindowsDesktopZipMembers {
        desktop_exe: desktop_entry.to_string(),
        cli_exe: check_companion(cli_exe)?,
        wintun_dll: check_companion(wintun_dll)?,
        wintun_license: check_companion(wintun_license)?,
    })
}

#[cfg(any(target_os = "windows", test))]
fn is_transient_windows_rename_error(err: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    const ERROR_USER_MAPPED_FILE: i32 = 1224;

    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(
            err.raw_os_error(),
            Some(
                ERROR_ACCESS_DENIED
                    | ERROR_SHARING_VIOLATION
                    | ERROR_LOCK_VIOLATION
                    | ERROR_USER_MAPPED_FILE
            )
        )
}

#[cfg(any(target_os = "windows", test))]
fn retry_windows_rename_with<F, S>(mut op: F, mut sleep_fn: S) -> io::Result<()>
where
    F: FnMut() -> io::Result<()>,
    S: FnMut(Duration),
{
    let mut attempt = 0usize;
    loop {
        match op() {
            Ok(()) => return Ok(()),
            Err(err)
                if is_transient_windows_rename_error(&err)
                    && attempt < WINDOWS_RENAME_RETRY_DELAYS_MS.len() =>
            {
                sleep_fn(Duration::from_millis(
                    WINDOWS_RENAME_RETRY_DELAYS_MS[attempt],
                ));
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(target_os = "windows")]
fn rename_windows_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    retry_windows_rename_with(|| fs::rename(from, to), std::thread::sleep)
}

#[cfg(target_os = "windows")]
fn stage_windows_file_unique(
    src: &Path,
    dir: &Path,
    prefix: &str,
    suffix: &str,
) -> Result<PathBuf> {
    let mut src_file = fs::File::open(src)
        .with_context(|| format!("failed to open extracted file {}", src.display()))?;

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    let mut created: Option<(PathBuf, fs::File)> = None;
    for attempt in 0u32..32 {
        let candidate = dir.join(format!("{prefix}.{pid}-{nanos}-{attempt}{suffix}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to create staged file {}", candidate.display())
                });
            }
        }
    }

    let (staged_path, mut dst_file) = created.ok_or_else(|| {
        anyhow!(
            "failed to allocate unique staged file ({prefix}.*{suffix}) under {}",
            dir.display()
        )
    })?;

    let copy_sync_res = (|| -> Result<()> {
        io::copy(&mut src_file, &mut dst_file)
            .with_context(|| format!("failed to stage file to {}", staged_path.display()))?;
        dst_file
            .sync_all()
            .with_context(|| format!("failed to sync staged file {}", staged_path.display()))?;
        Ok(())
    })();

    drop(dst_file);
    if let Err(err) = copy_sync_res {
        let _ = fs::remove_file(staged_path);
        return Err(err);
    }

    Ok(staged_path)
}

#[cfg(target_os = "windows")]
fn unique_windows_backup_path(dir: &Path, prefix: &str, suffix: &str) -> Result<PathBuf> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    for attempt in 0u32..32 {
        let candidate = dir.join(format!("{prefix}.{pid}-{nanos}-{attempt}{suffix}"));
        match fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to inspect backup path candidate {}",
                        candidate.display()
                    )
                });
            }
        }
    }

    bail!(
        "failed to allocate unique backup path ({prefix}.*{suffix}) under {}",
        dir.display()
    )
}

#[cfg(target_os = "windows")]
fn verify_extracted_windows_regular_file(
    extract_dir: &Path,
    canonical_root: &Path,
    member: &str,
    require_non_empty: bool,
) -> Result<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let path = extract_dir.join(member);
    let meta = fs::symlink_metadata(&path).with_context(|| {
        format!(
            "extracted member '{member}' not found at {}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        bail!(
            "refusing symlink or reparse point inside extracted archive: {}",
            path.display()
        );
    }
    if !meta.is_file() {
        bail!(
            "extracted member '{member}' is not a regular file: {}",
            path.display()
        );
    }
    if require_non_empty && meta.len() == 0 {
        bail!("extracted file '{member}' is empty");
    }
    let canonical = fs::canonicalize(&path)
        .with_context(|| format!("failed to canonicalize extracted file {}", path.display()))?;
    if !canonical.starts_with(canonical_root) {
        bail!(
            "archive path traversal detected: {} escapes {}",
            canonical.display(),
            canonical_root.display()
        );
    }
    Ok(strip_windows_verbatim_prefix(&canonical))
}

#[cfg(target_os = "windows")]
struct SwappedWindowsFile {
    target: PathBuf,
    backup: Option<PathBuf>,
    is_running_desktop_exe: bool,
}

#[cfg(target_os = "windows")]
fn rollback_swapped_windows_files(swapped: &[SwappedWindowsFile]) -> Result<()> {
    let mut failures = Vec::new();
    for item in swapped.iter().rev() {
        let result = if let Some(ref backup) = item.backup {
            // Rename replaces a regular file in one operation. If the rename fails,
            // neither the current copy nor any remaining backup should be deleted.
            rename_windows_with_retry(backup, &item.target)
        } else {
            fs::remove_file(&item.target).or_else(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(err)
                }
            })
        };
        if let Err(err) = result {
            failures.push(match &item.backup {
                Some(backup) => {
                    format!("{} from {}: {err}", item.target.display(), backup.display())
                }
                None => format!("{}: {err}", item.target.display()),
            });
        }
    }
    if !failures.is_empty() {
        bail!("rollback incomplete: {}", failures.join("; "));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn windows_swap_error(error: anyhow::Error, swapped: &[SwappedWindowsFile]) -> anyhow::Error {
    match rollback_swapped_windows_files(swapped) {
        Ok(()) => error,
        Err(rollback_err) => anyhow!("{error:#}; {rollback_err}"),
    }
}

#[cfg(target_os = "windows")]
struct WindowsSwapPlan {
    staged_new: PathBuf,
    target: PathBuf,
    backup_prefix: &'static str,
    backup_suffix: &'static str,
    is_running_desktop_exe: bool,
}

#[cfg(target_os = "windows")]
fn commit_windows_desktop_swap(
    plans: Vec<WindowsSwapPlan>,
    exe_dir: &Path,
) -> Result<Vec<SwappedWindowsFile>> {
    let mut swapped: Vec<SwappedWindowsFile> = Vec::with_capacity(plans.len());
    let mut plans_iter = plans.into_iter();

    while let Some(plan) = plans_iter.next() {
        let target_exists = match fs::symlink_metadata(&plan.target) {
            Ok(_) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => {
                let _ = fs::remove_file(&plan.staged_new);
                for rem in plans_iter {
                    let _ = fs::remove_file(rem.staged_new);
                }
                let error = anyhow!("failed to inspect {}: {err}", plan.target.display());
                return Err(windows_swap_error(error, &swapped));
            }
        };

        let backup = if target_exists {
            let backup_path =
                match unique_windows_backup_path(exe_dir, plan.backup_prefix, plan.backup_suffix) {
                    Ok(path) => path,
                    Err(err) => {
                        let _ = fs::remove_file(&plan.staged_new);
                        for rem in plans_iter {
                            let _ = fs::remove_file(rem.staged_new);
                        }
                        return Err(windows_swap_error(err, &swapped));
                    }
                };
            if let Err(err) = rename_windows_with_retry(&plan.target, &backup_path) {
                let _ = fs::remove_file(&plan.staged_new);
                for rem in plans_iter {
                    let _ = fs::remove_file(rem.staged_new);
                }
                let error = anyhow!(
                    "failed to move {} to {}: {err}",
                    plan.target.display(),
                    backup_path.display()
                );
                return Err(windows_swap_error(error, &swapped));
            }
            Some(backup_path)
        } else {
            None
        };

        if let Err(err) = rename_windows_with_retry(&plan.staged_new, &plan.target) {
            let error = anyhow!("failed to place updated {}: {err}", plan.target.display());
            if backup.is_some() {
                swapped.push(SwappedWindowsFile {
                    target: plan.target,
                    backup,
                    is_running_desktop_exe: plan.is_running_desktop_exe,
                });
            }
            let _ = fs::remove_file(&plan.staged_new);
            for rem in plans_iter {
                let _ = fs::remove_file(rem.staged_new);
            }
            return Err(windows_swap_error(error, &swapped));
        }

        swapped.push(SwappedWindowsFile {
            target: plan.target,
            backup,
            is_running_desktop_exe: plan.is_running_desktop_exe,
        });
    }

    Ok(swapped)
}

#[cfg(target_os = "windows")]
fn verify_portable_wintun(path: &Path, sums_text: &str) -> Result<()> {
    // A release may deliberately change the Wintun pin. Verify against the
    // new release's DLL row; the replacement engine checks its own pin at load.
    vdpi::update::verify_archive_sha256(path, sums_text, "wintun.dll")
}

#[cfg(target_os = "windows")]
fn install_windows_portable_update(
    zip_path: &Path,
    staging_dir: &Path,
    sums_text: &str,
    exe_path: &Path,
    exe_dir: &Path,
    app: &AppHandle,
) -> std::result::Result<(), PlatformInstallError> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    emit_progress(
        app,
        AppUpdateStageDto::Extracting,
        0,
        None,
        "Extracting verified Windows package...",
    );

    let tar_exe = vdpi::update::windows_system_tar_exe()
        .map_err(|err| PlatformInstallError::Failed(redact_urls_in_text(&err.to_string())))?;
    if !tar_exe.is_file() {
        return Err(PlatformInstallError::Failed(format!(
            "Windows system tar.exe not found at {}.",
            tar_exe.display()
        )));
    }

    let list_output = Command::new(&tar_exe)
        .arg("-tf")
        .arg(zip_path)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|err| {
            PlatformInstallError::Failed(format!("Failed to inspect release zip: {err}"))
        })?;
    if !list_output.status.success() {
        return Err(PlatformInstallError::Failed(format!(
            "Failed to inspect release zip (exit {:?}): {}",
            list_output.status.code(),
            String::from_utf8_lossy(&list_output.stderr).trim()
        )));
    }

    let listing = std::str::from_utf8(&list_output.stdout).map_err(|_| {
        PlatformInstallError::Failed("Release zip listing contains invalid UTF-8.".to_string())
    })?;
    let members = select_windows_desktop_zip_members(listing)
        .map_err(|err| PlatformInstallError::Failed(err.to_string()))?;

    let extract_dir = staging_dir.join("extract");
    fs::create_dir(&extract_dir).map_err(|err| {
        PlatformInstallError::Failed(format!("Failed to create extraction folder: {err}"))
    })?;

    let extract_output = Command::new(tar_exe)
        .arg("-xf")
        .arg(zip_path)
        .arg("-C")
        .arg(&extract_dir)
        .arg("--")
        .args(members.all_members())
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|err| {
            PlatformInstallError::Failed(format!("Failed to extract release zip: {err}"))
        })?;
    if !extract_output.status.success() {
        return Err(PlatformInstallError::Failed(format!(
            "Release zip extraction failed (exit {:?}): {}",
            extract_output.status.code(),
            String::from_utf8_lossy(&extract_output.stderr).trim()
        )));
    }

    let canonical_root = fs::canonicalize(&extract_dir).map_err(|err| {
        PlatformInstallError::Failed(format!("Failed to verify extraction folder: {err}"))
    })?;

    let extracted_desktop = verify_extracted_windows_regular_file(
        &extract_dir,
        &canonical_root,
        &members.desktop_exe,
        true,
    )
    .map_err(|err| PlatformInstallError::Failed(err.to_string()))?;
    let extracted_cli = match members.cli_exe.as_deref() {
        Some(member) => Some(
            verify_extracted_windows_regular_file(&extract_dir, &canonical_root, member, true)
                .map_err(|err| PlatformInstallError::Failed(err.to_string()))?,
        ),
        None => None,
    };
    let extracted_wintun = match members.wintun_dll.as_deref() {
        Some(member) => {
            let path =
                verify_extracted_windows_regular_file(&extract_dir, &canonical_root, member, true)
                    .map_err(|err| PlatformInstallError::Failed(err.to_string()))?;
            verify_portable_wintun(&path, sums_text)
                .map_err(|err| PlatformInstallError::Failed(err.to_string()))?;
            Some(path)
        }
        None => None,
    };
    let extracted_license = match members.wintun_license.as_deref() {
        Some(member) => Some(
            verify_extracted_windows_regular_file(&extract_dir, &canonical_root, member, false)
                .map_err(|err| PlatformInstallError::Failed(err.to_string()))?,
        ),
        None => None,
    };

    emit_progress(
        app,
        AppUpdateStageDto::Installing,
        0,
        None,
        "Installing updated vdpi Desktop binaries...",
    );

    let mut plans: Vec<WindowsSwapPlan> = Vec::with_capacity(4);
    let stage_result: Result<()> = (|| {
        if let Some(ref src_wintun) = extracted_wintun {
            let staged = stage_windows_file_unique(src_wintun, exe_dir, "wintun.new", ".dll")?;
            plans.push(WindowsSwapPlan {
                staged_new: staged,
                target: exe_dir.join("wintun.dll"),
                backup_prefix: "wintun.old",
                backup_suffix: ".dll",
                is_running_desktop_exe: false,
            });
        }
        if let Some(ref src_cli) = extracted_cli {
            let staged = stage_windows_file_unique(src_cli, exe_dir, "vdpi.new", ".exe")?;
            plans.push(WindowsSwapPlan {
                staged_new: staged,
                target: exe_dir.join("vdpi.exe"),
                backup_prefix: "vdpi.old",
                backup_suffix: ".exe",
                is_running_desktop_exe: false,
            });
        }
        if let Some(ref src_license) = extracted_license {
            let staged =
                stage_windows_file_unique(src_license, exe_dir, "WINTUN-LICENSE.new", ".txt")?;
            plans.push(WindowsSwapPlan {
                staged_new: staged,
                target: exe_dir.join("WINTUN-LICENSE.txt"),
                backup_prefix: "WINTUN-LICENSE.old",
                backup_suffix: ".txt",
                is_running_desktop_exe: false,
            });
        }
        let staged_desktop =
            stage_windows_file_unique(&extracted_desktop, exe_dir, "vdpi-desktop.new", ".exe")?;
        plans.push(WindowsSwapPlan {
            staged_new: staged_desktop,
            target: exe_path.to_path_buf(),
            backup_prefix: "vdpi-desktop.old",
            backup_suffix: ".exe",
            is_running_desktop_exe: true,
        });
        Ok(())
    })();

    if let Err(err) = stage_result {
        for plan in plans {
            let _ = fs::remove_file(plan.staged_new);
        }
        return Err(PlatformInstallError::Failed(redact_urls_in_text(&format!(
            "Failed to stage updated files in {}: {err}",
            exe_dir.display()
        ))));
    }

    let swapped = commit_windows_desktop_swap(plans, exe_dir)
        .map_err(|err| PlatformInstallError::Failed(redact_urls_in_text(&err.to_string())))?;

    emit_progress(
        app,
        AppUpdateStageDto::Restarting,
        0,
        None,
        "Restarting vdpi Desktop...",
    );

    let pid_arg = std::process::id().to_string();
    if let Err(err) = Command::new(exe_path)
        .arg("--wait-pid")
        .arg(pid_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let message = match rollback_swapped_windows_files(&swapped) {
            Ok(()) => format!(
                "Updated binaries were rolled back because relaunching vdpi Desktop failed: {err}"
            ),
            Err(rollback_err) => format!("Relaunching vdpi Desktop failed: {err}; {rollback_err}"),
        };
        return Err(PlatformInstallError::Failed(message));
    }

    // Best-effort cleanup of non-running companion backups; the running desktop
    // backup (`vdpi-desktop.old.*.exe`) will be swept by the relaunched instance.
    for item in swapped {
        if !item.is_running_desktop_exe {
            if let Some(backup) = item.backup {
                let _ = fs::remove_file(backup);
            }
        }
    }

    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn shell_escape_posix_single_quote(input: &str) -> Result<String> {
    if input.contains('\0') {
        bail!("shell argument cannot contain NUL bytes");
    }
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

#[cfg(any(target_os = "macos", test))]
fn escape_applescript_string(input: &str) -> Result<String> {
    if input.contains('\0') {
        bail!("AppleScript string cannot contain NUL bytes");
    }
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    Ok(out)
}

#[cfg(any(target_os = "macos", test))]
fn validate_macos_script_path(path: &Path) -> Result<String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("refusing path with parent traversal: {}", path.display());
    }
    let raw = path
        .to_str()
        .ok_or_else(|| anyhow!("path is not valid UTF-8: {}", path.display()))?;
    shell_escape_posix_single_quote(raw)
}

#[cfg(any(target_os = "macos", test))]
fn build_macos_elevated_swap_script(
    staged_in_tmp: &Path,
    staged_sibling: &Path,
    app_bundle: &Path,
    backup_sibling: &Path,
) -> Result<String> {
    let q_src = validate_macos_script_path(staged_in_tmp)?;
    let q_new = validate_macos_script_path(staged_sibling)?;
    let q_dst = validate_macos_script_path(app_bundle)?;
    let q_old = validate_macos_script_path(backup_sibling)?;

    let shell_cmd = format!(
        "if ! /usr/bin/ditto {q_src} {q_new}; then /bin/rm -rf {q_new} 2>/dev/null || true; exit 1; fi; \
/usr/bin/xattr -dr com.apple.quarantine {q_new} 2>/dev/null || true; \
if ! /bin/mv {q_dst} {q_old}; then /bin/rm -rf {q_new} 2>/dev/null || true; exit 1; fi; \
if ! /bin/mv {q_new} {q_dst}; then /bin/mv {q_old} {q_dst} 2>/dev/null || true; /bin/rm -rf {q_new} 2>/dev/null || true; exit 1; fi; \
/bin/rm -rf {q_old} 2>/dev/null || true"
    );
    let escaped_cmd = escape_applescript_string(&shell_cmd)?;
    Ok(format!(
        "do shell script \"{escaped_cmd}\" with prompt \"{MACOS_UPDATE_ELEVATION_PROMPT}\" with administrator privileges"
    ))
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_osascript_cancelled(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    stderr.contains("(-128)") || lower.contains("user canceled") || lower.contains("user cancelled")
}

#[cfg(target_os = "macos")]
struct DmgMountGuard {
    mountpoint: PathBuf,
}

#[cfg(target_os = "macos")]
impl Drop for DmgMountGuard {
    fn drop(&mut self) {
        use std::process::{Command, Stdio};
        let _ = Command::new("/usr/bin/hdiutil")
            .arg("detach")
            .arg(&self.mountpoint)
            .arg("-force")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(target_os = "macos")]
fn find_macos_app_in_mount(mount_dir: &Path) -> Result<PathBuf> {
    let preferred = mount_dir.join("vdpi Desktop.app");
    if fs::symlink_metadata(&preferred)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
        && preferred.join("Contents/MacOS/vdpi-desktop").is_file()
    {
        return Ok(preferred);
    }

    for entry in fs::read_dir(mount_dir)
        .with_context(|| format!("failed to inspect mounted DMG {}", mount_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let is_app = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with(".app"));
        if is_app && path.join("Contents/MacOS/vdpi-desktop").is_file() {
            return Ok(path);
        }
    }

    bail!("vdpi Desktop.app was not found inside the mounted DMG")
}

#[cfg(target_os = "macos")]
fn is_macos_dir_writable(dir: &Path, uid_token: &str) -> bool {
    let probe = dir.join(format!(".vdpi-write-probe-{uid_token}"));
    match fs::create_dir(&probe) {
        Ok(()) => {
            let _ = fs::remove_dir(probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "macos")]
fn install_macos_dmg_update(
    dmg_path: &Path,
    staging_dir: &Path,
    app_bundle: &Path,
    parent_dir: &Path,
    app: &AppHandle,
) -> std::result::Result<(), PlatformInstallError> {
    use std::process::{Command, Stdio};

    emit_progress(
        app,
        AppUpdateStageDto::Extracting,
        0,
        None,
        "Mounting verified macOS disk image...",
    );

    let mount_dir = staging_dir.join("dmg-mount");
    fs::create_dir(&mount_dir).map_err(|err| {
        PlatformInstallError::Failed(format!("Failed to create DMG mount point: {err}"))
    })?;

    let attach_out = Command::new("/usr/bin/hdiutil")
        .arg("attach")
        .arg(dmg_path)
        .args(["-nobrowse", "-readonly", "-mountpoint"])
        .arg(&mount_dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            PlatformInstallError::Failed(format!("Failed to run /usr/bin/hdiutil: {err}"))
        })?;
    if !attach_out.status.success() {
        return Err(PlatformInstallError::Failed(format!(
            "Failed to mount DMG (exit {:?}): {}",
            attach_out.status.code(),
            String::from_utf8_lossy(&attach_out.stderr).trim()
        )));
    }
    let mount_guard = DmgMountGuard {
        mountpoint: mount_dir,
    };

    let src_app = find_macos_app_in_mount(&mount_guard.mountpoint)
        .map_err(|err| PlatformInstallError::Failed(err.to_string()))?;

    let staged_in_tmp = staging_dir.join("vdpi Desktop.app");
    let ditto_tmp = Command::new("/usr/bin/ditto")
        .arg(src_app)
        .arg(&staged_in_tmp)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            PlatformInstallError::Failed(format!("Failed to run /usr/bin/ditto: {err}"))
        })?;
    if !ditto_tmp.status.success() {
        return Err(PlatformInstallError::Failed(format!(
            "Failed to copy app bundle from DMG (exit {:?}): {}",
            ditto_tmp.status.code(),
            String::from_utf8_lossy(&ditto_tmp.stderr).trim()
        )));
    }

    // Best-effort strip quarantine attribute before installing.
    let _ = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(&staged_in_tmp)
        .stdin(Stdio::null())
        .output();

    if !staged_in_tmp.join("Contents/MacOS/vdpi-desktop").is_file() {
        return Err(PlatformInstallError::Failed(
            "Extracted macOS bundle is missing vdpi-desktop executable.".to_string(),
        ));
    }

    // Detach DMG before swapping the live bundle.
    drop(mount_guard);

    emit_progress(
        app,
        AppUpdateStageDto::Installing,
        0,
        None,
        "Installing updated vdpi Desktop.app...",
    );

    let uid_token = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let staged_sibling = parent_dir.join(format!(".vdpi-desktop-new-{uid_token}.app"));
    let backup_sibling = parent_dir.join(format!(".vdpi-desktop-old-{uid_token}.app"));

    if is_macos_dir_writable(parent_dir, &uid_token) {
        let ditto_sibling = Command::new("/usr/bin/ditto")
            .arg(staged_in_tmp)
            .arg(&staged_sibling)
            .stdin(Stdio::null())
            .output()
            .map_err(|err| {
                PlatformInstallError::Failed(format!("Failed to stage updated app bundle: {err}"))
            })?;
        if !ditto_sibling.status.success() {
            let _ = fs::remove_dir_all(staged_sibling);
            return Err(PlatformInstallError::Failed(format!(
                "Failed to stage updated app bundle (exit {:?}): {}",
                ditto_sibling.status.code(),
                String::from_utf8_lossy(&ditto_sibling.stderr).trim()
            )));
        }
        let _ = Command::new("/usr/bin/xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(&staged_sibling)
            .stdin(Stdio::null())
            .output();

        if let Err(err) = fs::rename(app_bundle, &backup_sibling) {
            let _ = fs::remove_dir_all(staged_sibling);
            return Err(PlatformInstallError::Failed(format!(
                "Failed to move existing app bundle aside: {err}"
            )));
        }
        if let Err(err) = fs::rename(&staged_sibling, app_bundle) {
            let _ = fs::rename(backup_sibling, app_bundle);
            let _ = fs::remove_dir_all(staged_sibling);
            return Err(PlatformInstallError::Failed(format!(
                "Failed to replace vdpi Desktop.app: {err}"
            )));
        }
        let _ = fs::remove_dir_all(backup_sibling);
    } else {
        let script = build_macos_elevated_swap_script(
            &staged_in_tmp,
            &staged_sibling,
            app_bundle,
            &backup_sibling,
        )
        .map_err(|err| PlatformInstallError::Failed(err.to_string()))?;

        let osa_out = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .output()
            .map_err(|err| {
                PlatformInstallError::Failed(format!("Failed to run /usr/bin/osascript: {err}"))
            })?;
        if !osa_out.status.success() {
            let stderr = String::from_utf8_lossy(&osa_out.stderr);
            if is_macos_osascript_cancelled(&stderr) {
                return Err(PlatformInstallError::Cancelled(
                    "Administrator authorization was cancelled.".to_string(),
                ));
            }
            return Err(PlatformInstallError::Failed(format!(
                "Failed to install updated app bundle: {}",
                redact_urls_in_text(stderr.trim())
            )));
        }
    }

    emit_progress(
        app,
        AppUpdateStageDto::Restarting,
        0,
        None,
        "Restarting vdpi Desktop...",
    );

    let pid_arg = std::process::id().to_string();
    let open_status = Command::new("/usr/bin/open")
        .arg("-n")
        .arg(app_bundle)
        .args(["--args", "--wait-pid", &pid_arg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| {
            PlatformInstallError::Failed(format!(
                "Updated vdpi Desktop.app, but failed to relaunch via /usr/bin/open: {err}"
            ))
        })?;
    if !open_status.success() {
        return Err(PlatformInstallError::Failed(format!(
            "Updated vdpi Desktop.app, but /usr/bin/open exited with {:?}.",
            open_status.code()
        )));
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn scrub_linux_appimage_env(cmd: &mut std::process::Command) {
    for var in LINUX_APPIMAGE_REMOVED_ENV_VARS {
        cmd.env_remove(var);
    }
}

#[cfg(target_os = "linux")]
fn stage_linux_appimage_sibling(src: &Path, dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut src_file = fs::File::open(src)
        .with_context(|| format!("failed to open downloaded AppImage {}", src.display()))?;

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    let mut created: Option<(PathBuf, fs::File)> = None;
    for attempt in 0u32..32 {
        let candidate = dir.join(format!(".vdpi-desktop.update.{pid}-{nanos}-{attempt}.tmp"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to create staged AppImage {}", candidate.display())
                });
            }
        }
    }

    let (staged_path, mut dst_file) = created.ok_or_else(|| {
        anyhow!(
            "failed to allocate unique staged AppImage under {}",
            dir.display()
        )
    })?;

    let copy_sync_res = (|| -> Result<()> {
        io::copy(&mut src_file, &mut dst_file).with_context(|| {
            format!("failed to write staged AppImage {}", staged_path.display())
        })?;
        dst_file
            .set_permissions(fs::Permissions::from_mode(0o755))
            .with_context(|| format!("failed to chmod 0755 {}", staged_path.display()))?;
        dst_file
            .sync_all()
            .with_context(|| format!("failed to sync staged AppImage {}", staged_path.display()))?;
        Ok(())
    })();

    drop(dst_file);
    if let Err(err) = copy_sync_res {
        let _ = fs::remove_file(staged_path);
        return Err(err);
    }

    Ok(staged_path)
}

#[cfg(target_os = "linux")]
fn install_linux_appimage_update(
    downloaded_path: &Path,
    appimage_path: &Path,
    app: &AppHandle,
) -> std::result::Result<(), PlatformInstallError> {
    use std::process::{Command, Stdio};

    emit_progress(
        app,
        AppUpdateStageDto::Installing,
        0,
        None,
        "Installing updated AppImage...",
    );

    let parent_dir = appimage_path.parent().ok_or_else(|| {
        PlatformInstallError::Failed("AppImage path has no parent directory.".to_string())
    })?;

    let staged_sibling = stage_linux_appimage_sibling(downloaded_path, parent_dir)
        .map_err(|err| PlatformInstallError::Failed(redact_urls_in_text(&err.to_string())))?;

    if let Err(err) = fs::rename(&staged_sibling, appimage_path) {
        let _ = fs::remove_file(staged_sibling);
        return Err(PlatformInstallError::Failed(format!(
            "Failed to replace AppImage at {}: {err}",
            appimage_path.display()
        )));
    }

    emit_progress(
        app,
        AppUpdateStageDto::Restarting,
        0,
        None,
        "Restarting vdpi Desktop...",
    );

    let pid_arg = std::process::id().to_string();
    let mut cmd = Command::new(appimage_path);
    scrub_linux_appimage_env(&mut cmd);
    cmd.arg("--wait-pid")
        .arg(pid_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    cmd.spawn().map_err(|err| {
        PlatformInstallError::Failed(format!(
            "Updated AppImage, but failed to relaunch {}: {err}",
            appimage_path.display()
        ))
    })?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn resolve_pkexec_bin() -> std::result::Result<&'static str, PlatformInstallError> {
    ["/usr/bin/pkexec", "/bin/pkexec"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| {
            PlatformInstallError::Failed(
                "Polkit (pkexec) was not found. Install the updated .deb package manually from the release page."
                    .to_string(),
            )
        })
}

#[cfg(target_os = "linux")]
fn install_linux_deb_update(
    deb_path: &Path,
    exe_path: &Path,
    app: &AppHandle,
) -> std::result::Result<(), PlatformInstallError> {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    emit_progress(
        app,
        AppUpdateStageDto::Installing,
        0,
        None,
        "Installing updated .deb package...",
    );

    // Ensure the `.deb` file is world-readable so `_apt` and `dpkg` can read it.
    fs::set_permissions(deb_path, fs::Permissions::from_mode(0o644)).map_err(|err| {
        PlatformInstallError::Failed(format!("Failed to set permissions on .deb package: {err}"))
    })?;

    let pkexec = resolve_pkexec_bin()?;
    let run_pkexec = |tool: &str, args: &[&str]| -> std::result::Result<(), PlatformInstallError> {
        let mut cmd = Command::new(pkexec);
        scrub_linux_appimage_env(&mut cmd);
        cmd.arg(tool).args(args).arg(deb_path).stdin(Stdio::null());
        let output = cmd.output().map_err(|err| {
            PlatformInstallError::Failed(format!("Failed to launch {pkexec} {tool}: {err}"))
        })?;
        if output.status.success() {
            return Ok(());
        }
        if matches!(output.status.code(), Some(126 | 127)) {
            return Err(PlatformInstallError::Cancelled(
                "Polkit authentication was cancelled.".to_string(),
            ));
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        Err(PlatformInstallError::Failed(format!(
            "Package installation via {tool} failed (exit {:?}): {}",
            output.status.code(),
            redact_urls_in_text(detail)
        )))
    };

    if Path::new("/usr/bin/apt-get").is_file() {
        match run_pkexec("/usr/bin/apt-get", &["install", "-y"]) {
            Ok(()) => {}
            Err(PlatformInstallError::Cancelled(msg)) => {
                return Err(PlatformInstallError::Cancelled(msg));
            }
            Err(apt_err) => {
                if Path::new("/usr/bin/dpkg").is_file() {
                    run_pkexec("/usr/bin/dpkg", &["-i"])?;
                } else {
                    return Err(apt_err);
                }
            }
        }
    } else {
        run_pkexec("/usr/bin/dpkg", &["-i"])?;
    }

    emit_progress(
        app,
        AppUpdateStageDto::Restarting,
        0,
        None,
        "Restarting vdpi Desktop...",
    );

    let relaunch_bin = if Path::new("/usr/bin/vdpi-desktop").is_file() {
        Path::new("/usr/bin/vdpi-desktop")
    } else {
        exe_path
    };
    let pid_arg = std::process::id().to_string();
    let mut cmd = Command::new(relaunch_bin);
    scrub_linux_appimage_env(&mut cmd);
    cmd.arg("--wait-pid")
        .arg(pid_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    cmd.spawn().map_err(|err| {
        PlatformInstallError::Failed(format!(
            "Installed updated .deb package, but failed to relaunch {}: {err}",
            relaunch_bin.display()
        ))
    })?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn install_linux_flatpak_update(
    bundle_path: &Path,
    app: &AppHandle,
) -> std::result::Result<(), PlatformInstallError> {
    use std::process::{Command, Stdio};

    emit_progress(
        app,
        AppUpdateStageDto::Installing,
        0,
        None,
        "Installing updated Flatpak bundle...",
    );

    let flatpak_spawn = if Path::new("/usr/bin/flatpak-spawn").is_file() {
        "/usr/bin/flatpak-spawn"
    } else {
        "flatpak-spawn"
    };

    let install_out = Command::new(flatpak_spawn)
        .args(["--host", "flatpak", "install", "--user", "-y"])
        .arg(bundle_path)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            PlatformInstallError::Failed(format!("Failed to run flatpak-spawn: {err}"))
        })?;
    if !install_out.status.success() {
        let stderr = String::from_utf8_lossy(&install_out.stderr);
        let stdout = String::from_utf8_lossy(&install_out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(PlatformInstallError::Failed(format!(
            "Flatpak update failed (exit {:?}): {}",
            install_out.status.code(),
            redact_urls_in_text(detail)
        )));
    }

    emit_progress(
        app,
        AppUpdateStageDto::Restarting,
        0,
        None,
        "Restarting vdpi Desktop...",
    );

    let pid_arg = std::process::id().to_string();
    Command::new(flatpak_spawn)
        .args([
            "--host",
            "flatpak",
            "run",
            FLATPAK_APP_ID,
            "--wait-pid",
            &pid_arg,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| {
            PlatformInstallError::Failed(format!(
                "Installed updated Flatpak bundle, but failed to relaunch {FLATPAK_APP_ID}: {err}"
            ))
        })?;

    Ok(())
}

/// Runs the full SHA-256-verified Desktop GUI self-update workflow:
/// check release -> download + stream progress -> verify SHA-256 -> stop any
/// active temporary session -> extract/install -> relaunch with `--wait-pid`.
pub async fn perform_app_self_update(app: &AppHandle) -> AppUpdateOutcome {
    emit_progress(
        app,
        AppUpdateStageDto::Checking,
        0,
        None,
        "Checking latest vdpi Desktop release...",
    );

    let (install_kind, asset_name) = match detect_self_update_support() {
        SelfUpdateSupport::Supported { kind, asset_name } => (kind, asset_name),
        SelfUpdateSupport::Unsupported { reason } => {
            emit_progress(app, AppUpdateStageDto::Failed, 0, None, &reason);
            return AppUpdateOutcome::Failed(reason);
        }
    };

    let check = match check_latest_release_for_asset(env!("CARGO_PKG_VERSION"), asset_name).await {
        Ok(res) => res,
        Err(err) => {
            let msg = redact_urls_in_text(&format!("Failed to check latest release: {err}"));
            emit_progress(app, AppUpdateStageDto::Failed, 0, None, &msg);
            return AppUpdateOutcome::Failed(msg);
        }
    };

    if check.relation != VersionRelation::Newer {
        return AppUpdateOutcome::AlreadyUpToDate {
            current_version: check.current_version,
        };
    }

    let Some(asset_url) = check.asset_url.as_deref() else {
        let msg = format!(
            "Release {} does not include package '{asset_name}'.",
            check.latest_version
        );
        emit_progress(app, AppUpdateStageDto::Failed, 0, None, &msg);
        return AppUpdateOutcome::Failed(msg);
    };
    let Some(sums_url) = check.sums_url.as_deref() else {
        let msg = format!(
            "Release {} is missing SHA256SUMS.txt; refusing unverified update.",
            check.latest_version
        );
        emit_progress(app, AppUpdateStageDto::Failed, 0, None, &msg);
        return AppUpdateOutcome::Failed(msg);
    };

    let staging = match create_staging_dir_for_kind(&install_kind) {
        Ok(dir) => dir,
        Err(err) => {
            let msg = redact_urls_in_text(&format!("Failed to prepare update folder: {err}"));
            emit_progress(app, AppUpdateStageDto::Failed, 0, None, &msg);
            return AppUpdateOutcome::Failed(msg);
        }
    };
    let asset_path = staging.path().join(asset_name);

    emit_progress(
        app,
        AppUpdateStageDto::Downloading,
        0,
        None,
        format!("Downloading {asset_name}..."),
    );

    let mut last_emit = Instant::now() - PROGRESS_EMIT_MIN_INTERVAL;
    let mut last_pct: Option<u8> = None;
    let mut switched_to_verifying = false;

    let sums_text = match download_and_verify_release_asset(
        asset_url,
        sums_url,
        asset_name,
        &asset_path,
        MAX_DESKTOP_ASSET_BYTES,
        |downloaded, total| {
            let now = Instant::now();
            let pct = compute_progress_percent(downloaded, total);
            let is_complete = total.is_some_and(|t| t > 0 && downloaded >= t);
            let should_emit = downloaded == 0
                || is_complete
                || pct != last_pct
                || now.saturating_duration_since(last_emit) >= PROGRESS_EMIT_MIN_INTERVAL;

            if should_emit {
                last_emit = now;
                last_pct = pct;
                emit_progress(
                    app,
                    AppUpdateStageDto::Downloading,
                    downloaded,
                    total,
                    format!("Downloading {asset_name}..."),
                );
            }
            if is_complete && !switched_to_verifying {
                switched_to_verifying = true;
                emit_progress(
                    app,
                    AppUpdateStageDto::Verifying,
                    downloaded,
                    total,
                    "Verifying SHA-256 checksum...",
                );
            }
        },
    )
    .await
    {
        Ok(sums) => sums,
        Err(err) => {
            let msg = redact_urls_in_text(&format!(
                "Update download or SHA-256 verification failed: {err}"
            ));
            emit_progress(app, AppUpdateStageDto::Failed, 0, None, &msg);
            return AppUpdateOutcome::Failed(msg);
        }
    };

    if !switched_to_verifying {
        emit_progress(
            app,
            AppUpdateStageDto::Verifying,
            0,
            None,
            "SHA-256 checksum verified.",
        );
    }

    // Stop any active GUI-managed temporary session before swapping files so
    // bundled `vdpi.exe` is unlocked on Windows and TUN/proxy state tears down cleanly.
    if let Some(state) = app.try_state::<crate::state::DesktopAppState>() {
        if state.temporary_session_active() {
            let app_for_stop = app.clone();
            let stopped = tokio::task::spawn_blocking(move || {
                let st = app_for_stop.state::<crate::state::DesktopAppState>();
                crate::actions::stop_temporary_session(&st)
            })
            .await;
            if !matches!(stopped, Ok(result) if result.ok) {
                let msg =
                    "Could not stop the temporary session. Stop it before updating vdpi Desktop.";
                emit_progress(app, AppUpdateStageDto::Failed, 0, None, msg);
                return AppUpdateOutcome::Failed(msg.to_string());
            }
        }
    }

    #[cfg(target_os = "windows")]
    if let DesktopInstallKind::WindowsSetup { exe_dir } = install_kind {
        emit_progress(
            app,
            AppUpdateStageDto::Installing,
            0,
            None,
            "Starting verified Windows Setup...",
        );
        let detail = match tokio::task::spawn_blocking(move || {
            launch_windows_setup_update(staging, &asset_path, &sums_text, &exe_dir)
        })
        .await
        {
            Ok(Ok(())) => {
                return AppUpdateOutcome::WindowsSetupStarted {
                    latest_version: check.latest_version,
                }
            }
            Ok(Err(err)) => format!("{err:#}"),
            Err(err) => err.to_string(),
        };
        let message = redact_urls_in_text(&format!("Could not start Windows Setup: {detail}"));
        emit_progress(app, AppUpdateStageDto::Failed, 0, None, &message);
        return AppUpdateOutcome::Failed(message);
    }

    let app_for_install = app.clone();
    let latest_version = check.latest_version.clone();
    let install_result = tokio::task::spawn_blocking(move || {
        let staging_guard = staging;
        let res = run_platform_install(
            &install_kind,
            &asset_path,
            staging_guard.path(),
            &sums_text,
            &app_for_install,
        );
        // Ensure `StagingDir` (and any macOS DMG mount) is cleaned up before returning.
        drop(staging_guard);
        res
    })
    .await;

    match install_result {
        Ok(Ok(())) => {
            info!(
                latest_version = %latest_version,
                "vdpi Desktop update installed; restart requested"
            );
            AppUpdateOutcome::InstalledAndRelaunched { latest_version }
        }
        Ok(Err(PlatformInstallError::Cancelled(msg))) => {
            emit_progress(app, AppUpdateStageDto::Failed, 0, None, &msg);
            AppUpdateOutcome::Cancelled(msg)
        }
        Ok(Err(PlatformInstallError::Failed(msg))) => {
            warn!(error = %msg, "vdpi Desktop self-update failed");
            emit_progress(app, AppUpdateStageDto::Failed, 0, None, &msg);
            AppUpdateOutcome::Failed(msg)
        }
        Err(err) => {
            let msg = format!("Desktop update worker failed: {err}");
            warn!(error = %msg, "vdpi Desktop self-update task panicked");
            emit_progress(app, AppUpdateStageDto::Failed, 0, None, &msg);
            AppUpdateOutcome::Failed(msg)
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn run_platform_install(
    kind: &DesktopInstallKind,
    asset_path: &Path,
    staging_dir: &Path,
    sums_text: &str,
    app: &AppHandle,
) -> std::result::Result<(), PlatformInstallError> {
    #[cfg(target_os = "windows")]
    match kind {
        DesktopInstallKind::WindowsPortable { exe_path, exe_dir } => {
            install_windows_portable_update(
                asset_path,
                staging_dir,
                sums_text,
                exe_path,
                exe_dir,
                app,
            )
        }
        _ => Err(PlatformInstallError::Failed(
            "Unsupported install target for Windows.".to_string(),
        )),
    }

    #[cfg(target_os = "macos")]
    match kind {
        DesktopInstallKind::MacOsAppBundle {
            app_bundle,
            parent_dir,
        } => {
            let _ = sums_text;
            install_macos_dmg_update(asset_path, staging_dir, app_bundle, parent_dir, app)
        }
        _ => Err(PlatformInstallError::Failed(
            "Unsupported install target for macOS.".to_string(),
        )),
    }

    #[cfg(target_os = "linux")]
    match kind {
        DesktopInstallKind::LinuxAppImage { appimage_path } => {
            let _ = (staging_dir, sums_text);
            install_linux_appimage_update(asset_path, appimage_path, app)
        }
        DesktopInstallKind::LinuxDeb { exe_path } => {
            let _ = (staging_dir, sums_text);
            install_linux_deb_update(asset_path, exe_path, app)
        }
        DesktopInstallKind::LinuxFlatpak { .. } => {
            let _ = (staging_dir, sums_text);
            install_linux_flatpak_update(asset_path, app)
        }
        _ => Err(PlatformInstallError::Failed(
            "Unsupported install target for Linux.".to_string(),
        )),
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn run_platform_install(
    _kind: &DesktopInstallKind,
    _asset_path: &Path,
    _staging_dir: &Path,
    _sums_text: &str,
    _app: &AppHandle,
) -> std::result::Result<(), PlatformInstallError> {
    Err(PlatformInstallError::Failed(format!(
        "Automatic desktop updates are not supported on {}.",
        std::env::consts::OS
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wait_pid_handles_separate_and_equals_forms_and_ignores_invalid() {
        assert_eq!(
            parse_wait_pid_from_args(["--wait-pid", "4321"], 1000),
            Some(4321)
        );
        assert_eq!(
            parse_wait_pid_from_args(["--wait-pid=9876"], 1000),
            Some(9876)
        );
        assert_eq!(
            parse_wait_pid_from_args(["--minimized", "--wait-pid", "42"], 1000),
            Some(42)
        );
        assert_eq!(parse_wait_pid_from_args(["--wait-pid", "1000"], 1000), None);
        assert_eq!(parse_wait_pid_from_args(["--wait-pid", "0"], 1000), None);
        assert_eq!(parse_wait_pid_from_args(["--wait-pid", "-5"], 1000), None);
        assert_eq!(parse_wait_pid_from_args(["--wait-pid", "abc"], 1000), None);
        assert_eq!(parse_wait_pid_from_args(["--wait-pid"], 1000), None);
        assert_eq!(parse_wait_pid_from_args(Vec::<&str>::new(), 1000), None);
    }

    #[test]
    fn compute_progress_percent_handles_bounds_and_unknown_total() {
        assert_eq!(compute_progress_percent(0, None), None);
        assert_eq!(compute_progress_percent(500, Some(0)), None);
        assert_eq!(compute_progress_percent(0, Some(1000)), Some(0));
        assert_eq!(compute_progress_percent(500, Some(1000)), Some(50));
        assert_eq!(compute_progress_percent(1000, Some(1000)), Some(100));
        assert_eq!(compute_progress_percent(2500, Some(1000)), Some(100));
    }

    #[test]
    fn windows_zip_member_selection_validates_flat_and_blocks_traversal_globs_and_dups() {
        let flat_listing = "vdpi-desktop.exe\r\nvdpi.exe\r\nwintun.dll\r\nWINTUN-LICENSE.txt\r\n";
        let selected =
            select_windows_desktop_zip_members(flat_listing).expect("valid flat desktop zip");
        assert_eq!(selected.desktop_exe, "vdpi-desktop.exe");
        assert_eq!(selected.cli_exe.as_deref(), Some("vdpi.exe"));
        assert_eq!(selected.wintun_dll.as_deref(), Some("wintun.dll"));
        assert_eq!(
            selected.wintun_license.as_deref(),
            Some("WINTUN-LICENSE.txt")
        );
        assert_eq!(selected.all_members().len(), 4);

        let nested = "pkg/vdpi-desktop.exe\npkg/vdpi.exe\n";
        let nested_sel =
            select_windows_desktop_zip_members(nested).expect("valid nested desktop zip");
        assert_eq!(nested_sel.desktop_exe, "pkg/vdpi-desktop.exe");
        assert_eq!(nested_sel.cli_exe.as_deref(), Some("pkg/vdpi.exe"));
        assert_eq!(nested_sel.wintun_dll, None);

        // Security rejections: path traversal, absolute paths, drive letters, globs, control chars,
        // duplicates, mismatched parent directories, and missing vdpi-desktop.exe.
        assert!(select_windows_desktop_zip_members("../evil.exe\nvdpi-desktop.exe\n").is_err());
        assert!(select_windows_desktop_zip_members("/vdpi-desktop.exe\n").is_err());
        assert!(select_windows_desktop_zip_members("\\vdpi-desktop.exe\n").is_err());
        assert!(select_windows_desktop_zip_members("C:\\vdpi-desktop.exe\n").is_err());
        assert!(select_windows_desktop_zip_members("vdpi-desktop*.exe\n").is_err());
        assert!(select_windows_desktop_zip_members("vdpi-desktop?.exe\n").is_err());
        assert!(select_windows_desktop_zip_members("vdpi-[1].exe\nvdpi-desktop.exe\n").is_err());
        assert!(select_windows_desktop_zip_members("vdpi-desktop.exe\x00\n").is_err());
        assert!(
            select_windows_desktop_zip_members("vdpi-desktop.exe\nVDPI-DESKTOP.EXE\n").is_err()
        );
        assert!(select_windows_desktop_zip_members("vdpi-desktop.exe\nsub/vdpi.exe\n").is_err());
        assert!(select_windows_desktop_zip_members("vdpi.exe\nwintun.dll\n").is_err());
    }

    #[test]
    fn stale_backup_name_matchers_cover_all_platforms_safely() {
        assert!(is_stale_windows_desktop_old_file(
            "VDPI-DESKTOP.OLD.1234-456-0.EXE",
            1234
        ));
        assert!(!is_stale_windows_desktop_old_file(
            "vdpi-desktop.old.4321-456-0.exe",
            1234
        ));
        assert!(!is_stale_windows_desktop_old_file(
            "vdpi-desktop.old.1234-0.exe",
            1234
        ));
        assert!(!is_stale_windows_desktop_old_file(
            "vdpi.old.1234-456-0.exe",
            1234
        ));
        assert!(!is_stale_windows_desktop_old_file(
            "wintun.old.1234-456-0.dll",
            1234
        ));
        assert!(!is_stale_windows_desktop_old_file(
            "WINTUN-LICENSE.old.1234-456-0.txt",
            1234
        ));
        assert!(!is_stale_windows_desktop_old_file("vdpi-desktop.exe", 1234));
        assert!(!is_stale_windows_desktop_old_file("vdpi.exe", 1234));
        assert!(!is_stale_windows_desktop_old_file("wintun.dll", 1234));
        assert!(!is_stale_windows_desktop_old_file(
            "vdpi-desktop.new.1234.exe",
            1234
        ));

        assert!(is_stale_macos_old_bundle_name(
            ".vdpi-desktop-old-1234-999.app"
        ));
        assert!(!is_stale_macos_old_bundle_name("vdpi Desktop.app"));
        assert!(!is_stale_macos_old_bundle_name(
            ".vdpi-desktop-new-1234.app"
        ));

        assert!(is_stale_linux_appimage_temp_file(
            ".vdpi-desktop.update.1234-0.tmp"
        ));
        assert!(!is_stale_linux_appimage_temp_file("vdpi-desktop.AppImage"));
    }

    #[test]
    fn macos_bundle_detection_and_readonly_dmg_refusal_work() {
        let exe = Path::new("/Applications/vdpi Desktop.app/Contents/MacOS/vdpi-desktop");
        assert_eq!(
            detect_macos_app_bundle_from_exe(exe),
            Some(PathBuf::from("/Applications/vdpi Desktop.app"))
        );
        assert_eq!(
            detect_macos_app_bundle_from_exe(Path::new("/usr/local/bin/vdpi-desktop")),
            None
        );
        assert_eq!(
            detect_macos_app_bundle_from_exe(Path::new(
                "/Applications/.app/Contents/MacOS/vdpi-desktop"
            )),
            None
        );

        assert!(is_macos_readonly_dmg_path_with(
            Path::new("/Volumes/vdpi Desktop/vdpi Desktop.app/Contents/MacOS/vdpi-desktop"),
            None
        ));
        assert!(is_macos_readonly_dmg_path_with(
            Path::new("/private/var/folders/xx/AppTranslocation/ABC/d/vdpi Desktop.app"),
            Some(false)
        ));
        assert!(is_macos_readonly_dmg_path_with(
            Path::new("/Applications/vdpi Desktop.app"),
            Some(true)
        ));
        assert!(!is_macos_readonly_dmg_path_with(
            Path::new("/Applications/vdpi Desktop.app"),
            Some(false)
        ));
    }

    #[test]
    fn macos_elevated_swap_script_escapes_paths_and_detects_cancel() {
        let script = build_macos_elevated_swap_script(
            Path::new("/tmp/stage/vdpi Desktop.app"),
            Path::new("/Applications/.vdpi-desktop-new-1.app"),
            Path::new("/Applications/vdpi Desktop.app"),
            Path::new("/Applications/.vdpi-desktop-old-1.app"),
        )
        .expect("build macOS elevated swap script");
        assert!(script.contains("/usr/bin/ditto"));
        assert!(script.contains("with administrator privileges"));
        assert!(script.contains("com.apple.quarantine"));
        assert!(build_macos_elevated_swap_script(
            Path::new("/tmp/../evil/vdpi Desktop.app"),
            Path::new("/Applications/.vdpi-desktop-new-1.app"),
            Path::new("/Applications/vdpi Desktop.app"),
            Path::new("/Applications/.vdpi-desktop-old-1.app"),
        )
        .is_err());

        assert!(is_macos_osascript_cancelled(
            "execution error: User canceled. (-128)"
        ));
        assert!(is_macos_osascript_cancelled("User cancelled authorization"));
        assert!(!is_macos_osascript_cancelled("ditto: permission denied"));
    }

    #[test]
    fn linux_install_kind_detection_handles_flatpak_appimage_deb_and_unsupported() {
        assert_eq!(
            detect_linux_install_kind_with(
                "x86_64",
                Some(OsStr::new("io.github.vuln_inc.vdpi")),
                Some(OsStr::new("/home/user/vdpi.AppImage")),
                Some(Path::new("/app/bin/vdpi-desktop")),
                true,
            ),
            SelfUpdateSupport::Supported {
                kind: DesktopInstallKind::LinuxFlatpak {
                    flatpak_id: "io.github.vuln_inc.vdpi".to_string(),
                },
                asset_name: LINUX_FLATPAK_ASSET,
            }
        );

        assert_eq!(
            detect_linux_install_kind_with(
                "x86_64",
                None,
                Some(OsStr::new("/home/user/Applications/vdpi.AppImage")),
                Some(Path::new("/tmp/.mount_vdpi/usr/bin/vdpi-desktop")),
                true,
            ),
            SelfUpdateSupport::Supported {
                kind: DesktopInstallKind::LinuxAppImage {
                    appimage_path: PathBuf::from("/home/user/Applications/vdpi.AppImage"),
                },
                asset_name: LINUX_APPIMAGE_ASSET,
            }
        );

        assert_eq!(
            detect_linux_install_kind_with(
                "x86_64",
                None,
                None,
                Some(Path::new("/usr/bin/vdpi-desktop")),
                true,
            ),
            SelfUpdateSupport::Supported {
                kind: DesktopInstallKind::LinuxDeb {
                    exe_path: PathBuf::from("/usr/bin/vdpi-desktop"),
                },
                asset_name: LINUX_DEB_ASSET,
            }
        );

        assert!(matches!(
            detect_linux_install_kind_with(
                "x86_64",
                None,
                None,
                Some(Path::new("/home/user/dev/target/debug/vdpi-desktop")),
                true,
            ),
            SelfUpdateSupport::Unsupported { .. }
        ));

        assert!(matches!(
            detect_linux_install_kind_with(
                "aarch64",
                None,
                Some(OsStr::new("/home/user/vdpi.AppImage")),
                Some(Path::new("/usr/bin/vdpi-desktop")),
                true,
            ),
            SelfUpdateSupport::Unsupported { .. }
        ));
    }

    #[test]
    fn windows_rename_retry_backs_off_on_transient_errors() {
        let mut attempts = 0usize;
        let mut sleeps = Vec::new();
        retry_windows_rename_with(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(io::Error::from_raw_os_error(32))
                } else {
                    Ok(())
                }
            },
            |dur| sleeps.push(dur),
        )
        .expect("transient sharing violation should retry and succeed");
        assert_eq!(attempts, 3);
        assert_eq!(
            sleeps,
            vec![Duration::from_millis(25), Duration::from_millis(50)]
        );
    }

    #[test]
    fn resolve_self_update_metadata_checks_asset_and_sums_availability() {
        let supported = SelfUpdateSupport::Supported {
            kind: DesktopInstallKind::WindowsPortable {
                exe_path: PathBuf::from("C:/vdpi/vdpi-desktop.exe"),
                exe_dir: PathBuf::from("C:/vdpi"),
            },
            asset_name: WINDOWS_DESKTOP_ASSET,
        };
        assert_eq!(
            resolve_self_update_metadata(
                &supported,
                true,
                Some("https://github.com/Vuln-Inc/vdpi/releases/download/v0.7.0/vdpi-desktop-windows-x86_64-portable.zip"),
                Some("https://github.com/Vuln-Inc/vdpi/releases/download/v0.7.0/SHA256SUMS.txt"),
            ),
            (true, None, Some(WINDOWS_DESKTOP_ASSET.to_string()))
        );

        let (ok, reason, asset) =
            resolve_self_update_metadata(&supported, true, None, Some("https://example/sums"));
        assert!(!ok);
        assert!(reason
            .as_deref()
            .is_some_and(|r| r.contains(WINDOWS_DESKTOP_ASSET)));
        assert_eq!(asset.as_deref(), Some(WINDOWS_DESKTOP_ASSET));

        let (ok2, reason2, _) =
            resolve_self_update_metadata(&supported, true, Some("https://example/zip"), None);
        assert!(!ok2);
        assert!(reason2
            .as_deref()
            .is_some_and(|r| r.contains("SHA256SUMS.txt")));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_portable_wintun_needs_an_unambiguous_checksum_even_in_a_verified_zip() {
        use std::process::Command;
        use vdpi::update::{sha256_file, verify_archive_sha256, windows_system_tar_exe};

        let stage = StagingDir::new_in(&std::env::temp_dir(), 0o700).expect("fixture root");
        let source = stage.path().join("source");
        let extract = stage.path().join("extract");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&extract).unwrap();
        for (name, bytes) in [
            ("vdpi-desktop.exe", b"desktop".as_slice()),
            ("vdpi.exe", b"engine"),
            ("wintun.dll", b"not a real DLL"),
            ("WINTUN-LICENSE.txt", b"fixture license"),
        ] {
            fs::write(source.join(name), bytes).unwrap();
        }
        let tar = windows_system_tar_exe().unwrap();
        let zip = stage.path().join(WINDOWS_DESKTOP_ASSET);
        assert!(Command::new(&tar)
            .args(["-caf"])
            .arg(&zip)
            .args([
                "vdpi-desktop.exe",
                "vdpi.exe",
                "wintun.dll",
                "WINTUN-LICENSE.txt"
            ])
            .current_dir(&source)
            .status()
            .unwrap()
            .success());
        let archive_hash = sha256_file(&zip).unwrap();
        let archive_only = format!("{archive_hash}  {WINDOWS_DESKTOP_ASSET}\n");
        verify_archive_sha256(&zip, &archive_only, WINDOWS_DESKTOP_ASSET).unwrap();

        let listed = Command::new(&tar).arg("-tf").arg(&zip).output().unwrap();
        assert!(listed.status.success());
        let members =
            select_windows_desktop_zip_members(std::str::from_utf8(&listed.stdout).unwrap())
                .unwrap();
        assert_eq!(
            members.all_members(),
            [
                "vdpi-desktop.exe",
                "vdpi.exe",
                "wintun.dll",
                "WINTUN-LICENSE.txt"
            ]
        );
        assert!(Command::new(&tar)
            .arg("-xf")
            .arg(&zip)
            .arg("-C")
            .arg(&extract)
            .arg("--")
            .args(members.all_members())
            .status()
            .unwrap()
            .success());
        let dll = verify_extracted_windows_regular_file(
            &extract,
            &fs::canonicalize(&extract).unwrap(),
            members.wintun_dll.as_deref().unwrap(),
            true,
        )
        .unwrap();
        let dll_hash = sha256_file(&source.join("wintun.dll")).unwrap();
        let correct = format!("{archive_only}{dll_hash}  wintun.dll\n");
        verify_portable_wintun(&dll, &correct).unwrap();
        assert!(verify_portable_wintun(&dll, &archive_only).is_err());
        let conflicting = format!("{correct}{archive_hash}  wintun.dll\n");
        assert!(verify_portable_wintun(&dll, &conflicting).is_err());
        fs::write(&dll, b"tampered fixture").unwrap();
        assert!(verify_portable_wintun(&dll, &correct).is_err());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_setup_install_advertises_only_the_setup_exe() {
        let staging = StagingDir::new_in(&std::env::temp_dir(), 0o700).expect("fixture root");
        let managed = staging.path().join("custom install");
        let portable = staging.path().join("portable");
        fs::create_dir(&managed).unwrap();
        fs::create_dir(&portable).unwrap();
        let managed_exe = managed.join("vdpi-desktop.exe");
        let portable_exe = portable.join("vdpi-desktop.exe");
        for exe in [&managed_exe, &portable_exe] {
            fs::write(exe, b"desktop fixture, not executable").unwrap();
        }
        let registered = format!("\"{}\"", managed.display());
        assert!(matches!(
            detect_windows_install_kind_with(&managed_exe, Some(&registered)),
            SelfUpdateSupport::Supported {
                asset_name: WINDOWS_SETUP_ASSET,
                ..
            }
        ));
        assert!(matches!(
            detect_windows_install_kind_with(&portable_exe, Some(&registered)),
            SelfUpdateSupport::Supported {
                asset_name: WINDOWS_DESKTOP_ASSET,
                ..
            }
        ));

        // A partially registered install must not fall through to portable swaps.
        fs::write(managed.join("Uninstall.exe"), b"installer marker fixture").unwrap();
        assert!(matches!(
            detect_windows_install_kind_with(&managed_exe, None),
            SelfUpdateSupport::Unsupported { .. }
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_failed_rollback_preserves_the_replacement_if_the_backup_is_unavailable() {
        let staging = StagingDir::new_in(&std::env::temp_dir(), 0o700).expect("staging dir");
        let target = staging.path().join("vdpi.exe");
        fs::write(&target, b"replacement").expect("write replacement");
        let swapped = [SwappedWindowsFile {
            target: target.clone(),
            backup: Some(staging.path().join("missing.old.exe")),
            is_running_desktop_exe: false,
        }];

        let error =
            rollback_swapped_windows_files(&swapped).expect_err("rollback should report failure");
        assert!(error.to_string().contains("rollback incomplete"));

        assert_eq!(
            fs::read(target).expect("replacement must survive failed rollback"),
            b"replacement"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_partial_swap_restores_old_desktop_and_engine() {
        let fixture = StagingDir::new_in(&std::env::temp_dir(), 0o700).unwrap();
        let dir = fixture.path();
        let desktop = dir.join("vdpi-desktop.exe");
        let engine = dir.join("vdpi.exe");
        let new_engine = dir.join("engine.fixture");
        fs::write(&desktop, b"old desktop").unwrap();
        fs::write(&engine, b"old engine").unwrap();
        fs::write(&new_engine, b"new engine").unwrap();
        let plans = vec![
            WindowsSwapPlan {
                staged_new: new_engine,
                target: engine.clone(),
                backup_prefix: "vdpi.old",
                backup_suffix: ".exe",
                is_running_desktop_exe: false,
            },
            WindowsSwapPlan {
                staged_new: dir.join("missing-desktop.fixture"),
                target: desktop.clone(),
                backup_prefix: "vdpi-desktop.old",
                backup_suffix: ".exe",
                is_running_desktop_exe: true,
            },
        ];

        let error = commit_windows_desktop_swap(plans, dir).err().unwrap();
        assert!(error.to_string().contains("failed to place updated"));
        assert!(!error.to_string().contains("rollback incomplete"));
        assert_eq!(fs::read(desktop).unwrap(), b"old desktop");
        assert_eq!(fs::read(engine).unwrap(), b"old engine");
        assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_desktop_swap_commits_and_rolls_back_cleanly() {
        let staging = StagingDir::new_in(&std::env::temp_dir(), 0o700).expect("staging dir");
        let src_dir = staging.path().join("src");
        let exe_dir = staging.path().join("exe");
        fs::create_dir(&src_dir).expect("src dir");
        fs::create_dir(&exe_dir).expect("exe dir");

        let src_desktop = src_dir.join("vdpi-desktop.exe");
        let src_cli = src_dir.join("vdpi.exe");
        let src_wintun = src_dir.join("wintun.dll");
        fs::write(&src_desktop, b"desktop-v2").expect("write new desktop");
        fs::write(&src_cli, b"cli-v2").expect("write new cli");
        fs::write(&src_wintun, b"wintun-v2").expect("write new wintun");

        let live_desktop = exe_dir.join("vdpi-desktop.exe");
        let live_cli = exe_dir.join("vdpi.exe");
        let live_wintun = exe_dir.join("wintun.dll");
        fs::write(&live_desktop, b"desktop-v1").expect("write old desktop");
        fs::write(&live_cli, b"cli-v1").expect("write old cli");
        fs::write(&live_wintun, b"wintun-v1").expect("write old wintun");

        let plans = vec![
            WindowsSwapPlan {
                staged_new: stage_windows_file_unique(&src_wintun, &exe_dir, "wintun.new", ".dll")
                    .expect("stage wintun"),
                target: live_wintun.clone(),
                backup_prefix: "wintun.old",
                backup_suffix: ".dll",
                is_running_desktop_exe: false,
            },
            WindowsSwapPlan {
                staged_new: stage_windows_file_unique(&src_cli, &exe_dir, "vdpi.new", ".exe")
                    .expect("stage cli"),
                target: live_cli.clone(),
                backup_prefix: "vdpi.old",
                backup_suffix: ".exe",
                is_running_desktop_exe: false,
            },
            WindowsSwapPlan {
                staged_new: stage_windows_file_unique(
                    &src_desktop,
                    &exe_dir,
                    "vdpi-desktop.new",
                    ".exe",
                )
                .expect("stage desktop"),
                target: live_desktop.clone(),
                backup_prefix: "vdpi-desktop.old",
                backup_suffix: ".exe",
                is_running_desktop_exe: true,
            },
        ];

        let swapped = commit_windows_desktop_swap(plans, &exe_dir).expect("commit swap");
        assert_eq!(swapped.len(), 3);
        assert_eq!(
            fs::read(&live_desktop).expect("read desktop"),
            b"desktop-v2"
        );
        assert_eq!(fs::read(&live_cli).expect("read cli"), b"cli-v2");
        assert_eq!(fs::read(&live_wintun).expect("read wintun"), b"wintun-v2");

        // Rollback restores all three previous binaries.
        rollback_swapped_windows_files(&swapped).expect("rollback all files");
        assert_eq!(
            fs::read(&live_desktop).expect("rollback desktop"),
            b"desktop-v1"
        );
        assert_eq!(fs::read(&live_cli).expect("rollback cli"), b"cli-v1");
        assert_eq!(
            fs::read(&live_wintun).expect("rollback wintun"),
            b"wintun-v1"
        );
    }
}
