use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(not(target_os = "windows"))]
use vdpi::config_file::user_config_path;
use vdpi::config_file::{render_config_toml, FileConfig};
use vdpi::service::installed_binary_path;
use vdpi::update::strip_windows_verbatim_prefix;
use vdpi_core::dns::redact_urls_in_text;

const MAX_CAPTURE_BYTES: usize = 256 * 1024;
#[cfg(not(target_os = "windows"))]
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const KILL_WAIT_GRACE: Duration = Duration::from_millis(250);
const APPLY_CONFIG_TIMEOUT_SECS: u64 = 90;
const APPLY_FILE_SAVED_NEEDS_RESTART_EXIT_CODE: i32 = 2;

#[cfg(windows)]
const WINDOWS_RENAME_MAX_RETRIES: usize = 5;
#[cfg(windows)]
const WINDOWS_RENAME_RETRY_BACKOFF: Duration = Duration::from_millis(25);

#[cfg(any(target_os = "windows", test))]
const WIN32_ERROR_CANCELLED: u32 = 1223;
#[cfg(any(target_os = "windows", test))]
const MAX_NON_INFINITE_WAIT_MS: u64 = (u32::MAX as u64) - 1;

#[cfg(any(target_os = "macos", test))]
const MACOS_ELEVATION_PROMPT: &str =
    "vdpi Desktop needs administrator privileges to manage the background service.";

#[cfg(target_os = "linux")]
const PKEXEC_CANDIDATES: &[&str] = &["/usr/bin/pkexec", "/bin/pkexec"];

#[cfg(any(target_os = "linux", test))]
const LINUX_SCRUBBED_ENV_VARS: &[&str] = &[
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LD_AUDIT",
    "APPDIR",
    "APPIMAGE",
    "GTK_PATH",
    "GIO_EXTRA_MODULES",
    "GIO_MODULE_DIR",
    "GDK_PIXBUF_MODULE_FILE",
    "GTK_IM_MODULE_FILE",
];

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
static RESOURCE_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Result of executing a `vdpi` CLI sidecar command (directly or elevated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarOutcome {
    /// Command completed with exit code 0; contains URL-redacted stdout (if captured).
    Ok(String),
    /// `vdpi config apply-file` saved the configuration atomically (exit code 2),
    /// but restarting the running background service failed or could not complete;
    /// contains URL-redacted detail (if captured).
    SavedNeedsRestart(String),
    /// User cancelled the OS elevation prompt (UAC, macOS authorization dialog, or Polkit).
    Cancelled,
    /// Command failed to launch, timed out, or exited non-zero; contains URL-redacted detail.
    Err(String),
}

/// Result of running a self-elevated network reset without depending on `vdpi.exe`
/// or `wintun.dll` being present on disk.
#[derive(Debug)]
pub enum SelfResetOutcome {
    /// Network reset completed (either in-process or via elevated self-invocation).
    Ok(vdpi::platform::NetworkResetReport),
    /// User cancelled the OS elevation prompt (UAC, macOS authorization dialog, or Polkit).
    Cancelled,
    /// Elevation was unavailable or failed before completing the elevated reset; caller
    /// should fall back to an in-process `ResetScope::UserOnly` pass.
    ElevationUnavailable(String),
    /// Unrecoverable error while running network reset; contains URL-redacted detail.
    Err(String),
}

#[derive(Debug, Clone)]
struct CapturedOutput {
    exit_code: Option<i32>,
    success: bool,
    stdout: String,
    stderr: String,
}

/// Records the Tauri application resource directory discovered during `lib.rs::setup()`
/// so sidecar binary resolution can locate packaged `vdpi` binaries (including Linux
/// `.deb`/`.rpm`/AppImage layouts where resources live under `/usr/lib/vdpi Desktop/`).
pub fn set_resource_dir(dir: PathBuf) {
    if !dir.as_os_str().is_empty() {
        let _ = RESOURCE_DIR.set(dir);
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn registered_resource_dir() -> Option<PathBuf> {
    RESOURCE_DIR.get().cloned()
}

#[cfg(windows)]
mod platform_fs {
    use std::fs::{File, OpenOptions};
    use std::io::{self, ErrorKind};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION, ERROR_PATH_NOT_FOUND,
        ERROR_SHARING_VIOLATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
    };

    fn encode_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn is_not_found_error(err: &io::Error) -> bool {
        err.kind() == ErrorKind::NotFound
            || matches!(
                err.raw_os_error(),
                Some(code)
                    if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32
            )
    }

    fn is_reparse_point_attrs(attrs: u32) -> bool {
        attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    /// Queries Win32 `GetFileAttributesW` without following symlinks/reparse points on the
    /// final path component. Returns `Ok(None)` when the path does not exist.
    fn attributes_no_follow(path: &Path) -> io::Result<Option<u32>> {
        let wide = encode_wide_nul(path);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 buffer kept alive for the synchronous call.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES {
            return Ok(Some(attrs));
        }
        let err = io::Error::last_os_error();
        if is_not_found_error(&err) {
            return Ok(None);
        }
        Err(err)
    }

    pub(super) fn path_exists_no_follow(path: &Path) -> Result<bool, String> {
        attributes_no_follow(path)
            .map(|attrs| attrs.is_some())
            .map_err(|err| format!("Failed to inspect attributes for {}: {err}", path.display()))
    }

    pub(super) fn reject_symlink_or_reparse(path: &Path) -> Result<(), String> {
        if let Some(attrs) = attributes_no_follow(path)
            .map_err(|err| format!("Failed to inspect attributes for {}: {err}", path.display()))?
        {
            if is_reparse_point_attrs(attrs) {
                return Err(format!(
                    "Refusing to access symlink/reparse point: {}",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    pub(super) fn reject_target_symlink_or_dir(path: &Path) -> Result<(), String> {
        if let Some(attrs) = attributes_no_follow(path)
            .map_err(|err| format!("Failed to inspect attributes for {}: {err}", path.display()))?
        {
            if is_reparse_point_attrs(attrs) {
                return Err(format!(
                    "Refusing to access symlink/reparse point: {}",
                    path.display()
                ));
            }
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err(format!(
                    "Refusing to treat directory as temporary config file: {}",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    pub(super) fn verify_dir_not_symlink(path: &Path) -> Result<bool, String> {
        match attributes_no_follow(path)
            .map_err(|err| format!("Failed to inspect directory {}: {err}", path.display()))?
        {
            None => Ok(false),
            Some(attrs) => {
                if is_reparse_point_attrs(attrs) {
                    return Err(format!(
                        "Refusing to use symlink/reparse point directory: {}",
                        path.display()
                    ));
                }
                if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                    return Err(format!(
                        "Configuration directory path is not a directory: {}",
                        path.display()
                    ));
                }
                Ok(true)
            }
        }
    }

    pub(super) fn verify_opened_regular_file(file: &File, path: &Path) -> Result<(), String> {
        let meta = file
            .metadata()
            .map_err(|err| format!("Failed to inspect metadata for {}: {err}", path.display()))?;
        if is_reparse_point_attrs(meta.file_attributes()) || !meta.is_file() {
            return Err(format!(
                "Refusing to access non-regular file or reparse point: {}",
                path.display()
            ));
        }
        Ok(())
    }

    pub(super) fn configure_temp_open_options(opts: &mut OpenOptions) {
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    pub(super) fn is_retryable_rename_error(err: &io::Error) -> bool {
        if err.kind() == ErrorKind::PermissionDenied {
            return true;
        }
        matches!(
            err.raw_os_error(),
            Some(code)
                if code == ERROR_ACCESS_DENIED as i32
                    || code == ERROR_SHARING_VIOLATION as i32
                    || code == ERROR_LOCK_VIOLATION as i32
        )
    }
}

#[cfg(unix)]
mod platform_fs {
    use std::fs::{self, File, OpenOptions};
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    pub(super) fn path_exists_no_follow(path: &Path) -> Result<bool, String> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(format!("Failed to inspect path {}: {err}", path.display())),
        }
    }

    pub(super) fn reject_symlink_or_reparse(path: &Path) -> Result<(), String> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                Err(format!("Refusing to access symlink: {}", path.display()))
            }
            Ok(_) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("Failed to inspect path {}: {err}", path.display())),
        }
    }

    pub(super) fn reject_target_symlink_or_dir(path: &Path) -> Result<(), String> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("Refusing to access symlink: {}", path.display()));
                }
                if meta.is_dir() {
                    return Err(format!(
                        "Refusing to treat directory as temporary config file: {}",
                        path.display()
                    ));
                }
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("Failed to inspect path {}: {err}", path.display())),
        }
    }

    pub(super) fn verify_dir_not_symlink(path: &Path) -> Result<bool, String> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Refusing to use symlink directory: {}",
                        path.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "Configuration directory path is not a directory: {}",
                        path.display()
                    ));
                }
                Ok(true)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(format!(
                "Failed to inspect directory {}: {err}",
                path.display()
            )),
        }
    }

    pub(super) fn verify_opened_regular_file(file: &File, path: &Path) -> Result<(), String> {
        let meta = file
            .metadata()
            .map_err(|err| format!("Failed to inspect metadata for {}: {err}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "Refusing to access non-regular file or symlink: {}",
                path.display()
            ));
        }
        Ok(())
    }

    pub(super) fn configure_temp_open_options(opts: &mut OpenOptions) {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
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

/// Walks every path component from root/prefix down to the final component and
/// returns `false` if any component is `..`, missing, a symlink, or a Windows
/// reparse point (junction/symlink). Intermediate components must be directories.
///
/// Allows standard root-owned (`uid == 0`) OS compatibility symlinks as intermediate
/// directory components: `/var`, `/tmp`, `/etc` on macOS, and `/home`, `/usr/local`,
/// `/var`, `/tmp`, `/etc` on Linux (for ostree/immutable distros such as Fedora
/// Silverblue and Bazzite).
fn verify_all_path_components_no_symlink_or_reparse(path: &Path) -> bool {
    let clean = strip_windows_verbatim_prefix(path);
    let components: Vec<Component<'_>> = clean.components().collect();
    if components.is_empty() {
        return false;
    }

    let last_normal_idx = components
        .iter()
        .rposition(|c| matches!(c, Component::Normal(_)));
    let mut current = PathBuf::new();

    for (idx, comp) in components.iter().enumerate() {
        match comp {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(comp.as_os_str()),
            Component::CurDir => continue,
            Component::ParentDir => return false,
            Component::Normal(seg) => {
                current.push(seg);
                let Ok(meta) = fs::symlink_metadata(&current) else {
                    return false;
                };
                if is_symlink_or_reparse(&meta) {
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    if Some(idx) != last_normal_idx
                        && is_allowed_os_system_symlink(&current, &meta)
                        && matches!(fs::metadata(&current), Ok(target) if target.is_dir())
                    {
                        continue;
                    }
                    return false;
                }
                if Some(idx) != last_normal_idx && !meta.is_dir() {
                    return false;
                }
            }
        }
    }

    last_normal_idx.is_some()
}

fn reject_parent_dir_traversal(path: &Path) -> Result<(), String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "Refusing to access path containing parent directory traversal ('..'): {}",
            path.display()
        ));
    }
    Ok(())
}

fn push_abs_env_dir(roots: &mut Vec<PathBuf>, var: &str) {
    if let Some(val) = std::env::var_os(var) {
        if !val.is_empty() {
            let candidate = strip_windows_verbatim_prefix(&PathBuf::from(val));
            if candidate.is_absolute() {
                roots.push(candidate);
            }
        }
    }
}

fn user_home_and_config_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(windows)]
    {
        if let Some(local_appdata) = cached_windows_local_app_data_dir() {
            let candidate = strip_windows_verbatim_prefix(&local_appdata);
            if candidate.is_absolute() && !roots.contains(&candidate) {
                roots.push(candidate);
            }
        }
        push_abs_env_dir(&mut roots, "USERPROFILE");
        push_abs_env_dir(&mut roots, "LOCALAPPDATA");
        push_abs_env_dir(&mut roots, "APPDATA");
        push_abs_env_dir(&mut roots, "ProgramData");
    }
    #[cfg(not(windows))]
    {
        push_abs_env_dir(&mut roots, "HOME");
        push_abs_env_dir(&mut roots, "XDG_CONFIG_HOME");
    }
    let tmp = strip_windows_verbatim_prefix(&std::env::temp_dir());
    if tmp.is_absolute() {
        roots.push(tmp.clone());
    }
    #[cfg(unix)]
    {
        if let Ok(canon_tmp) = fs::canonicalize(&tmp) {
            if canon_tmp.is_absolute() && !roots.contains(&canon_tmp) {
                roots.push(canon_tmp);
            }
        }
        let slash_tmp = PathBuf::from("/tmp");
        if !roots.contains(&slash_tmp) {
            roots.push(slash_tmp);
        }
    }
    roots
}

fn components_equal(a: Component<'_>, b: Component<'_>) -> bool {
    #[cfg(windows)]
    {
        match (a, b) {
            (Component::Prefix(pa), Component::Prefix(pb)) => pa
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&pb.as_os_str().to_string_lossy()),
            (Component::RootDir, Component::RootDir) => true,
            (Component::CurDir, Component::CurDir) => true,
            (Component::ParentDir, Component::ParentDir) => true,
            (Component::Normal(na), Component::Normal(nb)) => na
                .to_string_lossy()
                .eq_ignore_ascii_case(&nb.to_string_lossy()),
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// If `path` is inside (or equal to) `root`, returns `(matched_prefix, remaining_normal_segments)`
/// while preserving the original casing of `path`.
fn split_under_root(path: &Path, root: &Path) -> Option<(PathBuf, Vec<OsString>)> {
    let root_comps: Vec<Component<'_>> = root.components().collect();
    if root_comps.is_empty() {
        return None;
    }
    let path_comps: Vec<Component<'_>> = path.components().collect();
    if path_comps.len() < root_comps.len() {
        return None;
    }
    for (rc, pc) in root_comps.iter().zip(path_comps.iter()) {
        if !components_equal(*rc, *pc) {
            return None;
        }
    }
    let prefix: PathBuf = path_comps[..root_comps.len()].iter().copied().collect();
    let mut rest = Vec::new();
    for pc in &path_comps[root_comps.len()..] {
        if let Component::Normal(seg) = pc {
            rest.push((*seg).to_os_string());
        }
    }
    Some((prefix, rest))
}

fn is_filesystem_or_known_root(dir: &Path, roots: &[PathBuf]) -> bool {
    if dir == Path::new(".") || dir.parent().is_none() {
        return true;
    }
    roots
        .iter()
        .any(|root| matches!(split_under_root(dir, root), Some((_, rest)) if rest.is_empty()))
}

fn reject_ancestor_symlink_or_reparse(path: &Path) -> Result<(), String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink()
            && is_allowed_os_system_symlink(path, &meta)
            && fs::metadata(path).is_ok_and(|target| target.is_dir())
        {
            return Ok(());
        }
    }
    platform_fs::reject_symlink_or_reparse(path)
}

fn check_ancestors_under_roots(parent: &Path, roots: &[PathBuf]) -> Result<(), String> {
    let mut checked_any_root = false;
    for root in roots {
        if let Some((mut cur, rest)) = split_under_root(parent, root) {
            checked_any_root = true;
            if cur.parent().is_some() {
                reject_ancestor_symlink_or_reparse(&cur)?;
            }
            for seg in rest {
                cur.push(seg);
                reject_ancestor_symlink_or_reparse(&cur)?;
            }
        }
    }

    if !checked_any_root {
        let mut cur = PathBuf::new();
        for comp in parent.components() {
            match comp {
                Component::Prefix(p) => cur.push(p.as_os_str()),
                Component::RootDir => cur.push(comp.as_os_str()),
                Component::CurDir => continue,
                Component::ParentDir => {
                    return Err(format!(
                        "Refusing to access path containing parent directory traversal ('..'): {}",
                        parent.display()
                    ));
                }
                Component::Normal(seg) => {
                    cur.push(seg);
                    reject_ancestor_symlink_or_reparse(&cur)?;
                }
            }
        }
    }

    Ok(())
}

/// Generates a 128-bit high-entropy token using `RandomState` combined with PID,
/// monotonic sequence number, timestamp, and thread ID.
fn unique_temp_token(pid: u32, seq: u64, ts_nanos: u128) -> String {
    let mut h1 = RandomState::new().build_hasher();
    pid.hash(&mut h1);
    seq.hash(&mut h1);
    ts_nanos.hash(&mut h1);
    thread::current().id().hash(&mut h1);
    let hi = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    hi.hash(&mut h2);
    seq.wrapping_add(0x9e37_79b9_7f4a_7c15).hash(&mut h2);
    let lo = h2.finish();

    format!("{pid}.{seq}.{hi:016x}{lo:016x}")
}

#[cfg(windows)]
fn rename_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut retries = 0;
    loop {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(err)
                if retries < WINDOWS_RENAME_MAX_RETRIES
                    && platform_fs::is_retryable_rename_error(&err) =>
            {
                retries += 1;
                thread::sleep(WINDOWS_RENAME_RETRY_BACKOFF);
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(not(windows))]
fn rename_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

const fn expected_cli_binary_name() -> &'static str {
    if cfg!(windows) {
        "vdpi.exe"
    } else {
        "vdpi"
    }
}

/// Strictly validates that a filename refers to the real `vdpi` CLI binary
/// (`vdpi.exe` on Windows, `vdpi` on Unix) and NEVER `vdpi-desktop*`.
fn is_allowed_vdpi_cli_filename(name: &str, windows: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("vdpi-desktop") || lower.contains("vdpi-desktop") {
        return false;
    }
    if windows {
        lower == "vdpi.exe"
    } else {
        name == "vdpi"
    }
}

fn is_valid_vdpi_cli_candidate(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    let Some(raw) = path.to_str() else {
        return false;
    };
    if raw.contains('\0') {
        return false;
    }
    let Some(file_name) = path.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if !is_allowed_vdpi_cli_filename(file_name, cfg!(windows)) {
        return false;
    }

    // Walk every ancestor component (and the final file itself) to reject symlinks,
    // Windows NTFS junctions/reparse points, and `..` traversal components.
    if !verify_all_path_components_no_symlink_or_reparse(path) {
        return false;
    }

    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return false;
    }

    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let Some(canon_name) = canon.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if !is_allowed_vdpi_cli_filename(canon_name, cfg!(windows)) {
        return false;
    }
    if let Ok(current_exe) = std::env::current_exe().and_then(fs::canonicalize) {
        if canon == current_exe {
            return false;
        }
    }

    true
}

#[cfg(target_os = "linux")]
fn lookup_linux_staff_gid() -> Option<u32> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;

    let name = CString::new("staff").ok()?;
    let mut buf_len = 1024usize;
    for _ in 0..4 {
        let mut grp = MaybeUninit::<libc::group>::zeroed();
        let mut buf = vec![0u8; buf_len];
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: `name` is NUL-terminated; `grp`, `buf`, and `result` are valid writable pointers.
        let rc = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return None;
            }
            // SAFETY: `getgrnam_r` returned 0 with non-null `result` pointing to initialized `grp`.
            let grp = unsafe { grp.assume_init() };
            return Some(grp.gr_gid);
        }
        if rc == libc::ERANGE {
            buf_len = buf_len.saturating_mul(2);
            continue;
        }
        return None;
    }
    None
}

#[cfg(any(unix, test))]
fn is_verified_unix_system_cli_metadata_for(
    file_uid: u32,
    file_mode: u32,
    parent_path: &Path,
    parent_uid: u32,
    parent_gid: u32,
    parent_mode: u32,
    allowed_staff_gids: &[u32],
) -> bool {
    let file_ok = file_uid == 0 && (file_mode & 0o022) == 0 && (file_mode & 0o111) != 0;
    let parent_perms = parent_mode & 0o7777;
    let is_debian_staff_usr_local_bin = !allowed_staff_gids.is_empty()
        && parent_path == Path::new("/usr/local/bin")
        && parent_perms == 0o2775
        && allowed_staff_gids.contains(&parent_gid);
    let parent_ok =
        parent_uid == 0 && ((parent_mode & 0o022) == 0 || is_debian_staff_usr_local_bin);
    file_ok && parent_ok
}

fn is_verified_system_cli_candidate(path: &Path) -> bool {
    if !is_valid_vdpi_cli_candidate(path) {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return false;
        };
        let Ok(parent_meta) = fs::symlink_metadata(parent) else {
            return false;
        };
        #[cfg(target_os = "linux")]
        let allowed_staff_gids_buf: [u32; 2];
        #[cfg(target_os = "linux")]
        let allowed_staff_gids: &[u32] = match lookup_linux_staff_gid() {
            Some(gid) => {
                allowed_staff_gids_buf = [0, gid];
                &allowed_staff_gids_buf
            }
            None => &[0],
        };
        #[cfg(not(target_os = "linux"))]
        let allowed_staff_gids: &[u32] = &[];
        // Both binary and parent directory must be owned by root (uid 0) and not
        // group- or world-writable (except Debian's `02775 root:staff` `/usr/local/bin`
        // on Linux); binary must also be executable.
        if !is_verified_unix_system_cli_metadata_for(
            meta.uid(),
            meta.mode(),
            parent,
            parent_meta.uid(),
            parent_meta.gid(),
            parent_meta.mode(),
            allowed_staff_gids,
        ) {
            return false;
        }
    }

    true
}

fn push_unique_candidate(candidates: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !candidates.contains(&candidate) {
        candidates.push(candidate);
    }
}

#[cfg(any(target_os = "windows", test))]
fn is_local_drive_absolute(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

#[cfg(any(target_os = "windows", test))]
fn has_windows_parent_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
        || path
            .to_str()
            .is_some_and(|raw| raw.split(['\\', '/']).any(|seg| seg == ".."))
}

#[cfg(any(target_os = "windows", test))]
fn push_windows_program_files_cli_candidate(candidates: &mut Vec<PathBuf>, dir: PathBuf) {
    let pf = strip_windows_verbatim_prefix(&dir);
    if is_local_drive_absolute(&pf) && !has_windows_parent_traversal(&pf) {
        push_unique_candidate(candidates, pf.join("vdpi").join("bin").join("vdpi.exe"));
    }
}

#[cfg(target_os = "windows")]
fn query_windows_known_folder(folder_id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *const c_void);
    }

    struct CoTaskMemGuard(*mut u16);

    impl Drop for CoTaskMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `SHGetKnownFolderPath` via COM task allocator.
                unsafe {
                    CoTaskMemFree(self.0.cast());
                }
            }
        }
    }

    let mut raw_ptr: *mut u16 = std::ptr::null_mut();
    // SAFETY: `folder_id` is a valid GUID pointer; `raw_ptr` is a valid out-pointer.
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, 0, &mut raw_ptr) };
    let _guard = CoTaskMemGuard(raw_ptr);
    if hr < 0 || raw_ptr.is_null() {
        return None;
    }

    let mut len = 0usize;
    // SAFETY: `SHGetKnownFolderPath` returns a NUL-terminated UTF-16 string on success.
    unsafe {
        while *raw_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(raw_ptr, len);
        if slice.is_empty() {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(slice)))
    }
}

#[cfg(target_os = "windows")]
fn cached_windows_program_files_dir() -> Option<PathBuf> {
    static CACHED: OnceLock<Option<PathBuf>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;
            query_windows_known_folder(&FOLDERID_ProgramFiles)
        })
        .clone()
}

#[cfg(target_os = "windows")]
fn cached_windows_local_app_data_dir() -> Option<PathBuf> {
    static CACHED: OnceLock<Option<PathBuf>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            use windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData;
            query_windows_known_folder(&FOLDERID_LocalAppData)
        })
        .clone()
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_system_cli_candidates_from(known_program_files: Option<PathBuf>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    // 1. OS Known Folder API (`SHGetKnownFolderPath(FOLDERID_ProgramFiles)`):
    //    HKLM-backed path immune to process environment variable tampering.
    if let Some(pf) = known_program_files.filter(|p| !p.as_os_str().is_empty()) {
        push_windows_program_files_cli_candidate(&mut candidates, pf);
    }

    // 2. Fallback to validated `C:\Program Files\vdpi\bin\vdpi.exe` only if the
    //    Known Folder API failed or yielded an invalid path (never mutable env vars).
    if candidates.is_empty() {
        push_windows_program_files_cli_candidate(
            &mut candidates,
            PathBuf::from(r"C:\Program Files"),
        );
    }

    candidates
}

fn build_system_cli_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        push_unique_candidate(
            &mut candidates,
            PathBuf::from(vdpi::service::UNIX_SYSTEM_BIN_PATH),
        );
    }

    #[cfg(target_os = "windows")]
    {
        for candidate in
            build_windows_system_cli_candidates_from(cached_windows_program_files_dir())
        {
            push_unique_candidate(&mut candidates, candidate);
        }
    }

    candidates
}

#[cfg(any(target_os = "linux", test))]
fn current_exe_is_inside_appdir(current_exe: Option<&Path>, appdir: Option<&Path>) -> bool {
    let (Some(exe), Some(app_dir)) = (current_exe, appdir) else {
        return false;
    };
    if exe.as_os_str().is_empty()
        || app_dir.as_os_str().is_empty()
        || !exe.has_root()
        || !app_dir.has_root()
        || !app_dir.components().any(|c| matches!(c, Component::Normal(_)))
        || exe.components().any(|c| matches!(c, Component::ParentDir))
        || app_dir.components().any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    if let Ok(app_meta) = fs::symlink_metadata(app_dir) {
        if is_symlink_or_reparse(&app_meta) || !app_meta.is_dir() {
            return false;
        }
        let Ok(canon_app_dir) = fs::canonicalize(app_dir) else {
            return false;
        };
        if !canon_app_dir
            .components()
            .any(|c| matches!(c, Component::Normal(_)))
        {
            return false;
        }
        let canon_exe = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
        return canon_exe.starts_with(&canon_app_dir);
    }
    exe.starts_with(app_dir)
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_shared_fhs_bin_dir(dir: &Path) -> bool {
    matches!(
        dir.to_str(),
        Some("/usr/bin" | "/bin" | "/usr/local/bin" | "/usr/sbin" | "/sbin" | "/usr/local/sbin")
    )
}

#[cfg(any(target_os = "linux", test))]
fn push_linux_packaged_candidates(
    candidates: &mut Vec<PathBuf>,
    current_exe: Option<&Path>,
    appdir: Option<&Path>,
    bin_name: &str,
) {
    let exe_dir = current_exe
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty());
    if let Some(raw_prefix_dir) = exe_dir.and_then(Path::parent) {
        if !raw_prefix_dir.as_os_str().is_empty() {
            // On merged-`/usr` distros, `/bin/vdpi-desktop` has parent `/`; map to `/usr`.
            let prefix_dir = if raw_prefix_dir == Path::new("/") {
                Path::new("/usr")
            } else {
                raw_prefix_dir
            };
            // Tauri v2 Linux packages install resources under `/usr/lib/<productName>/`
            // (`vdpi Desktop`) and legacy/custom layouts under `/usr/lib/vdpi-desktop/`.
            push_unique_candidate(
                candidates,
                prefix_dir.join("lib").join("vdpi Desktop").join(bin_name),
            );
            push_unique_candidate(
                candidates,
                prefix_dir
                    .join("lib")
                    .join("vdpi Desktop")
                    .join("resources")
                    .join(bin_name),
            );
            push_unique_candidate(
                candidates,
                prefix_dir.join("lib").join("vdpi-desktop").join(bin_name),
            );
            push_unique_candidate(
                candidates,
                prefix_dir
                    .join("lib")
                    .join("vdpi-desktop")
                    .join("resources")
                    .join(bin_name),
            );
        }
    }

    // Only trust `$APPDIR` when `current_exe` actually resides inside `$APPDIR` so
    // an attacker cannot poison CLI resolution for a standard install via env vars.
    if current_exe_is_inside_appdir(current_exe, appdir) {
        if let Some(app_dir) = appdir.filter(|p| !p.as_os_str().is_empty()) {
            push_unique_candidate(
                candidates,
                app_dir
                    .join("usr")
                    .join("lib")
                    .join("vdpi Desktop")
                    .join(bin_name),
            );
            push_unique_candidate(
                candidates,
                app_dir
                    .join("usr")
                    .join("lib")
                    .join("vdpi Desktop")
                    .join("resources")
                    .join(bin_name),
            );
            push_unique_candidate(
                candidates,
                app_dir
                    .join("usr")
                    .join("lib")
                    .join("vdpi-desktop")
                    .join(bin_name),
            );
            push_unique_candidate(
                candidates,
                app_dir
                    .join("usr")
                    .join("lib")
                    .join("vdpi-desktop")
                    .join("resources")
                    .join(bin_name),
            );
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn build_linux_bundled_cli_candidates(
    current_exe: Option<&Path>,
    resource_dir: Option<&Path>,
    appdir: Option<&Path>,
    bin_name: &str,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let exe_dir = current_exe
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty());

    // 1. Tauri runtime `resource_dir` registered via `set_resource_dir()` from `lib.rs::setup()`.
    if let Some(res_dir) = resource_dir.filter(|p| !p.as_os_str().is_empty()) {
        push_unique_candidate(&mut candidates, res_dir.join(bin_name));
        push_unique_candidate(&mut candidates, res_dir.join("resources").join(bin_name));
    }

    // 2. Linux packaged resource directories (`/usr/lib/vdpi Desktop/`, `$APPDIR/usr/lib/vdpi Desktop/`,
    //    `/usr/lib/vdpi-desktop/`) prioritized ahead of sibling executables so `.deb`/`.rpm`
    //    installs are never shadowed by unrelated binaries in shared FHS bin directories.
    push_linux_packaged_candidates(&mut candidates, current_exe, appdir, bin_name);

    // 3. Direct sibling next to `vdpi-desktop` executable (dev / portable / AppImage layouts),
    //    strictly excluding shared FHS bin dirs (`/usr/bin`, `/bin`, `/usr/local/bin`, etc.).
    if let Some(exe_dir) = exe_dir.filter(|dir| !is_linux_shared_fhs_bin_dir(dir)) {
        push_unique_candidate(&mut candidates, exe_dir.join(bin_name));
        push_unique_candidate(&mut candidates, exe_dir.join("resources").join(bin_name));
    }

    candidates
}

fn build_bundled_cli_candidates_with(
    current_exe: Option<&Path>,
    resource_dir: Option<&Path>,
    appdir: Option<&Path>,
) -> Vec<PathBuf> {
    let bin_name = expected_cli_binary_name();

    #[cfg(target_os = "linux")]
    {
        build_linux_bundled_cli_candidates(current_exe, resource_dir, appdir, bin_name)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = appdir;
        let mut candidates = Vec::new();
        let exe_dir = current_exe
            .and_then(Path::parent)
            .filter(|p| !p.as_os_str().is_empty());

        if let Some(exe_dir) = exe_dir {
            // 1. Direct sibling next to `vdpi-desktop` executable.
            push_unique_candidate(&mut candidates, exe_dir.join(bin_name));
            // 2. Tauri `resources/` subdirectory (NSIS, portable, dev layouts).
            push_unique_candidate(&mut candidates, exe_dir.join("resources").join(bin_name));
        }

        // 3. Tauri runtime `resource_dir` registered via `set_resource_dir()` from `lib.rs::setup()`.
        if let Some(res_dir) = resource_dir.filter(|p| !p.as_os_str().is_empty()) {
            push_unique_candidate(&mut candidates, res_dir.join(bin_name));
            push_unique_candidate(&mut candidates, res_dir.join("resources").join(bin_name));
        }

        // 4. macOS `.app/Contents/MacOS/../Resources/` bundle layouts.
        #[cfg(target_os = "macos")]
        if let Some(contents_dir) = exe_dir.and_then(Path::parent) {
            push_unique_candidate(
                &mut candidates,
                contents_dir.join("Resources").join(bin_name),
            );
            push_unique_candidate(
                &mut candidates,
                contents_dir
                    .join("Resources")
                    .join("resources")
                    .join(bin_name),
            );
        }

        candidates
    }
}

fn build_cli_candidates_with(
    current_exe: Option<&Path>,
    resource_dir: Option<&Path>,
    appdir: Option<&Path>,
    installed_bin: Option<PathBuf>,
) -> Vec<PathBuf> {
    let mut candidates = build_bundled_cli_candidates_with(current_exe, resource_dir, appdir);

    // 6. Standard installed CLI binary path (`vdpi::service::installed_binary_path()`).
    if let Some(installed) = installed_bin {
        push_unique_candidate(&mut candidates, installed);
    }

    // 7. Standard Unix system-wide CLI binary path (`/usr/local/bin/vdpi`).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        push_unique_candidate(
            &mut candidates,
            PathBuf::from(vdpi::service::UNIX_SYSTEM_BIN_PATH),
        );
    }

    candidates
}

#[cfg(test)]
fn build_cli_candidates(
    current_exe: Option<&Path>,
    installed_bin: Option<PathBuf>,
) -> Vec<PathBuf> {
    build_cli_candidates_with(current_exe, None, None, installed_bin)
}

fn resolve_vdpi_cli_from_candidates(candidates: &[PathBuf]) -> Result<PathBuf, String> {
    for candidate in candidates {
        if is_valid_vdpi_cli_candidate(candidate) {
            return Ok(strip_windows_verbatim_prefix(candidate));
        }
    }
    Err(format!(
        "Could not locate the real `{}` CLI engine binary in the application directory, `resources/`, or the installed vdpi binary location.",
        expected_cli_binary_name()
    ))
}

fn resolve_bundled_vdpi_cli_from_candidates(candidates: &[PathBuf]) -> Result<PathBuf, String> {
    for candidate in candidates {
        if is_valid_vdpi_cli_candidate(candidate) {
            return Ok(strip_windows_verbatim_prefix(candidate));
        }
    }
    Err(format!(
        "Bundled `{}` CLI engine binary is missing from the vdpi Desktop package. Reinstall vdpi Desktop, extract all files from the archive, or check antivirus quarantine.",
        expected_cli_binary_name()
    ))
}

/// Resolves ONLY the bundled `vdpi` CLI engine binary shipped inside the vdpi Desktop
/// application package (`vdpi.exe` on Windows, `vdpi` on Unix).
///
/// Unlike [`resolve_vdpi_cli_binary`], this NEVER falls back to user-writable
/// `~/.vdpi/bin/vdpi` or pre-existing system binaries so install, upgrade, and repair
/// operations always execute the exact engine bundled with this desktop build.
pub fn resolve_bundled_vdpi_cli_binary() -> Result<PathBuf, String> {
    let current_exe = std::env::current_exe().ok();
    let resource_dir = RESOURCE_DIR.get().map(PathBuf::as_path);
    let appdir = std::env::var_os("APPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let candidates =
        build_bundled_cli_candidates_with(current_exe.as_deref(), resource_dir, appdir.as_deref());
    resolve_bundled_vdpi_cli_from_candidates(&candidates)
}

/// Returns `true` if a valid bundled `vdpi` CLI sidecar exists inside the application package.
pub fn has_bundled_sidecar() -> bool {
    resolve_bundled_vdpi_cli_binary().is_ok()
}

fn resolve_vdpi_cli_for_elevation_with<FSystem>(
    prefer_system_binary: bool,
    system_candidates: &[PathBuf],
    bundled_candidates: &[PathBuf],
    mut is_verified_system: FSystem,
) -> Result<PathBuf, String>
where
    FSystem: FnMut(&Path) -> bool,
{
    if prefer_system_binary {
        for candidate in system_candidates {
            if is_verified_system(candidate) {
                return Ok(strip_windows_verbatim_prefix(candidate));
            }
        }
    }
    resolve_vdpi_cli_from_candidates(bundled_candidates)
}

/// Resolves the real `vdpi` CLI engine binary (`vdpi.exe` on Windows, `vdpi` on Unix).
///
/// Searches the sibling directory of `std::env::current_exe()`, the Tauri `resources/`
/// and registered `resource_dir` bundle directories, Linux/macOS packaged locations, and
/// `vdpi::service::installed_binary_path()` (plus the system Unix path on macOS/Linux).
/// Verifies every path component is free of symlinks/reparse points and NEVER falls back
/// to `vdpi-desktop`.
pub fn resolve_vdpi_cli_binary() -> Result<PathBuf, String> {
    let current_exe = std::env::current_exe().ok();
    let resource_dir = RESOURCE_DIR.get().map(PathBuf::as_path);
    let appdir = std::env::var_os("APPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let installed = installed_binary_path().ok();
    let candidates = build_cli_candidates_with(
        current_exe.as_deref(),
        resource_dir,
        appdir.as_deref(),
        installed,
    );
    resolve_vdpi_cli_from_candidates(&candidates)
}

/// Resolves the real `vdpi` CLI engine binary for an elevated operation.
///
/// When `prefer_system_binary` is `true` (all non-`install` operations targeting an
/// already-installed system service), verified system-owned binary paths
/// (`/usr/local/bin/vdpi` on Unix, `%ProgramFiles%\vdpi\bin\vdpi.exe` on Windows) are
/// checked FIRST before falling back to bundled application paths (never user-writable
/// `~/.vdpi/bin/vdpi`). When `false` (e.g. `install`), bundled-only application paths
/// are used exclusively. Every candidate undergoes a full ancestor symlink/reparse-point walk.
pub fn resolve_vdpi_cli_binary_for_elevation(prefer_system_binary: bool) -> Result<PathBuf, String> {
    let current_exe = std::env::current_exe().ok();
    let resource_dir = RESOURCE_DIR.get().map(PathBuf::as_path);
    let appdir = std::env::var_os("APPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let system_candidates = build_system_cli_candidates();
    let bundled_candidates =
        build_bundled_cli_candidates_with(current_exe.as_deref(), resource_dir, appdir.as_deref());
    resolve_vdpi_cli_for_elevation_with(
        prefer_system_binary,
        &system_candidates,
        &bundled_candidates,
        is_verified_system_cli_candidate,
    )
}

fn is_config_apply_file_args(args: &[&str]) -> bool {
    args.len() >= 2 && args[0] == "config" && args[1] == "apply-file"
}

fn should_prefer_system_binary_for_elevation(args: &[&str]) -> bool {
    !matches!(args.first().copied(), Some("install" | "packet-driver"))
}

#[cfg(any(target_os = "linux", test))]
fn scrub_linux_appimage_env(cmd: &mut Command) {
    for var in LINUX_SCRUBBED_ENV_VARS {
        cmd.env_remove(var);
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    let Some(mut reader) = pipe else {
        let _ = tx.send(Vec::new());
        return rx;
    };
    let tx_thread = tx.clone();
    let spawn_res = thread::Builder::new()
        .name("vdpi-sidecar-pipe-reader".to_string())
        .spawn(move || {
            let mut retained = Vec::new();
            let mut scratch = [0u8; 4096];
            loop {
                match reader.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(n) => {
                        if retained.len() < MAX_CAPTURE_BYTES {
                            let keep = (MAX_CAPTURE_BYTES - retained.len()).min(n);
                            retained.extend_from_slice(&scratch[..keep]);
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = tx_thread.send(retained);
        });
    if spawn_res.is_err() {
        let _ = tx.send(Vec::new());
    }
    rx
}

fn drain_pipe_with_timeout(rx: &mpsc::Receiver<Vec<u8>>, timeout: Duration) -> Vec<u8> {
    rx.recv_timeout(timeout).unwrap_or_default()
}

fn detach_child_reaper(mut child: Child) {
    let _ = thread::Builder::new()
        .name("vdpi-sidecar-reaper".to_string())
        .spawn(move || {
            let _ = child.wait();
        });
}

#[cfg(any(target_os = "windows", test))]
fn duration_to_wait_ms(dur: Duration) -> u32 {
    if dur.is_zero() {
        return 0;
    }
    dur.as_millis()
        .max(1)
        .min(MAX_NON_INFINITE_WAIT_MS as u128) as u32
}

#[cfg(target_os = "windows")]
fn wait_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        let wait_ms = duration_to_wait_ms(remaining);
        let handle = child.as_raw_handle() as HANDLE;
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            return child.try_wait();
        }
        // SAFETY: `child` is owned and live; `handle` is its valid Win32 process handle,
        // and `wait_ms` is strictly bounded (< INFINITE).
        let wait_res = unsafe { WaitForSingleObject(handle, wait_ms) };
        match wait_res {
            WAIT_OBJECT_0 => return child.wait().map(Some),
            WAIT_TIMEOUT => {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
            }
            _ => {
                let err = unsafe { GetLastError() };
                return Err(std::io::Error::from_raw_os_error(err as i32));
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn wait_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let start = Instant::now();
    loop {
        match child.try_wait()? {
            Some(status) => return Ok(Some(status)),
            None => {
                let elapsed = start.elapsed();
                if elapsed >= timeout {
                    return Ok(None);
                }
                let remaining = timeout.saturating_sub(elapsed);
                thread::sleep(CHILD_POLL_INTERVAL.min(remaining));
            }
        }
    }
}

fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<CapturedOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|err| {
        #[cfg(target_os = "windows")]
        if let Some(msg) = err
            .raw_os_error()
            .and_then(|c| u32::try_from(c).ok())
            .and_then(classify_windows_os_error_message)
        {
            return msg.to_string();
        }
        redact_urls_in_text(&format!("Failed to launch vdpi CLI process: {err}"))
    })?;

    let stdout_rx = spawn_pipe_reader(child.stdout.take());
    let stderr_rx = spawn_pipe_reader(child.stderr.take());

    let status = match wait_child_with_timeout(&mut child, timeout) {
        Ok(Some(status)) => status,
        Ok(None) => {
            match child.kill() {
                Ok(()) => {
                    let reaped = wait_child_with_timeout(&mut child, KILL_WAIT_GRACE)
                        .ok()
                        .flatten()
                        .is_some();
                    if !reaped {
                        detach_child_reaper(child);
                    }
                }
                Err(_) => {
                    // E.g. `PermissionDenied` when attempting to signal setuid `pkexec`
                    // on Linux. Hand `child` to a detached background reaper thread and
                    // return timeout immediately so `action_lock` is never wedged.
                    detach_child_reaper(child);
                }
            }
            return Err(format!(
                "vdpi command timed out after {}s.",
                timeout.as_secs().max(1)
            ));
        }
        Err(err) => {
            let _ = child.kill();
            detach_child_reaper(child);
            return Err(redact_urls_in_text(&format!(
                "Failed while waiting for vdpi process: {err}"
            )));
        }
    };

    // Bounded pipe drain prevents inherited grandchild handles from wedging `action_lock` forever.
    let drain_deadline = Instant::now() + PIPE_DRAIN_TIMEOUT;
    let stdout_bytes = drain_pipe_with_timeout(
        &stdout_rx,
        drain_deadline.saturating_duration_since(Instant::now()),
    );
    let stderr_bytes = drain_pipe_with_timeout(
        &stderr_rx,
        drain_deadline.saturating_duration_since(Instant::now()),
    );

    Ok(CapturedOutput {
        exit_code: status.code(),
        success: status.success(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

fn format_non_zero_detail(label: &str, exit_code: Option<i32>, stdout: &str, stderr: &str) -> String {
    if !stderr.is_empty() {
        stderr.to_string()
    } else if !stdout.is_empty() {
        stdout.to_string()
    } else if let Some(code) = exit_code {
        let raw = code as u32;
        if code < 0 || raw >= 0x10000 {
            format!("{label} exited with status code 0x{raw:08X}.")
        } else {
            format!("{label} exited with status code {code}.")
        }
    } else {
        format!("{label} was terminated before completing.")
    }
}

fn classify_direct_outcome(
    output: &CapturedOutput,
    allow_saved_needs_restart: bool,
) -> SidecarOutcome {
    let stdout = redact_urls_in_text(output.stdout.trim());
    let stderr = redact_urls_in_text(output.stderr.trim());
    if output.success {
        SidecarOutcome::Ok(stdout)
    } else if allow_saved_needs_restart
        && output.exit_code == Some(APPLY_FILE_SAVED_NEEDS_RESTART_EXIT_CODE)
    {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        SidecarOutcome::SavedNeedsRestart(detail)
    } else {
        SidecarOutcome::Err(format_non_zero_detail(
            "vdpi command",
            output.exit_code,
            &stdout,
            &stderr,
        ))
    }
}

fn build_resolved_vdpi_cli_command(bin: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(bin);
    #[cfg(target_os = "windows")]
    {
        // Never inherit a user-writable working directory (especially when already
        // running elevated) to prevent Windows DLL search-order hijacking.
        cmd.current_dir(win_elevate::windows_system32_dir());
    }
    #[cfg(target_os = "linux")]
    scrub_linux_appimage_env(&mut cmd);
    cmd.args(args);
    cmd
}

pub(crate) fn run_resolved_vdpi_cli(
    bin: &Path,
    args: &[&str],
    timeout_secs: u64,
    allow_saved_needs_restart: bool,
) -> SidecarOutcome {
    let mut cmd = build_resolved_vdpi_cli_command(bin, args);
    let timeout = Duration::from_secs(timeout_secs.max(1));

    match run_command_with_timeout(&mut cmd, timeout) {
        Ok(output) => classify_direct_outcome(&output, allow_saved_needs_restart),
        Err(err) => SidecarOutcome::Err(redact_urls_in_text(&err)),
    }
}

/// Runs the resolved `vdpi` CLI binary directly without a console window on Windows,
/// scrubbing AppImage loader/GTK environment variables on Linux, enforcing a bounded
/// timeout, and redacting URLs from captured stdout/stderr.
pub fn run_vdpi_cli(args: &[&str], timeout_secs: u64) -> SidecarOutcome {
    if args.iter().any(|arg| arg.contains('\0')) {
        return SidecarOutcome::Err("vdpi arguments cannot contain NUL characters.".to_string());
    }

    let bin = match resolve_vdpi_cli_binary() {
        Ok(path) => path,
        Err(err) => return SidecarOutcome::Err(err),
    };

    let allow_saved_needs_restart = is_config_apply_file_args(args);
    run_resolved_vdpi_cli(&bin, args, timeout_secs, allow_saved_needs_restart)
}

#[cfg(any(target_os = "windows", test))]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '"' | '\n' | '\r' | '\x0b'))
    {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            c => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_parameters(args: &[&str]) -> Result<String, String> {
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err("Elevated vdpi arguments cannot contain NUL characters.".to_string());
    }
    Ok(args
        .iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" "))
}

#[cfg(any(target_os = "windows", test))]
fn bounded_timeout_ms(timeout_secs: u64) -> u32 {
    timeout_secs
        .max(1)
        .saturating_mul(1000)
        .min(MAX_NON_INFINITE_WAIT_MS) as u32
}

#[cfg(any(target_os = "windows", test))]
fn classify_windows_os_error_message(code: u32) -> Option<&'static str> {
    match code {
        225 => Some(
            "Windows Defender or antivirus blocked launching vdpi.exe (Win32 error 225). Check Windows Security protection history, allow or restore vdpi.exe, or reinstall vdpi Desktop.",
        ),
        226 => Some(
            "Windows Defender or antivirus quarantined or deleted vdpi.exe (Win32 error 226). Restore vdpi.exe from Windows Security quarantine or reinstall vdpi Desktop.",
        ),
        740 => Some(
            "Windows could not elevate vdpi.exe because administrator elevation is blocked or unavailable (Win32 error 740). Sign in with an administrator account or check UAC/policy settings.",
        ),
        786 => Some(
            "Windows security policy blocked elevating vdpi.exe (Win32 error 786). Check Windows Security policy, UAC settings, or contact your system administrator.",
        ),
        1260 => Some(
            "Windows Group Policy, AppLocker, or SmartScreen policy blocked launching vdpi.exe (Win32 error 1260). Allow vdpi Desktop in Windows Security or contact your system administrator.",
        ),
        4551 => Some(
            "Windows Smart App Control or Application Control (WDAC) policy blocked launching vdpi.exe (Win32 error 4551). Allow vdpi Desktop in Windows Security or contact your system administrator.",
        ),
        5 => Some(
            "Access denied when launching vdpi.exe (Win32 error 5). Check antivirus exclusions, file permissions, or administrator rights.",
        ),
        2 => Some(
            "Bundled vdpi.exe could not be found (Win32 error 2). Reinstall vdpi Desktop, extract all files from the zip, or check Windows Security quarantine.",
        ),
        3 => Some(
            "Bundled vdpi.exe path could not be found (Win32 error 3). Reinstall vdpi Desktop, extract all files from the zip, or check Windows Security quarantine.",
        ),
        _ => None,
    }
}

#[cfg(any(target_os = "windows", test))]
fn classify_windows_launch_error(code: u32) -> SidecarOutcome {
    if code == WIN32_ERROR_CANCELLED {
        return SidecarOutcome::Cancelled;
    }
    if let Some(msg) = classify_windows_os_error_message(code) {
        return SidecarOutcome::Err(msg.to_string());
    }
    SidecarOutcome::Err(format!(
        "Failed to launch elevated vdpi command (Win32 error {code})."
    ))
}

#[cfg(any(target_os = "windows", test))]
fn classify_windows_elevated_exit(
    exit_code: u32,
    params: &str,
    allow_saved_needs_restart: bool,
) -> Result<SidecarOutcome, vdpi_packet::driver::PacketDriverRestartRequired> {
    if params == "packet-driver remove"
        && exit_code == vdpi_packet::driver::PACKET_DRIVER_RESTART_EXIT_CODE as u32
    {
        Err(vdpi_packet::driver::PacketDriverRestartRequired)
    } else {
        Ok(classify_windows_exit_code(exit_code, allow_saved_needs_restart))
    }
}

#[cfg(any(target_os = "windows", test))]
fn classify_windows_exit_code(exit_code: u32, allow_saved_needs_restart: bool) -> SidecarOutcome {
    match exit_code {
        0 => SidecarOutcome::Ok(String::new()),
        code if allow_saved_needs_restart
            && code == APPLY_FILE_SAVED_NEEDS_RESTART_EXIT_CODE as u32 =>
        {
            SidecarOutcome::SavedNeedsRestart(String::new())
        }
        WIN32_ERROR_CANCELLED => SidecarOutcome::Cancelled,
        code if code >= 0x10000 => SidecarOutcome::Err(format!(
            "Elevated vdpi command failed with exit code 0x{code:08X}."
        )),
        code => SidecarOutcome::Err(format!(
            "Elevated vdpi command failed with exit code {code}."
        )),
    }
}

#[cfg(any(target_os = "windows", test))]
fn resolve_windows_system32_dir_from(
    api_system_dir: Option<PathBuf>,
    system_root: Option<&OsStr>,
    windir: Option<&OsStr>,
) -> PathBuf {
    if let Some(dir) = api_system_dir.filter(|p| !p.as_os_str().is_empty()) {
        return strip_windows_verbatim_prefix(&dir);
    }
    for candidate in [system_root, windir].into_iter().flatten() {
        if candidate.is_empty() {
            continue;
        }
        let path = strip_windows_verbatim_prefix(&PathBuf::from(candidate));
        if !path.components().any(|c| matches!(c, Component::ParentDir)) {
            return path.join("System32");
        }
    }
    PathBuf::from(r"C:\Windows\System32")
}

#[cfg(target_os = "windows")]
mod win_elevate {
    use std::ffi::{c_void, OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, BOOL, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use vdpi::update::strip_windows_verbatim_prefix;

    use super::{
        bounded_timeout_ms, build_windows_parameters, classify_windows_elevated_exit,
        classify_windows_exit_code, classify_windows_launch_error, resolve_windows_system32_dir_from,
        SidecarOutcome,
    };

    const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
    const S_OK: i32 = 0;
    const S_FALSE: i32 = 1;

    #[cfg_attr(target_arch = "x86", repr(C, packed(1)))]
    #[cfg_attr(not(target_arch = "x86"), repr(C))]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: HANDLE,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: HANDLE,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: HANDLE,
        dw_hot_key: u32,
        h_icon_or_monitor: HANDLE,
        h_process: HANDLE,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> BOOL;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *const c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
    }

    struct ComStaGuard {
        should_uninit: bool,
    }

    impl ComStaGuard {
        fn init() -> Self {
            // SAFETY: `CoInitializeEx` with NULL reserved pointer and STA flags is safe to call
            // on any thread; `CoUninitialize` is invoked on Drop iff it returns S_OK or S_FALSE.
            let hr = unsafe {
                CoInitializeEx(
                    ptr::null(),
                    COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
                )
            };
            Self {
                should_uninit: hr == S_OK || hr == S_FALSE,
            }
        }
    }

    impl Drop for ComStaGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matches a preceding successful `CoInitializeEx` (S_OK or S_FALSE) on this thread.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    struct ProcessHandleGuard(HANDLE);

    impl Drop for ProcessHandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` is an owned Win32 process handle returned by `ShellExecuteExW`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn encode_wide_nul(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn query_windows_system32_dir() -> Option<PathBuf> {
        let mut buf = vec![0u16; 260];
        // SAFETY: `buf` is a writable UTF-16 buffer of length `buf.len()`.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            return None;
        }
        if len >= buf.len() {
            buf.resize(len + 1, 0);
            // SAFETY: resized `buf` is large enough for the returned path + NUL terminator.
            let len2 = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
            if len2 == 0 || len2 >= buf.len() {
                return None;
            }
            buf.truncate(len2);
        } else {
            buf.truncate(len);
        }
        Some(PathBuf::from(OsString::from_wide(&buf)))
    }

    pub(super) fn windows_system32_dir() -> PathBuf {
        static CACHED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        CACHED
            .get_or_init(|| {
                resolve_windows_system32_dir_from(
                    query_windows_system32_dir(),
                    std::env::var_os("SystemRoot").as_deref(),
                    std::env::var_os("WINDIR").as_deref(),
                )
            })
            .clone()
    }

    fn run_elevated_on_sta_thread(
        clean_bin: &Path,
        params: &str,
        timeout_secs: u64,
        allow_saved_needs_restart: bool,
    ) -> Result<SidecarOutcome, vdpi_packet::driver::PacketDriverRestartRequired> {
        // Initialize COM STA as documented by Microsoft for `ShellExecuteExW`.
        let _com_guard = ComStaGuard::init();

        // Always set elevated working directory to `%SystemRoot%\System32` (never a
        // user-writable application or temp directory) to prevent DLL search-order hijacking.
        let work_dir = windows_system32_dir();

        let verb_wide = encode_wide_nul(OsStr::new("runas"));
        let file_wide = encode_wide_nul(clean_bin.as_os_str());
        let params_wide = encode_wide_nul(OsStr::new(params));
        let dir_wide = encode_wide_nul(work_dir.as_os_str());

        let mut info = ShellExecuteInfoW {
            cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            hwnd: 0,
            lp_verb: verb_wide.as_ptr(),
            lp_file: file_wide.as_ptr(),
            lp_parameters: if params.is_empty() {
                ptr::null()
            } else {
                params_wide.as_ptr()
            },
            lp_directory: dir_wide.as_ptr(),
            n_show: SW_HIDE,
            h_inst_app: 0,
            lp_id_list: ptr::null_mut(),
            lp_class: ptr::null(),
            hkey_class: 0,
            dw_hot_key: 0,
            h_icon_or_monitor: 0,
            h_process: 0,
        };

        // SAFETY: `info` and all NUL-terminated UTF-16 buffers outlive `ShellExecuteExW`.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Ok(classify_windows_launch_error(err));
        }

        if info.h_process == 0 {
            return Ok(SidecarOutcome::Err(
                "Elevated vdpi launch did not return a process handle.".to_string(),
            ));
        }

        let process = ProcessHandleGuard(info.h_process);
        let wait_ms = bounded_timeout_ms(timeout_secs);
        // SAFETY: `process.0` is a valid Win32 process handle; `wait_ms` is strictly bounded (< INFINITE).
        let wait_res = unsafe { WaitForSingleObject(process.0, wait_ms) };

        match wait_res {
            WAIT_OBJECT_0 => {
                let mut exit_code: u32 = 0;
                // SAFETY: `process.0` is valid and signaled; `exit_code` is a valid out-pointer.
                let got_exit = unsafe { GetExitCodeProcess(process.0, &mut exit_code) };
                if got_exit == 0 {
                    let err = unsafe { GetLastError() };
                    return Ok(SidecarOutcome::Err(format!(
                        "Failed to read elevated vdpi exit code (Win32 error {err})."
                    )));
                }
                classify_windows_elevated_exit(exit_code, params, allow_saved_needs_restart)
            }
            WAIT_TIMEOUT => {
                // Best-effort termination; may return ACCESS_DENIED from medium IL to elevated IL.
                unsafe {
                    let _ = TerminateProcess(process.0, 1);
                }
                Ok(SidecarOutcome::Err(format!(
                    "Elevated vdpi command timed out after {}s.",
                    timeout_secs.max(1)
                )))
            }
            other => {
                let err = unsafe { GetLastError() };
                Ok(SidecarOutcome::Err(format!(
                    "Waiting for elevated vdpi command failed (result {other}, Win32 error {err})."
                )))
            }
        }
    }

    pub(super) fn run_elevated(bin: &Path, args: &[&str], timeout_secs: u64, allow_saved_needs_restart: bool) -> SidecarOutcome {
        run_elevated_checked(bin, args, timeout_secs, allow_saved_needs_restart)
            .unwrap_or_else(|err| SidecarOutcome::Err(err.to_string()))
    }

    pub(super) fn run_elevated_checked(
        bin: &Path,
        args: &[&str],
        timeout_secs: u64,
        allow_saved_needs_restart: bool,
    ) -> Result<SidecarOutcome, vdpi_packet::driver::PacketDriverRestartRequired> {
        let params = match build_windows_parameters(args) {
            Ok(p) => p,
            Err(err) => return Ok(SidecarOutcome::Err(err)),
        };
        let clean_bin = strip_windows_verbatim_prefix(bin);

        // Run COM STA initialization + `ShellExecuteExW` on a dedicated short-lived OS
        // thread instead of a reused Tokio blocking worker thread that may already be
        // initialized as COM MTA (`RPC_E_CHANGED_MODE`).
        let handle = match std::thread::Builder::new()
            .name("vdpi-win-elevate".to_string())
            .spawn(move || {
                run_elevated_on_sta_thread(
                    &clean_bin,
                    &params,
                    timeout_secs,
                    allow_saved_needs_restart,
                )
            }) {
            Ok(h) => h,
            Err(err) => {
                return Ok(SidecarOutcome::Err(format!(
                    "Failed to spawn elevation helper thread: {err}"
                )));
            }
        };

        match handle.join() {
            Ok(outcome) => outcome,
            Err(_) => Ok(SidecarOutcome::Err(
                "Elevated vdpi helper thread panicked before completing.".to_string(),
            )),
        }
    }

    fn spawn_elevated_detached_on_sta_thread(clean_bin: &Path, params: &str) -> SidecarOutcome {
        let _com_guard = ComStaGuard::init();
        let work_dir = windows_system32_dir();

        let verb_wide = encode_wide_nul(OsStr::new("runas"));
        let file_wide = encode_wide_nul(clean_bin.as_os_str());
        let params_wide = encode_wide_nul(OsStr::new(params));
        let dir_wide = encode_wide_nul(work_dir.as_os_str());

        let mut info = ShellExecuteInfoW {
            cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            hwnd: 0,
            lp_verb: verb_wide.as_ptr(),
            lp_file: file_wide.as_ptr(),
            lp_parameters: if params.is_empty() {
                ptr::null()
            } else {
                params_wide.as_ptr()
            },
            lp_directory: dir_wide.as_ptr(),
            n_show: SW_HIDE,
            h_inst_app: 0,
            lp_id_list: ptr::null_mut(),
            lp_class: ptr::null(),
            hkey_class: 0,
            dw_hot_key: 0,
            h_icon_or_monitor: 0,
            h_process: 0,
        };

        // SAFETY: `info` and all NUL-terminated UTF-16 buffers outlive `ShellExecuteExW`.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return classify_windows_launch_error(err);
        }

        if info.h_process == 0 {
            return SidecarOutcome::Err(
                "Elevated vdpi launch did not return a process handle.".to_string(),
            );
        }

        let process = ProcessHandleGuard(info.h_process);
        // Briefly observe whether the detached engine exits immediately with an error.
        let wait_res = unsafe { WaitForSingleObject(process.0, 350) };
        if wait_res == WAIT_OBJECT_0 {
            let mut exit_code: u32 = 0;
            let got_exit = unsafe { GetExitCodeProcess(process.0, &mut exit_code) };
            if got_exit != 0 {
                return classify_windows_exit_code(exit_code, false);
            }
            return SidecarOutcome::Err(
                "Temporary vdpi session exited immediately after launch.".to_string(),
            );
        }
        SidecarOutcome::Ok(String::new())
    }

    pub(super) fn spawn_elevated_detached(bin: &Path, args: &[&str]) -> SidecarOutcome {
        let params = match build_windows_parameters(args) {
            Ok(p) => p,
            Err(err) => return SidecarOutcome::Err(err),
        };
        let clean_bin = strip_windows_verbatim_prefix(bin);
        let handle = match std::thread::Builder::new()
            .name("vdpi-win-session".to_string())
            .spawn(move || spawn_elevated_detached_on_sta_thread(&clean_bin, &params))
        {
            Ok(h) => h,
            Err(err) => {
                return SidecarOutcome::Err(format!(
                    "Failed to spawn elevation helper thread: {err}"
                ));
            }
        };
        match handle.join() {
            Ok(outcome) => outcome,
            Err(_) => SidecarOutcome::Err(
                "Elevated vdpi helper thread panicked before completing.".to_string(),
            ),
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn shell_escape_posix_single_quote(arg: &str) -> Result<String, String> {
    if arg.contains('\0') {
        return Err("Shell arguments cannot contain NUL characters.".to_string());
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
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
fn build_posix_shell_command_with_caller_ids(
    bin: &Path,
    args: &[&str],
    caller_ids: Option<(u32, u32)>,
) -> Result<String, String> {
    let bin_str = bin
        .to_str()
        .ok_or_else(|| "vdpi binary path is not valid UTF-8.".to_string())?;
    let mut parts = Vec::with_capacity(args.len() + 4);
    if let Some((uid, gid)) = caller_ids {
        if uid != 0 {
            parts.push("/usr/bin/env".to_string());
            parts.push(format!("SUDO_UID={uid}"));
            if gid != 0 {
                parts.push(format!("SUDO_GID={gid}"));
            }
        }
    }
    parts.push(shell_escape_posix_single_quote(bin_str)?);
    for arg in args {
        parts.push(shell_escape_posix_single_quote(arg)?);
    }
    Ok(parts.join(" "))
}

#[cfg(any(target_os = "macos", test))]
fn escape_applescript_string(input: &str) -> Result<String, String> {
    if input.contains('\0') {
        return Err("AppleScript command cannot contain NUL characters.".to_string());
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
fn build_osascript_elevation_script_with_caller_ids(
    bin: &Path,
    args: &[&str],
    caller_ids: Option<(u32, u32)>,
) -> Result<String, String> {
    let shell_cmd = build_posix_shell_command_with_caller_ids(bin, args, caller_ids)?;
    let escaped = escape_applescript_string(&shell_cmd)?;
    Ok(format!(
        "do shell script \"{escaped}\" with prompt \"{MACOS_ELEVATION_PROMPT}\" with administrator privileges"
    ))
}

#[cfg(any(target_os = "macos", test))]
fn build_osascript_elevation_script(bin: &Path, args: &[&str]) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    let caller_ids = {
        // SAFETY: POSIX `getuid(2)` and `getgid(2)` are always safe to call and never fail.
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        (uid != 0).then_some((uid, gid))
    };
    #[cfg(not(target_os = "macos"))]
    let caller_ids: Option<(u32, u32)> = None;

    build_osascript_elevation_script_with_caller_ids(bin, args, caller_ids)
}

#[cfg(any(target_os = "macos", test))]
fn contains_standalone_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let tok_len = token.len();
    let mut start = 0usize;
    while let Some(rel_idx) = haystack[start..].find(token) {
        let idx = start + rel_idx;
        let end = idx + tok_len;
        let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

#[cfg(any(target_os = "macos", test))]
fn osascript_stderr_has_exit_code(stderr: &str, code: i32) -> bool {
    let trimmed = stderr.trim_end();
    let suffix = format!("({code})");
    if !trimmed.ends_with(&suffix) {
        return false;
    }
    let prefix_len = trimmed.len() - suffix.len();
    prefix_len == 0 || trimmed.as_bytes()[prefix_len - 1].is_ascii_whitespace()
}

#[cfg(any(target_os = "macos", test))]
fn classify_osascript_outcome(
    output: &CapturedOutput,
    allow_saved_needs_restart: bool,
) -> SidecarOutcome {
    let stdout = redact_urls_in_text(output.stdout.trim());
    let stderr = redact_urls_in_text(output.stderr.trim());
    if output.success {
        return SidecarOutcome::Ok(stdout);
    }

    let lower_err = stderr.to_ascii_lowercase();
    if lower_err.contains("user canceled")
        || lower_err.contains("user cancelled")
        || contains_standalone_token(&stderr, "-128")
    {
        return SidecarOutcome::Cancelled;
    }

    if allow_saved_needs_restart
        && (output.exit_code == Some(APPLY_FILE_SAVED_NEEDS_RESTART_EXIT_CODE)
            || osascript_stderr_has_exit_code(&stderr, APPLY_FILE_SAVED_NEEDS_RESTART_EXIT_CODE))
    {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return SidecarOutcome::SavedNeedsRestart(detail);
    }

    SidecarOutcome::Err(format_non_zero_detail(
        "Elevated vdpi command",
        output.exit_code,
        &stdout,
        &stderr,
    ))
}

#[cfg(any(target_os = "linux", test))]
fn is_appimage_fuse_path(path: &Path, appdir: Option<&Path>) -> bool {
    if let Some(app_dir) = appdir.filter(|p| !p.as_os_str().is_empty()) {
        if path.starts_with(app_dir) {
            return true;
        }
        if let (Ok(canon_path), Ok(canon_app)) = (fs::canonicalize(path), fs::canonicalize(app_dir))
        {
            if canon_path.starts_with(&canon_app) {
                return true;
            }
        }
    }
    path.components().any(|comp| {
        matches!(
            comp,
            Component::Normal(seg) if seg.to_str().is_some_and(|s| s.starts_with(".mount_"))
        )
    })
}

#[cfg(any(target_os = "linux", all(unix, test)))]
struct StagedExecutableGuard {
    bin_path: Option<PathBuf>,
    exec_dir: Option<PathBuf>,
}

#[cfg(any(target_os = "linux", all(unix, test)))]
impl StagedExecutableGuard {
    fn path(&self) -> &Path {
        self.bin_path
            .as_deref()
            .expect("StagedExecutableGuard path accessed before initialization")
    }
}

#[cfg(any(target_os = "linux", all(unix, test)))]
impl Drop for StagedExecutableGuard {
    fn drop(&mut self) {
        if let Some(ref bin) = self.bin_path {
            let _ = fs::remove_file(bin);
        }
        if let Some(ref dir) = self.exec_dir {
            let _ = fs::remove_dir(dir);
        }
    }
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn stage_executable_copy_in(
    source_bin: &Path,
    base_dir: &Path,
    dir_prefix: &str,
) -> Result<StagedExecutableGuard, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    if !is_valid_vdpi_cli_candidate(source_bin) {
        return Err("Refusing to stage an invalid or symlinked vdpi binary.".to_string());
    }

    reject_parent_dir_traversal(base_dir)?;
    let roots = user_home_and_config_roots();
    check_ancestors_under_roots(base_dir, &roots)?;
    let is_root_base = is_filesystem_or_known_root(base_dir, &roots);
    let base_existed = if is_root_base {
        base_dir.is_dir()
    } else {
        platform_fs::verify_dir_not_symlink(base_dir)?
    };

    if !base_existed {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(base_dir).map_err(|err| {
            format!(
                "Failed to create runtime staging directory {}: {err}",
                base_dir.display()
            )
        })?;
        check_ancestors_under_roots(base_dir, &roots)?;
        if !is_root_base {
            if !platform_fs::verify_dir_not_symlink(base_dir)? {
                return Err(format!(
                    "Runtime staging directory disappeared after creation: {}",
                    base_dir.display()
                ));
            }
            fs::set_permissions(base_dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
                format!(
                    "Failed to set 0700 permissions on runtime staging directory {}: {err}",
                    base_dir.display()
                )
            })?;
        }
    }

    let mut src_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source_bin)
        .map_err(|err| format!("Failed to open bundled vdpi binary for staging: {err}"))?;
    let src_meta = src_file
        .metadata()
        .map_err(|err| format!("Failed to inspect bundled vdpi binary metadata: {err}"))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_file() || src_meta.len() == 0 {
        return Err("Bundled vdpi binary is not a valid non-empty regular file.".to_string());
    }
    let expected_len = src_meta.len();

    let pid = std::process::id();
    let ts_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    for _ in 0..16 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let token = unique_temp_token(pid, seq, ts_nanos);
        let exec_dir = base_dir.join(format!("{dir_prefix}{token}"));

        let mut dir_builder = fs::DirBuilder::new();
        dir_builder.mode(0o700);
        match dir_builder.create(&exec_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "Failed to create exclusive staging directory {}: {err}",
                    exec_dir.display()
                ));
            }
        }

        let mut guard = StagedExecutableGuard {
            bin_path: None,
            exec_dir: Some(exec_dir.clone()),
        };

        if !platform_fs::verify_dir_not_symlink(&exec_dir)? {
            return Err(format!(
                "Exclusive staging directory disappeared after creation: {}",
                exec_dir.display()
            ));
        }
        fs::set_permissions(&exec_dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            format!(
                "Failed to set 0700 permissions on staging directory {}: {err}",
                exec_dir.display()
            )
        })?;

        let staged_bin = exec_dir.join("vdpi");
        let mut dst_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&staged_bin)
            .map_err(|err| {
                format!(
                    "Failed to create staged vdpi binary {}: {err}",
                    staged_bin.display()
                )
            })?;
        guard.bin_path = Some(staged_bin.clone());

        platform_fs::verify_opened_regular_file(&dst_file, &staged_bin)?;
        dst_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|err| {
                format!(
                    "Failed to set 0700 permissions on staged vdpi binary {}: {err}",
                    staged_bin.display()
                )
            })?;

        let copied = std::io::copy(&mut src_file, &mut dst_file).map_err(|err| {
            format!(
                "Failed to copy bundled vdpi binary to {}: {err}",
                staged_bin.display()
            )
        })?;
        if copied != expected_len {
            return Err(format!(
                "Staged vdpi binary size mismatch (expected {expected_len} bytes, copied {copied})."
            ));
        }
        dst_file.sync_all().map_err(|err| {
            format!(
                "Failed to flush staged vdpi binary {}: {err}",
                staged_bin.display()
            )
        })?;
        drop(dst_file);

        let staged_meta = fs::symlink_metadata(&staged_bin).map_err(|err| {
            format!(
                "Failed to verify staged vdpi binary {}: {err}",
                staged_bin.display()
            )
        })?;
        if staged_meta.file_type().is_symlink()
            || !staged_meta.is_file()
            || staged_meta.len() != expected_len
            || (staged_meta.permissions().mode() & 0o777) != 0o700
            || !is_valid_vdpi_cli_candidate(&staged_bin)
        {
            return Err("Staged vdpi binary failed integrity verification.".to_string());
        }

        return Ok(guard);
    }

    Err(format!(
        "Failed to allocate a unique staging directory in {}.",
        base_dir.display()
    ))
}

#[cfg(target_os = "linux")]
fn stage_appimage_binary_for_pkexec(
    source_bin: &Path,
    appdir: Option<&Path>,
) -> Result<StagedExecutableGuard, String> {
    if let Ok(root) = vdpi::service::vdpi_root_dir() {
        let runtime_dir = root.join("runtime");
        if !is_appimage_fuse_path(&runtime_dir, appdir) {
            if let Ok(guard) = stage_executable_copy_in(source_bin, &runtime_dir, "exec-") {
                return Ok(guard);
            }
        }
    }
    stage_executable_copy_in(source_bin, Path::new("/tmp"), "vdpi-exec-")
}

#[cfg(any(target_os = "linux", test))]
fn resolve_pkexec_from_candidates(candidates: &[PathBuf]) -> Result<PathBuf, String> {
    for candidate in candidates {
        if candidate.file_name().and_then(OsStr::to_str) != Some("pkexec") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(candidate) else {
            continue;
        };
        if !meta.file_type().is_symlink() && meta.is_file() {
            return Ok(candidate.clone());
        }
    }
    Err("Polkit helper (`pkexec`) was not found at /usr/bin/pkexec or /bin/pkexec.".to_string())
}

#[cfg(any(target_os = "linux", test))]
fn classify_pkexec_outcome(
    output: &CapturedOutput,
    allow_saved_needs_restart: bool,
) -> SidecarOutcome {
    let stdout = redact_urls_in_text(output.stdout.trim());
    let stderr = redact_urls_in_text(output.stderr.trim());
    if output.success {
        return SidecarOutcome::Ok(stdout);
    }

    let lower_err = stderr.to_ascii_lowercase();
    if output.exit_code == Some(126)
        || (output.exit_code == Some(127)
            && (lower_err.contains("dismissed")
                || lower_err.contains("canceled")
                || lower_err.contains("cancelled")))
    {
        return SidecarOutcome::Cancelled;
    }

    if output.exit_code == Some(127) && lower_err.contains("no authentication agent") {
        return SidecarOutcome::Err(
            "No Polkit authentication agent is running in this desktop session (pkexec exit 127). Start a Polkit agent (such as polkit-gnome or lxqt-policykit) or run `sudo vdpi ...` from a terminal.".to_string(),
        );
    }

    if allow_saved_needs_restart
        && output.exit_code == Some(APPLY_FILE_SAVED_NEEDS_RESTART_EXIT_CODE)
    {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return SidecarOutcome::SavedNeedsRestart(detail);
    }

    SidecarOutcome::Err(format_non_zero_detail(
        "Elevated vdpi command",
        output.exit_code,
        &stdout,
        &stderr,
    ))
}

#[cfg(any(target_os = "linux", test))]
fn build_pkexec_command(pkexec: &Path, exec_bin: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(pkexec);
    scrub_linux_appimage_env(&mut cmd);
    // Force untranslated English diagnostics from `pkexec` so exit-127 reason matching
    // ("dismissed", "no authentication agent") works reliably in non-English locales.
    // Remove `LC_ALL` and `LANGUAGE` because GNU gettext gives them precedence over
    // `LC_MESSAGES`.
    cmd.env_remove("LC_ALL")
        .env_remove("LANGUAGE")
        .env("LC_MESSAGES", "C");
    cmd.arg(exec_bin).args(args);
    cmd
}

fn run_resolved_vdpi_cli_elevated(
    bin: &Path,
    args: &[&str],
    timeout_secs: u64,
    allow_saved_needs_restart: bool,
) -> SidecarOutcome {
    #[cfg(target_os = "windows")]
    {
        if vdpi::platform::windows_service::is_elevated() {
            return run_resolved_vdpi_cli(bin, args, timeout_secs, allow_saved_needs_restart);
        }
        win_elevate::run_elevated(bin, args, timeout_secs, allow_saved_needs_restart)
    }

    #[cfg(target_os = "macos")]
    {
        if vdpi::service::is_unix_root() {
            return run_resolved_vdpi_cli(bin, args, timeout_secs, allow_saved_needs_restart);
        }
        let script = match build_osascript_elevation_script(bin, args) {
            Ok(s) => s,
            Err(err) => return SidecarOutcome::Err(err),
        };
        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.arg("-e").arg(&script);
        let timeout = Duration::from_secs(timeout_secs.max(1));
        match run_command_with_timeout(&mut cmd, timeout) {
            Ok(output) => classify_osascript_outcome(&output, allow_saved_needs_restart),
            Err(err) => SidecarOutcome::Err(redact_urls_in_text(&err)),
        }
    }

    #[cfg(target_os = "linux")]
    {
        if vdpi::service::is_unix_root() {
            return run_resolved_vdpi_cli(bin, args, timeout_secs, allow_saved_needs_restart);
        }

        let current_exe = std::env::current_exe().ok();
        let appdir = std::env::var_os("APPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|dir| {
                current_exe_is_inside_appdir(current_exe.as_deref(), Some(dir.as_path()))
            });
        let _staged_guard;
        let exec_bin = if !is_verified_system_cli_candidate(bin)
            && is_appimage_fuse_path(bin, appdir.as_deref())
        {
            let guard = match stage_appimage_binary_for_pkexec(bin, appdir.as_deref()) {
                Ok(g) => g,
                Err(err) => return SidecarOutcome::Err(redact_urls_in_text(&err)),
            };
            let staged_path = guard.path().to_path_buf();
            _staged_guard = Some(guard);
            staged_path
        } else {
            _staged_guard = None;
            bin.to_path_buf()
        };

        let pkexec_candidates: Vec<PathBuf> =
            PKEXEC_CANDIDATES.iter().map(PathBuf::from).collect();
        let pkexec = match resolve_pkexec_from_candidates(&pkexec_candidates) {
            Ok(path) => path,
            Err(err) => return SidecarOutcome::Err(err),
        };
        let mut cmd = build_pkexec_command(&pkexec, &exec_bin, args);
        let timeout = Duration::from_secs(timeout_secs.max(1));
        match run_command_with_timeout(&mut cmd, timeout) {
            Ok(output) => classify_pkexec_outcome(&output, allow_saved_needs_restart),
            Err(err) => SidecarOutcome::Err(redact_urls_in_text(&err)),
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        run_resolved_vdpi_cli(bin, args, timeout_secs, allow_saved_needs_restart)
    }
}

fn run_bundled_vdpi_cli_with<FResolve, FExec>(
    args: &[&str],
    elevated: bool,
    timeout_secs: u64,
    resolve_bundled: FResolve,
    exec_resolved: FExec,
) -> SidecarOutcome
where
    FResolve: FnOnce() -> Result<PathBuf, String>,
    FExec: FnOnce(&Path, &[&str], bool, u64, bool) -> SidecarOutcome,
{
    if args.iter().any(|arg| arg.contains('\0')) {
        return SidecarOutcome::Err("vdpi arguments cannot contain NUL characters.".to_string());
    }

    let bin = match resolve_bundled() {
        Ok(path) => path,
        Err(err) => return SidecarOutcome::Err(err),
    };

    let allow_saved_needs_restart = is_config_apply_file_args(args);
    exec_resolved(&bin, args, elevated, timeout_secs, allow_saved_needs_restart)
}

/// Result of spawning a detached temporary ("Run for now") `vdpi` session.
#[derive(Debug)]
pub enum SpawnSessionOutcome {
    /// Detached engine process launched cleanly; `child` is present when spawned directly
    /// without OS elevation.
    Started(Option<Child>),
    /// User cancelled the OS elevation prompt.
    Cancelled,
    /// Launch failed; contains URL-redacted diagnostic text.
    Err(String),
}

/// Spawns the bundled `vdpi` CLI binary for a temporary ("Run for now") session that
/// runs until its `--stop-file` sentinel is created or `--parent-pid` exits.
pub fn spawn_bundled_vdpi_session(args: &[&str], elevated: bool) -> SpawnSessionOutcome {
    if args.iter().any(|arg| arg.contains('\0')) {
        return SpawnSessionOutcome::Err("vdpi arguments cannot contain NUL characters.".to_string());
    }

    let bin = match resolve_bundled_vdpi_cli_binary() {
        Ok(path) => path,
        Err(err) => return SpawnSessionOutcome::Err(err),
    };

    let spawn_direct = |exec_bin: &Path| -> SpawnSessionOutcome {
        let mut cmd = Command::new(exec_bin);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        match cmd.spawn() {
            Ok(mut child) => {
                std::thread::sleep(Duration::from_millis(250));
                if let Ok(Some(status)) = child.try_wait() {
                    return SpawnSessionOutcome::Err(format!(
                        "Temporary vdpi session exited immediately (status: {status})."
                    ));
                }
                SpawnSessionOutcome::Started(Some(child))
            }
            Err(err) => SpawnSessionOutcome::Err(redact_urls_in_text(&format!(
                "Failed to start temporary vdpi session: {err}"
            ))),
        }
    };

    if !elevated {
        return spawn_direct(&bin);
    }

    #[cfg(target_os = "windows")]
    {
        if vdpi::platform::windows_service::is_elevated() {
            return spawn_direct(&bin);
        }
        match win_elevate::spawn_elevated_detached(&bin, args) {
            SidecarOutcome::Ok(_) | SidecarOutcome::SavedNeedsRestart(_) => {
                SpawnSessionOutcome::Started(None)
            }
            SidecarOutcome::Cancelled => SpawnSessionOutcome::Cancelled,
            SidecarOutcome::Err(err) => SpawnSessionOutcome::Err(err),
        }
    }

    #[cfg(target_os = "macos")]
    {
        if vdpi::service::is_unix_root() {
            return spawn_direct(&bin);
        }
        let caller_ids = unsafe { Some((libc::geteuid(), libc::getegid())) };
        let shell_cmd = match build_posix_shell_command_with_caller_ids(&bin, args, caller_ids) {
            Ok(s) => s,
            Err(err) => return SpawnSessionOutcome::Err(err),
        };
        let detached_cmd = format!("nohup {shell_cmd} >/dev/null 2>&1 &");
        let escaped_cmd = detached_cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let escaped_prompt = MACOS_ELEVATION_PROMPT
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let script = format!(
            "do shell script \"{escaped_cmd}\" with administrator privileges with prompt \"{escaped_prompt}\""
        );
        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.arg("-e").arg(&script);
        match run_command_with_timeout(&mut cmd, Duration::from_secs(60)) {
            Ok(output) => match classify_osascript_outcome(&output, false) {
                SidecarOutcome::Ok(_) | SidecarOutcome::SavedNeedsRestart(_) => {
                    SpawnSessionOutcome::Started(None)
                }
                SidecarOutcome::Cancelled => SpawnSessionOutcome::Cancelled,
                SidecarOutcome::Err(err) => SpawnSessionOutcome::Err(err),
            },
            Err(err) => SpawnSessionOutcome::Err(redact_urls_in_text(&err)),
        }
    }

    #[cfg(target_os = "linux")]
    {
        if vdpi::service::is_unix_root() {
            return spawn_direct(&bin);
        }
        let current_exe = std::env::current_exe().ok();
        let appdir = std::env::var_os("APPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|dir| {
                current_exe_is_inside_appdir(current_exe.as_deref(), Some(dir.as_path()))
            });
        let exec_bin = if !is_verified_system_cli_candidate(&bin)
            && is_appimage_fuse_path(&bin, appdir.as_deref())
        {
            match stage_appimage_binary_for_pkexec(&bin, appdir.as_deref()) {
                Ok(guard) => {
                    // Keep the staged executable alive for the temporary session; the
                    // parent session directory is cleaned on next startup sweep.
                    let staged = guard.path().to_path_buf();
                    std::mem::forget(guard);
                    staged
                }
                Err(err) => return SpawnSessionOutcome::Err(redact_urls_in_text(&err)),
            }
        } else {
            bin.clone()
        };
        let pkexec_candidates: Vec<PathBuf> =
            PKEXEC_CANDIDATES.iter().map(PathBuf::from).collect();
        let pkexec = match resolve_pkexec_from_candidates(&pkexec_candidates) {
            Ok(path) => path,
            Err(err) => return SpawnSessionOutcome::Err(err),
        };
        let mut cmd = Command::new(&pkexec);
        scrub_linux_appimage_env(&mut cmd);
        cmd.env_remove("LC_ALL")
            .env_remove("LANGUAGE")
            .env("LC_MESSAGES", "C");
        cmd.arg("/bin/sh")
            .arg("-c")
            .arg("nohup \"$@\" >/dev/null 2>&1 &")
            .arg("_")
            .arg(&exec_bin)
            .args(args);
        match run_command_with_timeout(&mut cmd, Duration::from_secs(60)) {
            Ok(output) => match classify_pkexec_outcome(&output, false) {
                SidecarOutcome::Ok(_) | SidecarOutcome::SavedNeedsRestart(_) => {
                    SpawnSessionOutcome::Started(None)
                }
                SidecarOutcome::Cancelled => SpawnSessionOutcome::Cancelled,
                SidecarOutcome::Err(err) => SpawnSessionOutcome::Err(err),
            },
            Err(err) => SpawnSessionOutcome::Err(redact_urls_in_text(&err)),
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        spawn_direct(&bin)
    }
}

/// Writes a temporary-session stop sentinel file cleanly so an elevated or
/// non-elevated temporary `vdpi start` process triggers graceful teardown without
/// requiring a second elevation prompt.
pub fn signal_session_stop_file(stop_file: &Path) -> Result<(), String> {
    if let Some(parent) = stop_file.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("Failed to prepare stop-file directory: {err}"))?;
    }
    if let Ok(meta) = fs::symlink_metadata(stop_file) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to write stop sentinel to a symlink.".to_string());
        }
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(stop_file)
        .map_err(|err| format!("Failed to create stop sentinel file: {err}"))?;
    let _ = file.write_all(b"stop\n");
    let _ = file.sync_all();
    Ok(())
}

/// Runs ONLY the bundled `vdpi` CLI binary shipped inside the vdpi Desktop package
/// (never falling back to `~/.vdpi/bin/vdpi` or pre-existing system binaries), either
/// directly or with OS elevation.
pub fn run_bundled_vdpi_cli(args: &[&str], elevated: bool, timeout_secs: u64) -> SidecarOutcome {
    run_bundled_vdpi_cli_with(
        args,
        elevated,
        timeout_secs,
        resolve_bundled_vdpi_cli_binary,
        |bin, cli_args, need_elev, timeout, allow_saved_needs_restart| {
            if need_elev {
                run_resolved_vdpi_cli_elevated(bin, cli_args, timeout, allow_saved_needs_restart)
            } else {
                run_resolved_vdpi_cli(bin, cli_args, timeout, allow_saved_needs_restart)
            }
        },
    )
}

/// Runs the resolved `vdpi` CLI binary with OS administrator/root privileges and a bounded timeout.
///
/// For non-`install` commands targeting an already-installed system service, verified system-owned
/// binaries (`/usr/local/bin/vdpi`, `Program Files\vdpi\bin\vdpi.exe`) are resolved FIRST before
/// bundled paths.
///
/// - Windows: runs directly when already elevated; otherwise initializes COM STA and uses
///   `ShellExecuteExW` (`runas`, `SW_HIDE`, `SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC |
///   SEE_MASK_FLAG_NO_UI`, `lp_directory = %SystemRoot%\System32`) and bounded `WaitForSingleObject`.
/// - macOS: runs directly when already root; otherwise prompts via `/usr/bin/osascript` with
///   a descriptive prompt, `/usr/bin/env SUDO_UID=... SUDO_GID=...` propagation, and single-quoted
///   POSIX shell escaping.
/// - Linux: runs directly when already root; otherwise elevates via `/usr/bin/pkexec` (or
///   `/bin/pkexec`) with `LC_MESSAGES=C`, staging a verified `0o700` copy outside FUSE when
///   running from an AppImage and scrubbing AppImage loader/GTK environment variables.
pub fn run_vdpi_cli_elevated(args: &[&str], timeout_secs: u64) -> SidecarOutcome {
    if args.iter().any(|arg| arg.contains('\0')) {
        return SidecarOutcome::Err(
            "Elevated vdpi arguments cannot contain NUL characters.".to_string(),
        );
    }

    let allow_saved_needs_restart = is_config_apply_file_args(args);
    let prefer_system_binary = should_prefer_system_binary_for_elevation(args);
    let bin = match resolve_vdpi_cli_binary_for_elevation(prefer_system_binary) {
        Ok(path) => path,
        Err(err) => return SidecarOutcome::Err(err),
    };
    run_resolved_vdpi_cli_elevated(&bin, args, timeout_secs, allow_saved_needs_restart)
}

#[cfg(windows)]
pub fn remove_win_divert_elevated() -> Result<SidecarOutcome, vdpi_packet::driver::PacketDriverRestartRequired> {
    let bin = match resolve_vdpi_cli_binary_for_elevation(false) {
        Ok(path) => path,
        Err(err) => return Ok(SidecarOutcome::Err(err)),
    };
    win_elevate::run_elevated_checked(&bin, &["packet-driver", "remove"], 60, false)
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path
            .as_deref()
            .expect("TempFileGuard path accessed after disarm")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(any(not(target_os = "windows"), test))]
fn resolve_user_config_dir_from(
    cfg_path: &Path,
    system_temp_dir: &Path,
) -> Result<PathBuf, String> {
    let Some(parent) = cfg_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(
            "Could not determine a private user configuration directory; refusing to fall back to a shared temp directory."
                .to_string(),
        );
    };
    if !parent.is_absolute() {
        return Err(
            "User configuration directory is not an absolute path; refusing to stage sensitive configuration."
                .to_string(),
        );
    }
    reject_parent_dir_traversal(parent)?;

    let clean_parent = strip_windows_verbatim_prefix(parent);
    let clean_temp = strip_windows_verbatim_prefix(system_temp_dir);
    if matches!(split_under_root(&clean_parent, &clean_temp), Some((_, rest)) if rest.is_empty()) {
        return Err(
            "Refusing to stage sensitive configuration in the shared system temp directory."
                .to_string(),
        );
    }

    #[cfg(unix)]
    if clean_parent == Path::new("/tmp")
        || clean_parent == Path::new("/var/tmp")
        || clean_parent == Path::new("/private/tmp")
    {
        return Err(
            "Refusing to stage sensitive configuration in a world-writable temp directory."
                .to_string(),
        );
    }

    Ok(clean_parent)
}

#[cfg(any(target_os = "windows", test))]
fn resolve_windows_user_config_dir_from(
    known_local_appdata: Option<PathBuf>,
    local_appdata_env: Option<&OsStr>,
    user_profile_env: Option<&OsStr>,
    system_temp_dir: &Path,
) -> Result<PathBuf, String> {
    let clean_temp = strip_windows_verbatim_prefix(system_temp_dir);
    let validate_base = |raw: PathBuf| -> Option<PathBuf> {
        let clean = strip_windows_verbatim_prefix(&raw);
        if clean.as_os_str().is_empty()
            || !is_local_drive_absolute(&clean)
            || has_windows_parent_traversal(&clean)
        {
            return None;
        }
        if matches!(split_under_root(&clean, &clean_temp), Some((_, rest)) if rest.is_empty()) {
            return None;
        }
        let vdpi_dir = clean.join("vdpi");
        if matches!(split_under_root(&vdpi_dir, &clean_temp), Some((_, rest)) if rest.is_empty()) {
            return None;
        }
        Some(vdpi_dir)
    };

    // 1. Prefer OS Known Folder API (`SHGetKnownFolderPath(FOLDERID_LocalAppData)`),
    //    immune to stripped `%LOCALAPPDATA%` env vars and never falling back to
    //    admin-only / read-only `ProgramData`.
    if let Some(dir) = known_local_appdata.and_then(validate_base) {
        return Ok(dir);
    }

    // 2. Fallback to `%LOCALAPPDATA%\vdpi`.
    if let Some(dir) = local_appdata_env
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .and_then(validate_base)
    {
        return Ok(dir);
    }

    // 3. Fallback to `%USERPROFILE%\AppData\Local\vdpi`.
    if let Some(dir) = user_profile_env
        .filter(|v| !v.is_empty())
        .map(|profile| PathBuf::from(profile).join("AppData").join("Local"))
        .and_then(validate_base)
    {
        return Ok(dir);
    }

    Err(
        "Could not determine a writable per-user LocalAppData directory; refusing to fall back to read-only ProgramData or a shared temp directory."
            .to_string(),
    )
}

fn user_config_dir() -> Result<PathBuf, String> {
    let temp_dir = std::env::temp_dir();
    #[cfg(target_os = "windows")]
    {
        resolve_windows_user_config_dir_from(
            cached_windows_local_app_data_dir(),
            std::env::var_os("LOCALAPPDATA").as_deref(),
            std::env::var_os("USERPROFILE").as_deref(),
            &temp_dir,
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let cfg_path = user_config_path();
        resolve_user_config_dir_from(&cfg_path, &temp_dir)
    }
}

fn is_stale_apply_temp_filename(name: &str) -> bool {
    (name.starts_with(".vdpi-apply-") && (name.ends_with(".toml") || name.ends_with(".tmp")))
        || (name.starts_with(".vdpi-netreset-")
            && (name.ends_with(".json") || name.ends_with(".tmp")))
}

fn sweep_stale_temp_files_in(dir: &Path) -> usize {
    if reject_parent_dir_traversal(dir).is_err() {
        return 0;
    }
    let roots = user_home_and_config_roots();
    if check_ancestors_under_roots(dir, &roots).is_err() {
        return 0;
    }
    let is_root_dir = is_filesystem_or_known_root(dir, &roots);
    let exists = if is_root_dir {
        dir.is_dir()
    } else {
        matches!(platform_fs::verify_dir_not_symlink(dir), Ok(true))
    };
    if !exists {
        return 0;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };

    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !is_stale_apply_temp_filename(name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !is_symlink_or_reparse(&meta) && meta.is_file() && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn sweep_stale_staged_exec_dirs_in(
    base_dir: &Path,
    dir_prefix: &str,
    required_uid: Option<u32>,
) -> usize {
    use std::os::unix::fs::MetadataExt;

    if reject_parent_dir_traversal(base_dir).is_err() {
        return 0;
    }
    let roots = user_home_and_config_roots();
    if check_ancestors_under_roots(base_dir, &roots).is_err() {
        return 0;
    }
    let is_root_dir = is_filesystem_or_known_root(base_dir, &roots);
    let exists = if is_root_dir {
        base_dir.is_dir()
    } else {
        matches!(platform_fs::verify_dir_not_symlink(base_dir), Ok(true))
    };
    if !exists {
        return 0;
    }
    let Ok(entries) = fs::read_dir(base_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.starts_with(dir_prefix) {
            continue;
        }
        let dir_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&dir_path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        if let Some(expected_uid) = required_uid {
            if meta.uid() != expected_uid {
                continue;
            }
        }
        let staged_bin = dir_path.join("vdpi");
        if let Ok(bin_meta) = fs::symlink_metadata(&staged_bin) {
            let bin_owner_ok = match required_uid {
                Some(uid) => bin_meta.uid() == uid,
                None => true,
            };
            if !is_symlink_or_reparse(&bin_meta) && bin_meta.is_file() && bin_owner_ok {
                let _ = fs::remove_file(&staged_bin);
            }
        }
        if fs::remove_dir(&dir_path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(target_os = "linux")]
fn sweep_stale_linux_runtime_dirs() {
    // SAFETY: POSIX `geteuid(2)` is always safe to call and never fails.
    let current_uid: u32 = unsafe { libc::geteuid() };

    if let Ok(root) = vdpi::service::vdpi_root_dir() {
        let runtime_dir = root.join("runtime");
        let _ = sweep_stale_staged_exec_dirs_in(&runtime_dir, "exec-", Some(current_uid));
    }

    // Also sweep orphaned fallback staging dirs created under `/tmp/vdpi-exec-*`,
    // strictly restricted to directories owned by the current user.
    let _ = sweep_stale_staged_exec_dirs_in(Path::new("/tmp"), "vdpi-exec-", Some(current_uid));
}

/// Removes any orphaned `.vdpi-apply-*.toml`, `.vdpi-apply-*.tmp`, and
/// `.vdpi-netreset-*.json` temporary handoff files left behind in the user's
/// configuration directory after an unexpected crash or termination. Intended to
/// be called on startup and exit.
pub fn sweep_stale_temp_files() {
    if let Ok(dir) = user_config_dir() {
        let _ = sweep_stale_temp_files_in(&dir);
    }
    #[cfg(target_os = "linux")]
    sweep_stale_linux_runtime_dirs();
}

fn write_atomic_owner_only_temp_file(dir: &Path, contents: &[u8]) -> Result<TempFileGuard, String> {
    reject_parent_dir_traversal(dir).map_err(|err| redact_urls_in_text(&err))?;

    let roots = user_home_and_config_roots();
    check_ancestors_under_roots(dir, &roots).map_err(|err| redact_urls_in_text(&err))?;

    let is_root_dir = is_filesystem_or_known_root(dir, &roots);
    let dir_existed = if is_root_dir {
        dir.is_dir()
    } else {
        platform_fs::verify_dir_not_symlink(dir).map_err(|err| redact_urls_in_text(&err))?
    };

    if !dir_existed {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|err| {
                redact_urls_in_text(&format!(
                    "Failed to create configuration directory {}: {err}",
                    dir.display()
                ))
            })?;
            check_ancestors_under_roots(dir, &roots).map_err(|err| redact_urls_in_text(&err))?;
            if !is_root_dir {
                let exists_now = platform_fs::verify_dir_not_symlink(dir)
                    .map_err(|err| redact_urls_in_text(&err))?;
                if !exists_now {
                    return Err(redact_urls_in_text(&format!(
                        "Configuration directory disappeared after creation: {}",
                        dir.display()
                    )));
                }
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
                    redact_urls_in_text(&format!(
                        "Failed to set 0700 permissions on configuration directory {}: {err}",
                        dir.display()
                    ))
                })?;
            }
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir).map_err(|err| {
                redact_urls_in_text(&format!(
                    "Failed to create configuration directory {}: {err}",
                    dir.display()
                ))
            })?;
            check_ancestors_under_roots(dir, &roots).map_err(|err| redact_urls_in_text(&err))?;
            if !is_root_dir {
                let exists_now = platform_fs::verify_dir_not_symlink(dir)
                    .map_err(|err| redact_urls_in_text(&err))?;
                if !exists_now {
                    return Err(redact_urls_in_text(&format!(
                        "Configuration directory disappeared after creation: {}",
                        dir.display()
                    )));
                }
            }
        }
    }

    let pid = std::process::id();
    let ts_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    for _ in 0..16 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let token = unique_temp_token(pid, seq, ts_nanos);
        let stage_path = dir.join(format!(".vdpi-apply-stage-{token}.tmp"));
        let final_path = dir.join(format!(".vdpi-apply-{token}.toml"));

        if platform_fs::path_exists_no_follow(&final_path)
            .map_err(|err| redact_urls_in_text(&err))?
        {
            continue;
        }

        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        platform_fs::configure_temp_open_options(&mut open_opts);

        let mut file = match open_opts.open(&stage_path) {
            Ok(f) => f,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(redact_urls_in_text(&format!(
                    "Failed to create temporary config file {}: {err}",
                    stage_path.display()
                )));
            }
        };

        let mut stage_guard = TempFileGuard::new(stage_path.clone());

        platform_fs::verify_opened_regular_file(&file, &stage_path)
            .map_err(|err| redact_urls_in_text(&err))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| {
                    redact_urls_in_text(&format!(
                        "Failed to set 0600 permissions on temporary config file {}: {err}",
                        stage_path.display()
                    ))
                })?;
        }

        file.write_all(contents).map_err(|err| {
            redact_urls_in_text(&format!(
                "Failed to write temporary config file {}: {err}",
                stage_path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            redact_urls_in_text(&format!(
                "Failed to flush temporary config file {}: {err}",
                stage_path.display()
            ))
        })?;
        drop(file);

        // Re-verify ancestors, parent dir, and target path immediately before atomic rename.
        check_ancestors_under_roots(dir, &roots).map_err(|err| redact_urls_in_text(&err))?;
        if !is_root_dir {
            platform_fs::reject_symlink_or_reparse(dir)
                .map_err(|err| redact_urls_in_text(&err))?;
        }
        platform_fs::reject_target_symlink_or_dir(&final_path)
            .map_err(|err| redact_urls_in_text(&err))?;
        if platform_fs::path_exists_no_follow(&final_path)
            .map_err(|err| redact_urls_in_text(&err))?
        {
            continue;
        }

        rename_atomic(&stage_path, &final_path).map_err(|err| {
            redact_urls_in_text(&format!(
                "Failed to finalize temporary config file {}: {err}",
                final_path.display()
            ))
        })?;
        stage_guard.disarm();

        return Ok(TempFileGuard::new(final_path));
    }

    Err(format!(
        "Failed to allocate a unique temporary configuration file in {}.",
        dir.display()
    ))
}

fn apply_config_via_temp_file_in<F>(
    dir: &Path,
    cfg: &FileConfig,
    restart_service: bool,
    runner: F,
) -> SidecarOutcome
where
    F: FnOnce(&[&str], u64) -> SidecarOutcome,
{
    let rendered = render_config_toml(cfg);
    let temp_guard = match write_atomic_owner_only_temp_file(dir, rendered.as_bytes()) {
        Ok(guard) => guard,
        Err(err) => return SidecarOutcome::Err(err),
    };

    let clean_path = strip_windows_verbatim_prefix(temp_guard.path());
    let Some(path_str) = clean_path.to_str() else {
        return SidecarOutcome::Err(
            "Temporary configuration file path is not valid UTF-8.".to_string(),
        );
    };

    let mut args = Vec::with_capacity(4);
    args.push("config");
    args.push("apply-file");
    args.push(path_str);
    if restart_service {
        args.push("--restart");
    }

    let outcome = runner(&args, APPLY_CONFIG_TIMEOUT_SECS);
    drop(temp_guard);
    outcome
}

/// Renders `cfg` atomically to a unique owner-only (`0o600` on Unix) temporary file inside
/// the user's private `vdpi` config directory (never falling back to shared temp dirs and
/// never passing secret DoH URLs on argv), invokes `vdpi config apply-file <temp_path> [--restart]`
/// (elevated when `elevate` is true), and unconditionally removes the temporary file before returning.
pub fn apply_config_via_temp_file(
    cfg: &FileConfig,
    elevate: bool,
    restart_service: bool,
) -> SidecarOutcome {
    let dir = match user_config_dir() {
        Ok(dir) => dir,
        Err(err) => return SidecarOutcome::Err(redact_urls_in_text(&err)),
    };
    apply_config_via_temp_file_in(&dir, cfg, restart_service, |args, timeout_secs| {
        if elevate {
            run_vdpi_cli_elevated(args, timeout_secs)
        } else {
            run_vdpi_cli(args, timeout_secs)
        }
    })
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux", test))]
fn validate_self_exe_for_elevation(exe: &Path) -> Result<PathBuf, String> {
    let clean = strip_windows_verbatim_prefix(exe);
    if clean.as_os_str().is_empty() {
        return Err("Current executable path is empty.".to_string());
    }
    let Some(raw) = clean.to_str() else {
        return Err("Current executable path is not valid UTF-8.".to_string());
    };
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err("Current executable path contains invalid characters.".to_string());
    }
    #[cfg(target_os = "windows")]
    if !is_local_drive_absolute(&clean) || has_windows_parent_traversal(&clean) {
        return Err("Current executable path must be a local absolute drive path.".to_string());
    }
    #[cfg(not(target_os = "windows"))]
    if !clean.is_absolute() || clean.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Current executable path must be an absolute path without '..'.".to_string());
    }
    if !verify_all_path_components_no_symlink_or_reparse(&clean) {
        return Err(
            "Refusing to self-elevate executable containing a symlink or reparse point."
                .to_string(),
        );
    }
    let meta = fs::symlink_metadata(&clean)
        .map_err(|err| format!("Failed to inspect current executable: {err}"))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err("Current executable is not a regular file.".to_string());
    }
    Ok(clean)
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn resolve_self_exe_for_elevation() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|err| format!("Failed to locate current executable: {err}"))?;
    validate_self_exe_for_elevation(&exe)
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux", test))]
fn parse_network_reset_report_json(raw: &str) -> Option<vdpi::platform::NetworkResetReport> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(report) = serde_json::from_str::<vdpi::platform::NetworkResetReport>(trimmed) {
        return Some(report);
    }
    let start = trimmed.find('{')?;
    let end = trimmed.rfind('}')?;
    if start < end {
        serde_json::from_str::<vdpi::platform::NetworkResetReport>(&trimmed[start..=end]).ok()
    } else {
        None
    }
}

#[cfg(any(target_os = "windows", test))]
fn create_exclusive_netreset_result_file(dir: &Path) -> Result<TempFileGuard, String> {
    reject_parent_dir_traversal(dir).map_err(|err| redact_urls_in_text(&err))?;

    let roots = user_home_and_config_roots();
    check_ancestors_under_roots(dir, &roots).map_err(|err| redact_urls_in_text(&err))?;

    let is_root_dir = is_filesystem_or_known_root(dir, &roots);
    let dir_existed = if is_root_dir {
        dir.is_dir()
    } else {
        platform_fs::verify_dir_not_symlink(dir).map_err(|err| redact_urls_in_text(&err))?
    };

    if !dir_existed {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|err| {
                redact_urls_in_text(&format!(
                    "Failed to create configuration directory {}: {err}",
                    dir.display()
                ))
            })?;
            check_ancestors_under_roots(dir, &roots).map_err(|err| redact_urls_in_text(&err))?;
            if !is_root_dir {
                let exists_now = platform_fs::verify_dir_not_symlink(dir)
                    .map_err(|err| redact_urls_in_text(&err))?;
                if !exists_now {
                    return Err(redact_urls_in_text(&format!(
                        "Configuration directory disappeared after creation: {}",
                        dir.display()
                    )));
                }
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
                    redact_urls_in_text(&format!(
                        "Failed to set 0700 permissions on configuration directory {}: {err}",
                        dir.display()
                    ))
                })?;
            }
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir).map_err(|err| {
                redact_urls_in_text(&format!(
                    "Failed to create configuration directory {}: {err}",
                    dir.display()
                ))
            })?;
            check_ancestors_under_roots(dir, &roots).map_err(|err| redact_urls_in_text(&err))?;
            if !is_root_dir {
                let exists_now = platform_fs::verify_dir_not_symlink(dir)
                    .map_err(|err| redact_urls_in_text(&err))?;
                if !exists_now {
                    return Err(redact_urls_in_text(&format!(
                        "Configuration directory disappeared after creation: {}",
                        dir.display()
                    )));
                }
            }
        }
    }

    let pid = std::process::id();
    let ts_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    for _ in 0..16 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let token = unique_temp_token(pid, seq, ts_nanos);
        let result_path = dir.join(format!(".vdpi-netreset-{token}.json"));

        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        platform_fs::configure_temp_open_options(&mut open_opts);

        let file = match open_opts.open(&result_path) {
            Ok(f) => f,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(redact_urls_in_text(&format!(
                    "Failed to create temporary network reset result file {}: {err}",
                    result_path.display()
                )));
            }
        };

        let guard = TempFileGuard::new(result_path.clone());
        platform_fs::verify_opened_regular_file(&file, &result_path)
            .map_err(|err| redact_urls_in_text(&err))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| {
                    redact_urls_in_text(&format!(
                        "Failed to set 0600 permissions on temporary network reset result file {}: {err}",
                        result_path.display()
                    ))
                })?;
        }

        drop(file);
        return Ok(guard);
    }

    Err(format!(
        "Failed to allocate a unique temporary network reset result file in {}.",
        dir.display()
    ))
}

#[cfg(any(target_os = "windows", test))]
fn read_network_reset_report_file(path: &Path) -> Option<vdpi::platform::NetworkResetReport> {
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    platform_fs::configure_temp_open_options(&mut open_opts);
    let file = open_opts.open(path).ok()?;
    platform_fs::verify_opened_regular_file(&file, path).ok()?;

    let mut buf = Vec::new();
    file.take((MAX_CAPTURE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || buf.len() > MAX_CAPTURE_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&buf).ok()?;
    parse_network_reset_report_json(text)
}

/// Resets OS network settings to defaults using direct in-process execution when
/// already elevated, or by self-elevating `vdpi-desktop --internal-reset-network`
/// so recovery succeeds even if antivirus quarantined or deleted `vdpi.exe` and
/// `wintun.dll`.
pub fn run_self_elevated_reset_network(timeout_secs: u64) -> SelfResetOutcome {
    #[cfg(target_os = "windows")]
    {
        if vdpi::platform::windows_service::is_elevated() {
            let report = vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::Full);
            return SelfResetOutcome::Ok(report);
        }

        let current_exe = match resolve_self_exe_for_elevation() {
            Ok(path) => path,
            Err(err) => return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err)),
        };

        let dir = match user_config_dir() {
            Ok(dir) => dir,
            Err(err) => return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err)),
        };
        let result_guard = match create_exclusive_netreset_result_file(&dir) {
            Ok(guard) => guard,
            Err(err) => return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err)),
        };
        let clean_res_path = strip_windows_verbatim_prefix(result_guard.path());
        let Some(res_path_str) = clean_res_path.to_str() else {
            return SelfResetOutcome::ElevationUnavailable(
                "Temporary network reset result file path is not valid UTF-8.".to_string(),
            );
        };

        let outcome = win_elevate::run_elevated(
            &current_exe,
            &["--internal-reset-network", "--result-file", res_path_str],
            timeout_secs,
            false,
        );

        let parsed_report = read_network_reset_report_file(result_guard.path());
        drop(result_guard);

        match outcome {
            SidecarOutcome::Ok(_) => {
                // Run a UserOnly pass in the invoking desktop session so over-the-shoulder
                // UAC still resets HKCU WinINET/PAC and triggers a user-session refresh.
                let user_pass =
                    vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::UserOnly);
                let report = match parsed_report {
                    Some(mut report) => {
                        report.merge_user_pass(user_pass);
                        report
                    }
                    None => user_pass,
                };
                SelfResetOutcome::Ok(report)
            }
            SidecarOutcome::Cancelled => SelfResetOutcome::Cancelled,
            SidecarOutcome::Err(msg) | SidecarOutcome::SavedNeedsRestart(msg) => {
                if let Some(mut report) = parsed_report {
                    let user_pass = vdpi::platform::reset_network_defaults(
                        vdpi::platform::ResetScope::UserOnly,
                    );
                    report.merge_user_pass(user_pass);
                    SelfResetOutcome::Ok(report)
                } else {
                    SelfResetOutcome::ElevationUnavailable(msg)
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        // SAFETY: POSIX `geteuid(2)` is always safe to call and never fails.
        if unsafe { libc::geteuid() } == 0 {
            let report = vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::Full);
            return SelfResetOutcome::Ok(report);
        }

        let current_exe = match resolve_self_exe_for_elevation() {
            Ok(path) => path,
            Err(err) => return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err)),
        };
        let script = match build_osascript_elevation_script(
            &current_exe,
            &["--internal-reset-network"],
        ) {
            Ok(script) => script,
            Err(err) => return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err)),
        };
        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.arg("-e").arg(&script);
        let timeout = Duration::from_secs(timeout_secs.max(1));
        let output = match run_command_with_timeout(&mut cmd, timeout) {
            Ok(out) => out,
            Err(err) => return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err)),
        };

        match classify_osascript_outcome(&output, false) {
            SidecarOutcome::Ok(_) => {
                let report = parse_network_reset_report_json(&output.stdout).unwrap_or_else(|| {
                    vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::UserOnly)
                });
                SelfResetOutcome::Ok(report)
            }
            SidecarOutcome::Cancelled => SelfResetOutcome::Cancelled,
            SidecarOutcome::Err(msg) | SidecarOutcome::SavedNeedsRestart(msg) => {
                if let Some(report) = parse_network_reset_report_json(&output.stdout) {
                    SelfResetOutcome::Ok(report)
                } else {
                    SelfResetOutcome::ElevationUnavailable(msg)
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: POSIX `geteuid(2)` is always safe to call and never fails.
        if unsafe { libc::geteuid() } == 0 {
            let report = vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::Full);
            return SelfResetOutcome::Ok(report);
        }

        let pkexec_candidates: Vec<PathBuf> = PKEXEC_CANDIDATES.iter().map(PathBuf::from).collect();
        let pkexec = match resolve_pkexec_from_candidates(&pkexec_candidates) {
            Ok(path) => path,
            Err(err) => return SelfResetOutcome::ElevationUnavailable(err),
        };

        let current_exe = resolve_self_exe_for_elevation();
        let appdir = std::env::var_os("APPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|dir| {
                current_exe_is_inside_appdir(current_exe.as_deref().ok(), Some(dir.as_path()))
            });
        let in_appimage = current_exe
            .as_ref()
            .is_ok_and(|exe| is_appimage_fuse_path(exe, appdir.as_deref()));

        let _staged_guard;
        let (exec_bin, args): (PathBuf, &[&str]) = if in_appimage {
            match resolve_vdpi_cli_binary_for_elevation(true) {
                Ok(cli_bin) => {
                    let bin_to_run = if !is_verified_system_cli_candidate(&cli_bin)
                        && is_appimage_fuse_path(&cli_bin, appdir.as_deref())
                    {
                        match stage_appimage_binary_for_pkexec(&cli_bin, appdir.as_deref()) {
                            Ok(guard) => {
                                let staged = guard.path().to_path_buf();
                                _staged_guard = Some(guard);
                                staged
                            }
                            Err(err) => {
                                return SelfResetOutcome::ElevationUnavailable(
                                    redact_urls_in_text(&err),
                                );
                            }
                        }
                    } else {
                        _staged_guard = None;
                        cli_bin
                    };
                    (bin_to_run, &["reset-network", "--json"])
                }
                Err(err) => {
                    return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err));
                }
            }
        } else {
            _staged_guard = None;
            match current_exe {
                Ok(exe) => (exe, &["--internal-reset-network"]),
                Err(err) => {
                    return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err));
                }
            }
        };

        let mut cmd = build_pkexec_command(&pkexec, &exec_bin, args);
        let timeout = Duration::from_secs(timeout_secs.max(1));
        let output = match run_command_with_timeout(&mut cmd, timeout) {
            Ok(out) => out,
            Err(err) => return SelfResetOutcome::ElevationUnavailable(redact_urls_in_text(&err)),
        };

        match classify_pkexec_outcome(&output, false) {
            SidecarOutcome::Ok(_) => {
                let user_pass =
                    vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::UserOnly);
                let report = match parse_network_reset_report_json(&output.stdout) {
                    Some(mut report) => {
                        report.merge_user_pass(user_pass);
                        report
                    }
                    None => user_pass,
                };
                SelfResetOutcome::Ok(report)
            }
            SidecarOutcome::Cancelled => SelfResetOutcome::Cancelled,
            SidecarOutcome::Err(msg) | SidecarOutcome::SavedNeedsRestart(msg) => {
                if let Some(mut report) = parse_network_reset_report_json(&output.stdout) {
                    let user_pass = vdpi::platform::reset_network_defaults(
                        vdpi::platform::ResetScope::UserOnly,
                    );
                    report.merge_user_pass(user_pass);
                    SelfResetOutcome::Ok(report)
                } else {
                    SelfResetOutcome::ElevationUnavailable(msg)
                }
            }
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = timeout_secs;
        let report = vdpi::platform::reset_network_defaults(vdpi::platform::ResetScope::Full);
        SelfResetOutcome::Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use vdpi_core::config::{EngineMode, SplitTunnelMode};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            let ts_nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            #[cfg(unix)]
            let base =
                fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
            #[cfg(not(unix))]
            let base = strip_windows_verbatim_prefix(&std::env::temp_dir());

            let path = base.join(format!("vdpi-sidecar-test-{label}-{pid}-{ts_nanos}-{seq}"));
            fs::create_dir_all(&path).expect("create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(windows)]
    fn windows_cmd_exe() -> PathBuf {
        std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .filter(|v| !v.is_empty())
            .map(|root| PathBuf::from(root).join("System32").join("cmd.exe"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"))
    }

    #[test]
    fn binary_filename_filter_rejects_vdpi_desktop_and_non_cli_names() {
        // Windows rules
        assert!(is_allowed_vdpi_cli_filename("vdpi.exe", true));
        assert!(is_allowed_vdpi_cli_filename("VDPI.EXE", true));
        assert!(is_allowed_vdpi_cli_filename("Vdpi.Exe", true));
        for rejected in [
            "vdpi-desktop.exe",
            "VDPI-DESKTOP.EXE",
            "vdpi-desktop",
            "my-vdpi-desktop.exe",
            "vdpi",
            "vdpi.cmd",
            "vdpi.bat",
            "vdpi.exe.bak",
            "other.exe",
            "",
        ] {
            assert!(
                !is_allowed_vdpi_cli_filename(rejected, true),
                "Windows filter must reject {rejected:?}"
            );
        }

        // Unix rules
        assert!(is_allowed_vdpi_cli_filename("vdpi", false));
        for rejected in [
            "vdpi-desktop",
            "vdpi-desktop-bin",
            "VDPI",
            "vdpi.exe",
            "vdpi.sh",
            "vdpi-cli",
            "",
        ] {
            assert!(
                !is_allowed_vdpi_cli_filename(rejected, false),
                "Unix filter must reject {rejected:?}"
            );
        }
    }

    #[test]
    fn resolve_vdpi_cli_rejects_vdpi_desktop_directories_and_symlinks_including_ancestors() {
        let dir = TestDir::new("resolve");
        let bin_name = expected_cli_binary_name();
        let desktop_name = if cfg!(windows) {
            "vdpi-desktop.exe"
        } else {
            "vdpi-desktop"
        };

        let desktop_file = dir.path().join(desktop_name);
        fs::write(&desktop_file, b"gui binary").expect("write fake desktop exe");

        // Directory masquerading as vdpi binary must be rejected.
        let dir_as_bin = dir.path().join("dir-holder").join(bin_name);
        fs::create_dir_all(&dir_as_bin).expect("create fake bin dir");

        // Never falls back to vdpi-desktop or a directory.
        let err = resolve_vdpi_cli_from_candidates(&[
            desktop_file.clone(),
            dir_as_bin.clone(),
            dir.path().join("missing").join(bin_name),
        ])
        .expect_err("must reject vdpi-desktop and directory");
        assert!(err.contains(bin_name));

        // Real CLI binary in resources/ subdir is accepted when sibling is missing.
        let resources_bin = dir.path().join("resources").join(bin_name);
        fs::create_dir_all(resources_bin.parent().unwrap()).expect("create resources dir");
        fs::write(&resources_bin, b"real cli").expect("write real cli");

        let resolved = resolve_vdpi_cli_from_candidates(&[
            desktop_file.clone(),
            dir_as_bin,
            resources_bin.clone(),
        ])
        .expect("should resolve resources/ vdpi binary");
        assert_eq!(resolved, strip_windows_verbatim_prefix(&resources_bin));

        // Parent traversal component must be rejected even if it points to the real binary.
        let traversal = dir
            .path()
            .join("resources")
            .join("..")
            .join("resources")
            .join(bin_name);
        assert!(
            !is_valid_vdpi_cli_candidate(&traversal),
            "parent traversal candidate must be rejected"
        );

        // Symlink file AND symlink ancestor directory must both be rejected on Unix.
        #[cfg(unix)]
        {
            let symlink_dir = dir.path().join("sym");
            fs::create_dir_all(&symlink_dir).expect("create sym dir");
            let symlink_bin = symlink_dir.join(bin_name);
            std::os::unix::fs::symlink(&resources_bin, &symlink_bin).expect("create symlink");
            assert!(
                !is_valid_vdpi_cli_candidate(&symlink_bin),
                "symlink candidate must be rejected"
            );

            let ancestor_link = dir.path().join("ancestor-link");
            std::os::unix::fs::symlink(resources_bin.parent().unwrap(), &ancestor_link)
                .expect("create ancestor symlink");
            let through_ancestor = ancestor_link.join(bin_name);
            assert!(
                !is_valid_vdpi_cli_candidate(&through_ancestor),
                "candidate reached via symlink ancestor must be rejected"
            );

            let resolved_after_sym = resolve_vdpi_cli_from_candidates(&[
                symlink_bin,
                through_ancestor,
                resources_bin.clone(),
            ])
            .expect("must skip symlinks and resolve real binary");
            assert_eq!(resolved_after_sym, resources_bin);
        }

        // NTFS junction ancestor AND file symlink (when permitted) must be rejected on Windows.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let junction_dir = dir.path().join("junction-resources");
            let status = Command::new(windows_cmd_exe())
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
                .args([
                    OsStr::new("/C"),
                    OsStr::new("mklink"),
                    OsStr::new("/J"),
                    junction_dir.as_os_str(),
                    resources_bin.parent().unwrap().as_os_str(),
                ])
                .status()
                .expect("spawn mklink /J");
            assert!(status.success(), "mklink /J must create junction");

            let through_junction = junction_dir.join(bin_name);
            assert!(
                !is_valid_vdpi_cli_candidate(&through_junction),
                "candidate reached via NTFS junction ancestor must be rejected"
            );
            let _ = fs::remove_dir(&junction_dir);

            let symlink_dir = dir.path().join("sym");
            fs::create_dir_all(&symlink_dir).expect("create sym dir");
            let symlink_bin = symlink_dir.join(bin_name);
            if std::os::windows::fs::symlink_file(&resources_bin, &symlink_bin).is_ok() {
                assert!(
                    !is_valid_vdpi_cli_candidate(&symlink_bin),
                    "Windows symlink candidate must be rejected"
                );
            }
        }
    }

    #[test]
    fn build_cli_candidates_checks_sibling_resources_resource_dir_and_linux_layouts() {
        let dir = TestDir::new("candidates");
        let fake_exe = dir.path().join(if cfg!(windows) {
            "vdpi-desktop.exe"
        } else {
            "vdpi-desktop"
        });
        let installed = dir.path().join("installed").join(expected_cli_binary_name());
        let res_dir = dir.path().join("tauri-resources");

        let candidates = build_cli_candidates(Some(&fake_exe), Some(installed.clone()));
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(candidates[0], dir.path().join(expected_cli_binary_name()));
            assert_eq!(
                candidates[1],
                dir.path().join("resources").join(expected_cli_binary_name())
            );
        }
        #[cfg(target_os = "linux")]
        {
            assert!(candidates.contains(&dir.path().join(expected_cli_binary_name())));
            assert!(candidates.contains(&dir.path().join("resources").join(expected_cli_binary_name())));
        }
        assert!(candidates.contains(&installed));
        assert!(
            candidates.iter().all(|c| {
                c.file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|n| is_allowed_vdpi_cli_filename(n, cfg!(windows)))
            }),
            "candidate list must never include vdpi-desktop"
        );

        let with_res = build_cli_candidates_with(
            Some(&fake_exe),
            Some(&res_dir),
            None,
            Some(installed.clone()),
        );
        assert!(with_res.contains(&res_dir.join(expected_cli_binary_name())));

        // Verify Linux bundled candidate ordering & FHS bin exclusion (LIN-R1-05):
        // `.deb` installs in `/usr/bin/vdpi-desktop` must prioritize `resource_dir` and
        // `/usr/lib/vdpi Desktop/vdpi` and NEVER look up sibling `/usr/bin/vdpi`.
        let deb_candidates = build_linux_bundled_cli_candidates(
            Some(Path::new("/usr/bin/vdpi-desktop")),
            Some(Path::new("/usr/lib/vdpi Desktop")),
            None,
            "vdpi",
        );
        assert_eq!(deb_candidates[0], PathBuf::from("/usr/lib/vdpi Desktop/vdpi"));
        assert!(!deb_candidates.contains(&PathBuf::from("/usr/bin/vdpi")));
        assert!(!deb_candidates.contains(&PathBuf::from("/usr/bin/resources/vdpi")));

        let deb_no_res = build_linux_bundled_cli_candidates(
            Some(Path::new("/usr/bin/vdpi-desktop")),
            None,
            None,
            "vdpi",
        );
        assert_eq!(deb_no_res[0], PathBuf::from("/usr/lib/vdpi Desktop/vdpi"));
        assert!(!deb_no_res.contains(&PathBuf::from("/usr/bin/vdpi")));

        let usrmerge_bin = build_linux_bundled_cli_candidates(
            Some(Path::new("/bin/vdpi-desktop")),
            None,
            None,
            "vdpi",
        );
        assert_eq!(usrmerge_bin[0], PathBuf::from("/usr/lib/vdpi Desktop/vdpi"));
        assert!(!usrmerge_bin.contains(&PathBuf::from("/bin/vdpi")));

        let usr_local_bin = build_linux_bundled_cli_candidates(
            Some(Path::new("/usr/local/bin/vdpi-desktop")),
            None,
            None,
            "vdpi",
        );
        assert!(!usr_local_bin.contains(&PathBuf::from("/usr/local/bin/vdpi")));

        let portable_linux = build_linux_bundled_cli_candidates(
            Some(Path::new("/opt/vdpi/vdpi-desktop")),
            Some(Path::new("/opt/vdpi/res")),
            None,
            "vdpi",
        );
        let res_pos = portable_linux
            .iter()
            .position(|p| p == Path::new("/opt/vdpi/res/vdpi"))
            .expect("resource_dir candidate present");
        let sib_pos = portable_linux
            .iter()
            .position(|p| p == Path::new("/opt/vdpi/vdpi"))
            .expect("non-FHS sibling candidate present");
        assert!(res_pos < sib_pos, "resource_dir must precede sibling dir on Linux");

        // Verify all required Linux packaged candidate layouts (LIN-01) and that `$APPDIR`
        // is ignored unless `current_exe` actually resides inside `$APPDIR`.
        let mut system_install_candidates = Vec::new();
        let system_exe = Path::new("/usr/bin/vdpi-desktop");
        let forged_appdir = Path::new("/tmp/.mount_vdpiXYZ");
        push_linux_packaged_candidates(
            &mut system_install_candidates,
            Some(system_exe),
            Some(forged_appdir),
            "vdpi",
        );
        assert!(system_install_candidates.contains(&PathBuf::from("/usr/lib/vdpi Desktop/vdpi")));
        assert!(system_install_candidates.contains(&PathBuf::from("/usr/lib/vdpi-desktop/vdpi")));
        assert!(system_install_candidates.contains(&PathBuf::from(
            "/usr/lib/vdpi-desktop/resources/vdpi"
        )));
        assert!(
            !system_install_candidates.contains(&PathBuf::from(
                "/tmp/.mount_vdpiXYZ/usr/lib/vdpi Desktop/vdpi"
            )),
            "forged $APPDIR must be ignored when current_exe is outside $APPDIR"
        );

        let mut appimage_candidates = Vec::new();
        let appimage_exe = Path::new("/tmp/.mount_vdpiXYZ/AppRun");
        push_linux_packaged_candidates(
            &mut appimage_candidates,
            Some(appimage_exe),
            Some(forged_appdir),
            "vdpi",
        );
        assert!(appimage_candidates.contains(&PathBuf::from(
            "/tmp/.mount_vdpiXYZ/usr/lib/vdpi Desktop/vdpi"
        )));
        assert!(appimage_candidates.contains(&PathBuf::from(
            "/tmp/.mount_vdpiXYZ/usr/lib/vdpi-desktop/resources/vdpi"
        )));

        assert!(current_exe_is_inside_appdir(
            Some(Path::new("/tmp/.mount_vdpiXYZ/usr/bin/vdpi-desktop")),
            Some(Path::new("/tmp/.mount_vdpiXYZ")),
        ));
        assert!(!current_exe_is_inside_appdir(
            Some(Path::new("/tmp/.mount_vdpiXYZ_evil/usr/bin/vdpi-desktop")),
            Some(Path::new("/tmp/.mount_vdpiXYZ")),
        ));
        assert!(!current_exe_is_inside_appdir(
            Some(Path::new("/usr/bin/vdpi-desktop")),
            Some(Path::new("/")),
        ));
        assert!(!current_exe_is_inside_appdir(
            Some(Path::new("/tmp/.mount_vdpiXYZ/usr/bin/vdpi-desktop")),
            Some(Path::new("relative/appdir")),
        ));
        assert!(!current_exe_is_inside_appdir(
            Some(Path::new("/tmp/.mount_vdpiXYZ/usr/bin/vdpi-desktop")),
            Some(Path::new("/tmp/../tmp/.mount_vdpiXYZ")),
        ));
        assert!(!current_exe_is_inside_appdir(
            None,
            Some(Path::new("/tmp/.mount_vdpiXYZ")),
        ));

        #[cfg(unix)]
        {
            let real_appdir = dir.path().join("real-appdir");
            let real_exe = real_appdir.join("usr").join("bin").join("vdpi-desktop");
            fs::create_dir_all(real_exe.parent().unwrap()).expect("create real appdir");
            fs::write(&real_exe, b"bin").expect("write real exe");
            assert!(current_exe_is_inside_appdir(
                Some(&real_exe),
                Some(&real_appdir)
            ));

            let sym_appdir = dir.path().join("sym-appdir");
            std::os::unix::fs::symlink(&real_appdir, &sym_appdir).expect("create sym appdir");
            assert!(
                !current_exe_is_inside_appdir(Some(&real_exe), Some(&sym_appdir)),
                "symlinked app_dir must be rejected"
            );
        }
    }

    #[test]
    fn windows_system_cli_candidates_use_known_folder_or_validated_c_program_files_only() {
        // SHGetKnownFolderPath alone is trusted when valid (no mutable env var fallback).
        let candidates =
            build_windows_system_cli_candidates_from(Some(PathBuf::from(r"D:\Program Files")));
        assert_eq!(
            candidates,
            vec![PathBuf::from(r"D:\Program Files")
                .join("vdpi")
                .join("bin")
                .join("vdpi.exe")]
        );

        let default_known =
            build_windows_system_cli_candidates_from(Some(PathBuf::from(r"C:\Program Files")));
        assert_eq!(
            default_known,
            vec![PathBuf::from(r"C:\Program Files")
                .join("vdpi")
                .join("bin")
                .join("vdpi.exe")]
        );

        // Falls back to validated `C:\Program Files` when API returns None or invalid paths.
        for invalid in [
            None,
            Some(PathBuf::from("")),
            Some(PathBuf::from(r"\\attacker\share")),
            Some(PathBuf::from(r"C:\Program Files\..\Evil")),
            Some(PathBuf::from(r"relative\Program Files")),
        ] {
            let fallback = build_windows_system_cli_candidates_from(invalid);
            assert_eq!(
                fallback,
                vec![PathBuf::from(r"C:\Program Files")
                    .join("vdpi")
                    .join("bin")
                    .join("vdpi.exe")]
            );
        }
    }

    #[test]
    fn unix_system_cli_metadata_requires_root_owned_non_writable_file_and_parent() {
        let parent = Path::new("/usr/local/bin");
        assert!(is_verified_unix_system_cli_metadata_for(
            0, 0o100755, parent, 0, 0, 0o040755, &[]
        ));
        assert!(is_verified_unix_system_cli_metadata_for(
            0, 0o100500, parent, 0, 0, 0o040555, &[]
        ));
        // Non-root or group/world-writable parent directory must be rejected.
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, parent, 501, 0, 0o040755, &[]
        ));
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, parent, 0, 0, 0o040775, &[]
        ));
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, parent, 0, 0, 0o040777, &[]
        ));
        // Non-root, writable, or non-executable binary must be rejected.
        assert!(!is_verified_unix_system_cli_metadata_for(
            1000, 0o100755, parent, 0, 0, 0o040755, &[]
        ));
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100775, parent, 0, 0, 0o040755, &[]
        ));
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100757, parent, 0, 0, 0o040755, &[]
        ));
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100644, parent, 0, 0, 0o040755, &[]
        ));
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

    #[test]
    fn elevation_binary_ordering_prefers_verified_system_for_non_install_ops() {
        let dir = TestDir::new("elev-order");
        let bin_name = expected_cli_binary_name();

        let sys_bin = dir.path().join("system").join(bin_name);
        let bundled_bin = dir.path().join("bundled").join(bin_name);
        fs::create_dir_all(sys_bin.parent().unwrap()).expect("create sys dir");
        fs::create_dir_all(bundled_bin.parent().unwrap()).expect("create bundled dir");
        fs::write(&sys_bin, b"system cli").expect("write sys cli");
        fs::write(&bundled_bin, b"bundled cli").expect("write bundled cli");

        // Non-install ops prefer verified system binary FIRST.
        assert!(!should_prefer_system_binary_for_elevation(&[
            "install", "--tun"
        ]));
        assert!(should_prefer_system_binary_for_elevation(&["resume"]));
        assert!(should_prefer_system_binary_for_elevation(&["pause"]));
        assert!(should_prefer_system_binary_for_elevation(&["uninstall"]));
        assert!(should_prefer_system_binary_for_elevation(&[
            "engine", "tun"
        ]));
        assert!(should_prefer_system_binary_for_elevation(&[
            "config",
            "apply-file",
            "/tmp/x"
        ]));

        let chosen_sys = resolve_vdpi_cli_for_elevation_with(
            true,
            std::slice::from_ref(&sys_bin),
            std::slice::from_ref(&bundled_bin),
            is_valid_vdpi_cli_candidate,
        )
        .expect("should pick verified system binary");
        assert_eq!(chosen_sys, strip_windows_verbatim_prefix(&sys_bin));

        // If system binary fails verification, fall back to bundled binary.
        let fallback_bundled = resolve_vdpi_cli_for_elevation_with(
            true,
            std::slice::from_ref(&sys_bin),
            std::slice::from_ref(&bundled_bin),
            |_| false,
        )
        .expect("should fall back to bundled binary when system binary is unverified");
        assert_eq!(fallback_bundled, strip_windows_verbatim_prefix(&bundled_bin));

        // Install ops (`prefer_system_binary = false`) pick bundled binary FIRST.
        let chosen_bundled = resolve_vdpi_cli_for_elevation_with(
            false,
            std::slice::from_ref(&sys_bin),
            std::slice::from_ref(&bundled_bin),
            is_valid_vdpi_cli_candidate,
        )
        .expect("install op should pick bundled binary");
        assert_eq!(chosen_bundled, strip_windows_verbatim_prefix(&bundled_bin));
    }

    #[test]
    fn windows_arg_quoting_parameter_building_and_system32_dir() {
        assert_eq!(quote_windows_arg("config"), "config");
        assert_eq!(quote_windows_arg("--restart"), "--restart");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\vdpi\config.toml"),
            r#""C:\Program Files\vdpi\config.toml""#
        );
        assert_eq!(
            quote_windows_arg(r"C:\dir with space\"),
            r#""C:\dir with space\\""#
        );
        assert_eq!(quote_windows_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_windows_arg(r#"a\"b"#), r#""a\\\"b""#);

        let params = build_windows_parameters(&[
            "config",
            "apply-file",
            r"C:\Users\My User\AppData\Local\vdpi\.vdpi-apply.toml",
            "--restart",
        ])
        .expect("build params");
        assert_eq!(
            params,
            r#"config apply-file "C:\Users\My User\AppData\Local\vdpi\.vdpi-apply.toml" --restart"#
        );

        let nul_err = build_windows_parameters(&["ok", "bad\0arg"])
            .expect_err("NUL byte in Windows args must be rejected");
        assert!(nul_err.contains("NUL"));

        // Elevated ShellExecuteExW lp_directory always resolves to System32, never user-writable dirs.
        assert_eq!(
            resolve_windows_system32_dir_from(
                Some(PathBuf::from(r"C:\Windows\System32")),
                Some(OsStr::new(r"D:\Win")),
                None
            ),
            PathBuf::from(r"C:\Windows\System32")
        );
        assert_eq!(
            resolve_windows_system32_dir_from(None, Some(OsStr::new(r"D:\Windows")), None),
            PathBuf::from(r"D:\Windows").join("System32")
        );
        assert_eq!(
            resolve_windows_system32_dir_from(None, None, Some(OsStr::new(r"E:\WINNT"))),
            PathBuf::from(r"E:\WINNT").join("System32")
        );
        assert_eq!(
            resolve_windows_system32_dir_from(None, None, None),
            PathBuf::from(r"C:\Windows\System32")
        );

        #[cfg(target_os = "windows")]
        {
            let cmd = build_resolved_vdpi_cli_command(
                Path::new(r"C:\Program Files\vdpi\bin\vdpi.exe"),
                &["resume"],
            );
            assert_eq!(
                cmd.get_current_dir(),
                Some(win_elevate::windows_system32_dir().as_path()),
                "direct/already-elevated Windows CLI invocation must pin CWD to System32"
            );
        }
    }

    #[test]
    fn posix_shell_and_applescript_escaping_and_prompt() {
        assert_eq!(
            shell_escape_posix_single_quote("simple").unwrap(),
            "'simple'"
        );
        assert_eq!(shell_escape_posix_single_quote("").unwrap(), "''");
        assert_eq!(
            shell_escape_posix_single_quote("it's").unwrap(),
            "'it'\\''s'"
        );
        assert_eq!(
            shell_escape_posix_single_quote("$(rm -rf /)").unwrap(),
            "'$(rm -rf /)'"
        );
        assert_eq!(
            shell_escape_posix_single_quote("`id`; uname -a").unwrap(),
            "'`id`; uname -a'"
        );
        assert!(shell_escape_posix_single_quote("bad\0arg").is_err());

        let script = build_osascript_elevation_script(
            Path::new("/Applications/vdpi Desktop.app/Contents/Resources/vdpi"),
            &[
                "config",
                "apply-file",
                "/Users/o'connor/dir \"1\"/$HOME/tmp.toml",
                "--restart",
            ],
        )
        .expect("build osascript");
        assert!(script.starts_with("do shell script \""));
        assert!(
            script.contains(
                "with prompt \"vdpi Desktop needs administrator privileges to manage the background service.\""
            ),
            "osascript must include descriptive macOS elevation prompt: {script}"
        );
        assert!(script.ends_with(" with administrator privileges"));
        // Single quote inside path is escaped as '\'' in POSIX, then backslash doubled for AppleScript.
        assert!(script.contains("o'\\\\''connor"));
        // Double quotes are escaped for AppleScript string literal.
        assert!(script.contains("\\\"1\\\""));
        // Dollar expansion remains inside single quotes so sh cannot expand it.
        assert!(script.contains("$HOME"));

        // MAC-R1-01: Non-zero unprivileged GUI uid/gid must be propagated via `/usr/bin/env SUDO_UID=... SUDO_GID=...`.
        let with_ids = build_osascript_elevation_script_with_caller_ids(
            Path::new("/Applications/vdpi Desktop.app/Contents/Resources/vdpi"),
            &["install", "--tun"],
            Some((501, 20)),
        )
        .expect("build osascript with caller ids");
        assert!(
            with_ids.contains(
                "do shell script \"/usr/bin/env SUDO_UID=501 SUDO_GID=20 '/Applications/vdpi Desktop.app/Contents/Resources/vdpi' 'install' '--tun'\""
            ),
            "expected SUDO_UID/SUDO_GID prefix in osascript: {with_ids}"
        );

        let uid_only = build_osascript_elevation_script_with_caller_ids(
            Path::new("/usr/local/bin/vdpi"),
            &["resume"],
            Some((501, 0)),
        )
        .expect("build osascript with nonzero uid and zero gid");
        assert!(uid_only.contains("/usr/bin/env SUDO_UID=501 '/usr/local/bin/vdpi' 'resume'"));
        assert!(!uid_only.contains("SUDO_GID="));

        let root_ids = build_osascript_elevation_script_with_caller_ids(
            Path::new("/usr/local/bin/vdpi"),
            &["resume"],
            Some((0, 0)),
        )
        .expect("build osascript with root ids");
        assert!(!root_ids.contains("SUDO_UID="));
        assert!(!root_ids.contains("/usr/bin/env"));

        assert_eq!(
            escape_applescript_string("a\\b\"c\nd\re\tf").unwrap(),
            "a\\\\b\\\"c\\nd\\re\\tf"
        );
        assert!(escape_applescript_string("bad\0script").is_err());
    }

    #[test]
    fn direct_outcome_mapping_handles_saved_needs_restart_and_redacts_secret_urls() {
        let ok = classify_direct_outcome(
            &CapturedOutput {
                exit_code: Some(0),
                success: true,
                stdout: "Applied DNS https://alice:supersecret@dns.nextdns.io/abc123?key=xyz\n"
                    .to_string(),
                stderr: String::new(),
            },
            true,
        );
        match ok {
            SidecarOutcome::Ok(msg) => {
                assert!(msg.contains("https://dns.nextdns.io"));
                assert!(!msg.contains("supersecret"));
                assert!(!msg.contains("abc123"));
                assert!(!msg.contains("key=xyz"));
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        // Exit code 2 for `config apply-file` maps to SavedNeedsRestart with URL redaction.
        let saved_restart = classify_direct_outcome(
            &CapturedOutput {
                exit_code: Some(2),
                success: false,
                stdout: String::new(),
                stderr: "Saved https://u:pw@dns.example.com/secretpath, restart failed".to_string(),
            },
            true,
        );
        match saved_restart {
            SidecarOutcome::SavedNeedsRestart(msg) => {
                assert!(msg.contains("https://dns.example.com"));
                assert!(!msg.contains("secretpath"));
                assert!(!msg.contains("pw"));
            }
            other => panic!("expected SavedNeedsRestart, got {other:?}"),
        }

        // Exit code 2 for non-apply-file commands remains Err.
        let non_apply_exit2 = classify_direct_outcome(
            &CapturedOutput {
                exit_code: Some(2),
                success: false,
                stdout: String::new(),
                stderr: "invalid argument".to_string(),
            },
            false,
        );
        assert_eq!(
            non_apply_exit2,
            SidecarOutcome::Err("invalid argument".to_string())
        );

        let err = classify_direct_outcome(
            &CapturedOutput {
                exit_code: Some(1),
                success: false,
                stdout: "ignored stdout".to_string(),
                stderr: "Failed probing https://user:pw@dns.example.com/private/token".to_string(),
            },
            false,
        );
        match err {
            SidecarOutcome::Err(msg) => {
                assert!(msg.contains("https://dns.example.com"));
                assert!(!msg.contains("private"));
                assert!(!msg.contains("token"));
                assert!(!msg.contains("pw"));
            }
            other => panic!("expected Err, got {other:?}"),
        }

        let empty_err = classify_direct_outcome(
            &CapturedOutput {
                exit_code: Some(42),
                success: false,
                stdout: "   ".to_string(),
                stderr: String::new(),
            },
            false,
        );
        assert_eq!(
            empty_err,
            SidecarOutcome::Err("vdpi command exited with status code 42.".to_string())
        );
    }

    #[test]
    fn format_non_zero_detail_formats_large_and_ntstatus_exit_codes_as_hex() {
        assert_eq!(
            format_non_zero_detail("vdpi command", Some(42), "", ""),
            "vdpi command exited with status code 42."
        );
        assert_eq!(
            format_non_zero_detail("vdpi command", Some(0xFFFF), "", ""),
            "vdpi command exited with status code 65535."
        );
        assert_eq!(
            format_non_zero_detail("vdpi command", Some(0x0001_0000), "", ""),
            "vdpi command exited with status code 0x00010000."
        );
        assert_eq!(
            format_non_zero_detail("vdpi command", Some(-1_073_741_515), "", ""),
            "vdpi command exited with status code 0xC0000135."
        );
        assert_eq!(
            classify_direct_outcome(
                &CapturedOutput {
                    exit_code: Some(0xC000_0135_u32 as i32),
                    success: false,
                    stdout: String::new(),
                    stderr: String::new(),
                },
                false,
            ),
            SidecarOutcome::Err("vdpi command exited with status code 0xC0000135.".to_string())
        );
        assert_eq!(
            format_non_zero_detail("vdpi command", None, "", ""),
            "vdpi command was terminated before completing."
        );
    }

    #[test]
    fn windows_cleanup_restart_exit_is_scoped_to_remove() {
        let restart = vdpi_packet::driver::PACKET_DRIVER_RESTART_EXIT_CODE as u32;
        let params = build_windows_parameters(&["packet-driver", "remove"]).unwrap();
        assert!(classify_windows_elevated_exit(restart, &params, false).is_err());
        assert!(matches!(
            classify_windows_elevated_exit(restart, "packet-driver install", false),
            Ok(SidecarOutcome::Err(_))
        ));
        assert!(matches!(
            classify_windows_elevated_exit(2, &params, false),
            Ok(SidecarOutcome::Err(_))
        ));
    }

    #[test]
    fn windows_timeout_bound_and_exit_code_mapping() {
        assert_eq!(bounded_timeout_ms(0), 1_000);
        assert_eq!(bounded_timeout_ms(30), 30_000);
        assert_eq!(bounded_timeout_ms(u64::MAX), u32::MAX - 1);
        assert_ne!(
            bounded_timeout_ms(u64::MAX),
            u32::MAX,
            "timeout must NEVER equal Win32 INFINITE (0xFFFFFFFF)"
        );

        assert_eq!(
            classify_windows_exit_code(0, true),
            SidecarOutcome::Ok(String::new())
        );
        assert_eq!(
            classify_windows_exit_code(2, true),
            SidecarOutcome::SavedNeedsRestart(String::new())
        );
        assert_eq!(
            classify_windows_exit_code(2, false),
            SidecarOutcome::Err("Elevated vdpi command failed with exit code 2.".to_string())
        );
        assert_eq!(
            classify_windows_exit_code(WIN32_ERROR_CANCELLED, true),
            SidecarOutcome::Cancelled
        );
        assert_eq!(
            classify_windows_exit_code(5, true),
            SidecarOutcome::Err("Elevated vdpi command failed with exit code 5.".to_string())
        );
        assert_eq!(
            classify_windows_exit_code(0xFFFF, true),
            SidecarOutcome::Err("Elevated vdpi command failed with exit code 65535.".to_string())
        );
        assert_eq!(
            classify_windows_exit_code(0x0001_0000, true),
            SidecarOutcome::Err(
                "Elevated vdpi command failed with exit code 0x00010000.".to_string()
            )
        );
        assert_eq!(
            classify_windows_exit_code(0xC000_0135, true),
            SidecarOutcome::Err(
                "Elevated vdpi command failed with exit code 0xC0000135.".to_string()
            )
        );
    }

    #[test]
    fn macos_osascript_outcome_mapping_handles_cancel_saved_needs_restart_and_redacts_errors() {
        let ok = classify_osascript_outcome(
            &CapturedOutput {
                exit_code: Some(0),
                success: true,
                stdout: "ok https://u:p@dns.nextdns.io/secret".to_string(),
                stderr: String::new(),
            },
            true,
        );
        match ok {
            SidecarOutcome::Ok(msg) => {
                assert!(msg.contains("https://dns.nextdns.io"));
                assert!(!msg.contains("secret"));
            }
            other => panic!("expected Ok, got {other:?}"),
        }

        for cancel_stderr in [
            "36:84: execution error: User canceled. (-128)",
            "execution error: User cancelled.",
            "osascript failed with error -128",
        ] {
            let res = classify_osascript_outcome(
                &CapturedOutput {
                    exit_code: Some(1),
                    success: false,
                    stdout: String::new(),
                    stderr: cancel_stderr.to_string(),
                },
                true,
            );
            assert_eq!(
                res,
                SidecarOutcome::Cancelled,
                "expected Cancelled for {cancel_stderr:?}"
            );
        }

        // AppleScript `do shell script` reports shell exit code 2 via trailing ` (2)`.
        let saved_restart = classify_osascript_outcome(
            &CapturedOutput {
                exit_code: Some(1),
                success: false,
                stdout: String::new(),
                stderr:
                    "36:142: execution error: Saved https://u:pw@dns.example.com/tok, restart failed (2)"
                        .to_string(),
            },
            true,
        );
        match saved_restart {
            SidecarOutcome::SavedNeedsRestart(msg) => {
                assert!(msg.contains("https://dns.example.com"));
                assert!(!msg.contains("tok"));
                assert!(!msg.contains("pw"));
            }
            other => panic!("expected SavedNeedsRestart, got {other:?}"),
        }

        // Trailing `(2)` is NOT SavedNeedsRestart for non-apply-file commands.
        let non_apply = classify_osascript_outcome(
            &CapturedOutput {
                exit_code: Some(1),
                success: false,
                stdout: String::new(),
                stderr: "36:84: execution error: bad flag (2)".to_string(),
            },
            false,
        );
        assert!(matches!(non_apply, SidecarOutcome::Err(_)));

        // Embedded `(2)` with trailing `(1)` is NOT exit code 2.
        let embedded = classify_osascript_outcome(
            &CapturedOutput {
                exit_code: Some(1),
                success: false,
                stdout: String::new(),
                stderr: "36:84: execution error: attempt (2) failed (1)".to_string(),
            },
            true,
        );
        assert!(matches!(embedded, SidecarOutcome::Err(_)));

        // `-1280` must NOT be misclassified as `-128` cancel.
        let non_cancel = classify_osascript_outcome(
            &CapturedOutput {
                exit_code: Some(1),
                success: false,
                stdout: String::new(),
                stderr: "error -1280 talking to https://u:pw@dns.example.com/secretpath"
                    .to_string(),
            },
            true,
        );
        match non_cancel {
            SidecarOutcome::Err(msg) => {
                assert!(msg.contains("-1280"));
                assert!(msg.contains("https://dns.example.com"));
                assert!(!msg.contains("secretpath"));
                assert!(!msg.contains("pw"));
            }
            other => panic!("expected Err, got {other:?}"),
        }
    }

    #[test]
    fn linux_pkexec_outcome_mapping_env_scrubbing_and_appimage_detection() {
        assert_eq!(
            classify_pkexec_outcome(
                &CapturedOutput {
                    exit_code: Some(0),
                    success: true,
                    stdout: "applied".to_string(),
                    stderr: String::new(),
                },
                true
            ),
            SidecarOutcome::Ok("applied".to_string())
        );

        // Exit code 2 for `config apply-file` maps to SavedNeedsRestart.
        let saved_restart = classify_pkexec_outcome(
            &CapturedOutput {
                exit_code: Some(2),
                success: false,
                stdout: String::new(),
                stderr: "saved https://u:pw@dns.example.com/secret, restart failed".to_string(),
            },
            true,
        );
        match saved_restart {
            SidecarOutcome::SavedNeedsRestart(msg) => {
                assert!(msg.contains("https://dns.example.com"));
                assert!(!msg.contains("secret"));
                assert!(!msg.contains("pw"));
            }
            other => panic!("expected SavedNeedsRestart, got {other:?}"),
        }
        assert!(matches!(
            classify_pkexec_outcome(
                &CapturedOutput {
                    exit_code: Some(2),
                    success: false,
                    stdout: String::new(),
                    stderr: "usage error".to_string(),
                },
                false,
            ),
            SidecarOutcome::Err(_)
        ));

        // Exit 126 is always user dismissal in pkexec.
        assert_eq!(
            classify_pkexec_outcome(
                &CapturedOutput {
                    exit_code: Some(126),
                    success: false,
                    stdout: String::new(),
                    stderr: "Error executing command as another user: Not authorized".to_string(),
                },
                true
            ),
            SidecarOutcome::Cancelled
        );

        // Exit 127 with "dismissed" maps to Cancelled.
        assert_eq!(
            classify_pkexec_outcome(
                &CapturedOutput {
                    exit_code: Some(127),
                    success: false,
                    stdout: String::new(),
                    stderr: "Error executing command as another user: Request dismissed"
                        .to_string(),
                },
                true
            ),
            SidecarOutcome::Cancelled
        );

        // Exit 127 without dismissal (e.g. no polkit auth agent) maps to Err.
        let no_agent = classify_pkexec_outcome(
            &CapturedOutput {
                exit_code: Some(127),
                success: false,
                stdout: String::new(),
                stderr: "No authentication agent found".to_string(),
            },
            true,
        );
        assert!(matches!(no_agent, SidecarOutcome::Err(_)));

        // Non-cancel failure redacts URLs.
        let failed = classify_pkexec_outcome(
            &CapturedOutput {
                exit_code: Some(1),
                success: false,
                stdout: String::new(),
                stderr: "apply failed for https://u:pw@dns.example.com/tok123".to_string(),
            },
            true,
        );
        match failed {
            SidecarOutcome::Err(msg) => {
                assert!(msg.contains("https://dns.example.com"));
                assert!(!msg.contains("tok123"));
            }
            other => panic!("expected Err, got {other:?}"),
        }

        // pkexec candidate filtering
        let dir = TestDir::new("pkexec");
        let wrong_name = dir.path().join("sudo");
        fs::write(&wrong_name, b"nope").expect("write wrong helper");
        let pkexec_dir = dir.path().join("dir").join("pkexec");
        fs::create_dir_all(&pkexec_dir).expect("create dir named pkexec");
        let real_pkexec = dir.path().join("pkexec");
        fs::write(&real_pkexec, b"real").expect("write fake pkexec");

        let resolved =
            resolve_pkexec_from_candidates(&[wrong_name, pkexec_dir, real_pkexec.clone()])
                .expect("resolve valid pkexec");
        assert_eq!(resolved, real_pkexec);

        // AppImage FUSE path detection (LIN-03 / LIN-R1-05): detect `.mount_*` in any parent dir.
        assert!(is_appimage_fuse_path(
            Path::new("/tmp/.mount_vdpiAbCd/usr/lib/vdpi Desktop/vdpi"),
            None
        ));
        assert!(is_appimage_fuse_path(
            Path::new("/run/user/1000/.mount_vdpiAbCd/usr/lib/vdpi Desktop/vdpi"),
            None
        ));
        assert!(is_appimage_fuse_path(
            Path::new("/var/tmp/.mount_vdpi999/vdpi"),
            None
        ));
        assert!(is_appimage_fuse_path(
            Path::new("/custom/mount/usr/lib/vdpi Desktop/vdpi"),
            Some(Path::new("/custom/mount"))
        ));
        assert!(!is_appimage_fuse_path(
            Path::new("/usr/local/bin/vdpi"),
            Some(Path::new("/tmp/.mount_vdpiAbCd"))
        ));
        assert!(!is_appimage_fuse_path(
            Path::new("/usr/lib/vdpi Desktop/vdpi"),
            None
        ));

        // Linux AppImage env scrubbing (LIN-07) + LC_ALL/LANGUAGE removal & LC_MESSAGES=C on pkexec (LIN-R1-04 / LIN-R2-01)
        let cmd = build_pkexec_command(
            Path::new("/usr/bin/pkexec"),
            Path::new("/usr/local/bin/vdpi"),
            &["resume"],
        );
        let removed: Vec<String> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for expected in LINUX_SCRUBBED_ENV_VARS {
            assert!(
                removed.iter().any(|k| k == expected),
                "expected env var {expected} to be scrubbed"
            );
        }
        assert!(
            removed.iter().any(|k| k == "LC_ALL"),
            "pkexec command must remove LC_ALL so LC_MESSAGES=C wins"
        );
        assert!(
            removed.iter().any(|k| k == "LANGUAGE"),
            "pkexec command must remove LANGUAGE so LC_MESSAGES=C wins"
        );
        assert!(!removed.iter().any(|k| k == "DISPLAY"));
        assert!(!removed.iter().any(|k| k == "DBUS_SESSION_BUS_ADDRESS"));
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == OsStr::new("LC_MESSAGES") && v == Some(OsStr::new("C"))),
            "pkexec command must pin LC_MESSAGES=C"
        );
    }

    #[cfg(unix)]
    #[test]
    fn appimage_staging_creates_0700_copy_and_cleans_up_via_raii() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new("stage-exec");
        let src_dir = dir.path().join("fuse-src");
        fs::create_dir_all(&src_dir).expect("create src dir");
        let src_bin = src_dir.join("vdpi");
        let payload = b"#!/bin/sh\necho staged\n";
        fs::write(&src_bin, payload).expect("write fake cli");

        let runtime_dir = dir.path().join("runtime");
        let staged_path;
        let exec_dir;
        {
            let guard = stage_executable_copy_in(&src_bin, &runtime_dir, "exec-")
                .expect("stage executable copy");
            staged_path = guard.path().to_path_buf();
            exec_dir = staged_path.parent().unwrap().to_path_buf();

            assert_eq!(staged_path.file_name(), Some(OsStr::new("vdpi")));
            assert_eq!(fs::read(&staged_path).expect("read staged"), payload);

            let runtime_mode = fs::metadata(&runtime_dir)
                .expect("stat runtime dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(runtime_mode, 0o700);

            let exec_dir_mode = fs::metadata(&exec_dir)
                .expect("stat exec dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(exec_dir_mode, 0o700);

            let bin_mode = fs::metadata(&staged_path)
                .expect("stat staged bin")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(bin_mode, 0o700);
        }

        assert!(
            !staged_path.exists(),
            "staged binary must be removed on RAII drop"
        );
        assert!(
            !exec_dir.exists(),
            "exclusive staging dir must be removed on RAII drop"
        );
    }

    #[test]
    fn run_command_with_timeout_returns_promptly_without_deadlock() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new(windows_cmd_exe());
            c.args(["/C", "ping -n 15 127.0.0.1 >nul"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "sleep 15"]);
            c
        };

        let start = Instant::now();
        let err = run_command_with_timeout(&mut cmd, Duration::from_millis(120))
            .expect_err("long-running command must time out");
        assert!(err.contains("timed out"), "unexpected err: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timeout must return promptly without waiting for child exit"
        );
    }

    #[test]
    fn user_config_dir_refuses_temp_dir_fallback_and_unsafe_paths() {
        let temp_dir = std::env::temp_dir();

        assert!(resolve_user_config_dir_from(Path::new("config.toml"), &temp_dir).is_err());
        assert!(resolve_user_config_dir_from(Path::new("relative/config.toml"), &temp_dir).is_err());
        assert!(
            resolve_user_config_dir_from(&temp_dir.join("config.toml"), &temp_dir).is_err(),
            "must refuse shared system temp_dir for secret config handoff"
        );

        #[cfg(unix)]
        {
            assert!(resolve_user_config_dir_from(Path::new("/tmp/config.toml"), &temp_dir).is_err());
            assert!(
                resolve_user_config_dir_from(Path::new("/var/tmp/config.toml"), &temp_dir).is_err()
            );
            assert!(resolve_user_config_dir_from(
                Path::new("/home/alice/../bob/.config/vdpi/config.toml"),
                &temp_dir
            )
            .is_err());
            assert_eq!(
                resolve_user_config_dir_from(
                    Path::new("/home/alice/.config/vdpi/config.toml"),
                    &temp_dir
                )
                .expect("valid user config dir"),
                PathBuf::from("/home/alice/.config/vdpi")
            );
        }

        #[cfg(windows)]
        {
            assert!(resolve_user_config_dir_from(
                Path::new(r"C:\Users\Alice\..\Bob\vdpi\config.toml"),
                &temp_dir
            )
            .is_err());
            assert_eq!(
                resolve_user_config_dir_from(
                    Path::new(r"C:\Users\Alice\AppData\Local\vdpi\config.toml"),
                    &temp_dir
                )
                .expect("valid windows user config dir"),
                PathBuf::from(r"C:\Users\Alice\AppData\Local\vdpi")
            );
        }
    }

    #[test]
    fn unique_temp_tokens_are_distinct_and_high_entropy() {
        let t1 = unique_temp_token(42, 1, 100);
        let t2 = unique_temp_token(42, 1, 100);
        assert_ne!(t1, t2);
        let parts: Vec<&str> = t1.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "42");
        assert_eq!(parts[1], "1");
        assert_eq!(parts[2].len(), 32);
        assert!(parts[2].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sweep_stale_temp_files_removes_only_orphaned_apply_temp_files() {
        let dir = TestDir::new("sweep");
        let stale_toml = dir.path().join(".vdpi-apply-123.0.deadbeef.toml");
        let stale_tmp = dir.path().join(".vdpi-apply-stage-123.0.deadbeef.tmp");
        let keep_config = dir.path().join("config.toml");
        let keep_prefs = dir.path().join("gui-prefs.json");
        let keep_subdir = dir.path().join(".vdpi-apply-dir.toml");

        fs::write(&stale_toml, b"secret").expect("write stale toml");
        fs::write(&stale_tmp, b"stage").expect("write stale tmp");
        fs::write(&keep_config, b"real config").expect("write real config");
        fs::write(&keep_prefs, b"{}").expect("write prefs");
        fs::create_dir_all(&keep_subdir).expect("create dir with matching name");

        let removed = sweep_stale_temp_files_in(dir.path());
        assert_eq!(removed, 2);
        assert!(!stale_toml.exists());
        assert!(!stale_tmp.exists());
        assert!(keep_config.is_file());
        assert!(keep_prefs.is_file());
        assert!(keep_subdir.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn sweep_stale_staged_exec_dirs_removes_only_matching_owned_dirs() {
        use std::os::unix::fs::symlink;

        let dir = TestDir::new("sweep-exec");
        let stale_one = dir.path().join("vdpi-exec-111");
        let stale_two = dir.path().join("vdpi-exec-222");
        let keep_other = dir.path().join("other-exec-333");
        let keep_file = dir.path().join("vdpi-exec-regular-file");
        let keep_link = dir.path().join("vdpi-exec-symlink");

        fs::create_dir_all(&stale_one).expect("create stale_one");
        fs::create_dir_all(&stale_two).expect("create stale_two");
        fs::create_dir_all(&keep_other).expect("create keep_other");
        fs::write(stale_one.join("vdpi"), b"bin1").expect("write bin1");
        fs::write(stale_two.join("vdpi"), b"bin2").expect("write bin2");
        fs::write(keep_other.join("vdpi"), b"other").expect("write other bin");
        fs::write(&keep_file, b"file").expect("write regular file");
        symlink(&keep_other, &keep_link).expect("create symlink dir");

        // SAFETY: POSIX `geteuid(2)` is always safe to call and never fails.
        let current_uid: u32 = unsafe { libc::geteuid() };
        let mismatched_uid = current_uid.wrapping_add(1);

        // Must never touch directories owned by another user.
        assert_eq!(
            sweep_stale_staged_exec_dirs_in(dir.path(), "vdpi-exec-", Some(mismatched_uid)),
            0
        );
        assert!(stale_one.is_dir());
        assert!(stale_two.is_dir());

        // Sweeps current-user-owned `vdpi-exec-*` staging dirs while preserving
        // non-matching dirs, regular files, and symlinks.
        assert_eq!(
            sweep_stale_staged_exec_dirs_in(dir.path(), "vdpi-exec-", Some(current_uid)),
            2
        );
        assert!(!stale_one.exists());
        assert!(!stale_two.exists());
        assert!(keep_other.join("vdpi").is_file());
        assert!(keep_file.is_file());
        assert!(fs::symlink_metadata(&keep_link)
            .expect("symlink must remain untouched")
            .file_type()
            .is_symlink());
    }

    #[test]
    fn apply_config_via_temp_file_writes_rendered_toml_never_leaks_argv_and_cleans_up() {
        let dir = TestDir::new("apply-config");
        let nested_dir = dir.path().join("private-cfg");
        let secret_doh = "https://alice:topsecret@dns.nextdns.io/mysecretprofile?token=xyz999";
        let cfg = FileConfig {
            schema_version: Some(1),
            engine: Some(EngineMode::Tun),
            doh: Some(true),
            block_quic: Some(true),
            dns_addr: Some(secret_doh.to_string()),
            bypass_domains: Some(vec!["example.com".to_string()]),
            split_tunnel_mode: Some(SplitTunnelMode::Exclude),
            split_tunnel_apps: Some(vec!["discord".to_string()]),
            ..Default::default()
        };
        let expected_toml = render_config_toml(&cfg);

        // 1. Success path with `--restart`: verify argv, file contents, Unix 0700/0600 modes, and cleanup.
        let observed_temp_path = RefCell::new(None::<PathBuf>);
        let outcome =
            apply_config_via_temp_file_in(&nested_dir, &cfg, true, |args, timeout| {
                assert!(timeout > 0);
                assert_eq!(args.len(), 4);
                assert_eq!(args[0], "config");
                assert_eq!(args[1], "apply-file");
                assert_eq!(args[3], "--restart");

                for arg in args {
                    assert!(
                        !arg.contains("topsecret")
                            && !arg.contains("mysecretprofile")
                            && !arg.contains("xyz999")
                            && !arg.contains("dns.nextdns.io"),
                        "secret DoH URL must NEVER appear on argv: {arg}"
                    );
                }

                let tmp_path = PathBuf::from(args[2]);
                assert_eq!(tmp_path.parent(), Some(nested_dir.as_path()));
                assert!(tmp_path.is_file(), "temp file must exist while runner executes");

                let written = fs::read_to_string(&tmp_path).expect("read temp config toml");
                assert_eq!(written, expected_toml);

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let dir_mode = fs::metadata(&nested_dir)
                        .expect("stat newly created config dir")
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(dir_mode, 0o700, "newly created config dir must be 0700");

                    let mode = fs::metadata(&tmp_path)
                        .expect("stat temp config file")
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(mode, 0o600, "temp config file must be owner-only 0600");
                }

                *observed_temp_path.borrow_mut() = Some(tmp_path);
                SidecarOutcome::Ok("applied".to_string())
            });
        assert_eq!(outcome, SidecarOutcome::Ok("applied".to_string()));
        let first_tmp = observed_temp_path
            .borrow()
            .clone()
            .expect("recorded temp path");
        assert!(
            !first_tmp.exists(),
            "temp config file must be removed after Ok"
        );

        // 2. SavedNeedsRestart path: verify propagation and unconditional cleanup.
        let restart_tmp = RefCell::new(None::<PathBuf>);
        let restart_outcome =
            apply_config_via_temp_file_in(&nested_dir, &cfg, true, |args, _| {
                *restart_tmp.borrow_mut() = Some(PathBuf::from(args[2]));
                SidecarOutcome::SavedNeedsRestart("restart failed".to_string())
            });
        assert_eq!(
            restart_outcome,
            SidecarOutcome::SavedNeedsRestart("restart failed".to_string())
        );
        assert!(
            !restart_tmp.borrow().as_ref().unwrap().exists(),
            "temp config file must be removed after SavedNeedsRestart"
        );

        // 3. Cancelled path without `--restart`: verify no `--restart` flag and unconditional cleanup.
        let cancel_tmp = RefCell::new(None::<PathBuf>);
        let cancel_outcome =
            apply_config_via_temp_file_in(&nested_dir, &cfg, false, |args, _| {
                assert_eq!(args.len(), 3);
                assert_eq!(args[0], "config");
                assert_eq!(args[1], "apply-file");
                *cancel_tmp.borrow_mut() = Some(PathBuf::from(args[2]));
                SidecarOutcome::Cancelled
            });
        assert_eq!(cancel_outcome, SidecarOutcome::Cancelled);
        assert!(
            !cancel_tmp.borrow().as_ref().unwrap().exists(),
            "temp config file must be removed after Cancelled"
        );

        // 4. Error path: verify unconditional cleanup.
        let err_tmp = RefCell::new(None::<PathBuf>);
        let err_outcome = apply_config_via_temp_file_in(&nested_dir, &cfg, false, |args, _| {
            *err_tmp.borrow_mut() = Some(PathBuf::from(args[2]));
            SidecarOutcome::Err("apply failed".to_string())
        });
        assert_eq!(err_outcome, SidecarOutcome::Err("apply failed".to_string()));
        assert!(
            !err_tmp.borrow().as_ref().unwrap().exists(),
            "temp config file must be removed after Err"
        );

        // 5. Panic path: verify RAII guard still cleans up temp file during unwind.
        let panic_tmp = RefCell::new(None::<PathBuf>);
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            apply_config_via_temp_file_in(&nested_dir, &cfg, false, |args, _| {
                *panic_tmp.borrow_mut() = Some(PathBuf::from(args[2]));
                panic!("simulated runner panic");
            })
        }));
        assert!(panicked.is_err());
        assert!(
            !panic_tmp.borrow().as_ref().unwrap().exists(),
            "temp config file must be removed even on panic"
        );

        // 6. Symlink/junction/traversal parent dirs are rejected before writing secret config.
        let traversal_dir = nested_dir.join("..").join("private-cfg");
        assert!(write_atomic_owner_only_temp_file(&traversal_dir, b"secret").is_err());

        #[cfg(unix)]
        {
            let link_dir = dir.path().join("symlink-cfg");
            std::os::unix::fs::symlink(&nested_dir, &link_dir).expect("create symlink dir");
            assert!(write_atomic_owner_only_temp_file(&link_dir, b"secret").is_err());
            assert!(write_atomic_owner_only_temp_file(&link_dir.join("sub"), b"secret").is_err());
            assert!(
                check_ancestors_under_roots(&link_dir, std::slice::from_ref(&link_dir)).is_err()
            );
            assert!(check_ancestors_under_roots(
                &link_dir.join("sub"),
                std::slice::from_ref(&link_dir)
            )
            .is_err());
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let junction_dir = dir.path().join("junction-cfg");
            let status = Command::new(windows_cmd_exe())
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
                .args([
                    OsStr::new("/C"),
                    OsStr::new("mklink"),
                    OsStr::new("/J"),
                    junction_dir.as_os_str(),
                    nested_dir.as_os_str(),
                ])
                .status()
                .expect("spawn mklink /J");
            assert!(status.success(), "mklink /J must create junction");
            assert!(write_atomic_owner_only_temp_file(&junction_dir, b"secret").is_err());
            assert!(
                write_atomic_owner_only_temp_file(&junction_dir.join("sub"), b"secret").is_err()
            );
            assert!(
                check_ancestors_under_roots(&junction_dir, std::slice::from_ref(&junction_dir))
                    .is_err()
            );
            assert!(check_ancestors_under_roots(
                &junction_dir.join("sub"),
                std::slice::from_ref(&junction_dir)
            )
            .is_err());
            let _ = fs::remove_dir(&junction_dir);
        }

        // Directory must have zero leftover temp or staging files.
        let leftover: Vec<PathBuf> = fs::read_dir(&nested_dir)
            .expect("list test dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        assert!(
            leftover.is_empty(),
            "expected zero leftover temp files, found: {leftover:?}"
        );
    }

    #[test]
    fn bundled_cli_candidates_exclude_installed_and_system_paths() {
        let dir = TestDir::new("bundled-only-candidates");
        let fake_exe = dir.path().join("app").join("vdpi-desktop.exe");
        let res_dir = dir.path().join("res");
        let installed = dir.path().join("home").join(".vdpi").join("bin").join(expected_cli_binary_name());

        let bundled = build_bundled_cli_candidates_with(
            Some(&fake_exe),
            Some(&res_dir),
            None,
        );
        assert!(bundled.contains(&dir.path().join("app").join(expected_cli_binary_name())));
        assert!(bundled.contains(&dir.path().join("app").join("resources").join(expected_cli_binary_name())));
        assert!(bundled.contains(&res_dir.join(expected_cli_binary_name())));
        assert!(!bundled.contains(&installed));
        assert!(!bundled.contains(&PathBuf::from("/usr/local/bin/vdpi")));
    }

    #[test]
    fn unix_system_cli_metadata_allows_debian_staff_parent_only_on_linux() {
        let usr_local_bin = Path::new("/usr/local/bin");
        let other_dir = Path::new("/usr/bin");
        let linux_gids: &[u32] = &[0, 50];

        // Debian `/usr/local/bin` (`02775` root:staff or root:root) is allowed on Linux when
        // the binary itself is root-owned and not group/world-writable.
        assert!(is_verified_unix_system_cli_metadata_for(
            0, 0o100755, usr_local_bin, 0, 50, 0o042775, linux_gids
        ));
        assert!(is_verified_unix_system_cli_metadata_for(
            0, 0o100755, usr_local_bin, 0, 0, 0o042775, &[0]
        ));
        // Untrusted group ID on `/usr/local/bin` must be rejected even with `02775`.
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, usr_local_bin, 0, 1000, 0o042775, linux_gids
        ));
        // Any parent directory other than `/usr/local/bin` must reject `02775` even on Linux.
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, other_dir, 0, 50, 0o042775, linux_gids
        ));
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, other_dir, 0, 0, 0o042775, &[0]
        ));
        // Non-Linux (macOS, empty allowed_staff_gids) still rejects setgid group-writable parent dirs.
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, usr_local_bin, 0, 0, 0o042775, &[]
        ));
        // Plain 0775 (without setgid) and world-writable 02777 are rejected even on Linux.
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, usr_local_bin, 0, 50, 0o040775, linux_gids
        ));
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100755, usr_local_bin, 0, 50, 0o042777, linux_gids
        ));
        // Binary itself must ALWAYS remain root-owned and not group/world-writable.
        assert!(!is_verified_unix_system_cli_metadata_for(
            0, 0o100775, usr_local_bin, 0, 50, 0o042775, linux_gids
        ));
        assert!(!is_verified_unix_system_cli_metadata_for(
            1000, 0o100755, usr_local_bin, 0, 50, 0o042775, linux_gids
        ));
    }

    #[test]
    fn windows_launch_error_and_pkexec_no_agent_return_actionable_messages() {
        assert_eq!(
            classify_windows_launch_error(WIN32_ERROR_CANCELLED),
            SidecarOutcome::Cancelled
        );

        for (code, expected_substr) in [
            (225, "Defender"),
            (226, "quarantined"),
            (740, "elevation"),
            (786, "policy"),
            (1260, "SmartScreen"),
            (4551, "Smart App Control"),
            (5, "Access denied"),
            (2, "could not be found"),
            (3, "could not be found"),
        ] {
            match classify_windows_launch_error(code) {
                SidecarOutcome::Err(msg) => {
                    assert!(
                        msg.contains(expected_substr),
                        "Win32 error {code} message should mention {expected_substr:?}, got: {msg}"
                    );
                    assert!(
                        msg.contains(&code.to_string()),
                        "Win32 error {code} message should include numeric code, got: {msg}"
                    );
                }
                other => panic!("expected Err for Win32 error {code}, got {other:?}"),
            }
        }

        match classify_windows_launch_error(9999) {
            SidecarOutcome::Err(msg) => assert!(msg.contains("9999")),
            other => panic!("expected Err for fallback Win32 error, got {other:?}"),
        }

        let no_agent = classify_pkexec_outcome(
            &CapturedOutput {
                exit_code: Some(127),
                success: false,
                stdout: String::new(),
                stderr: "Error executing command as another user: No authentication agent found."
                    .to_string(),
            },
            false,
        );
        match no_agent {
            SidecarOutcome::Err(msg) => {
                assert!(msg.contains("Polkit authentication agent"));
                assert!(msg.contains("sudo vdpi ..."));
            }
            other => panic!("expected actionable Err for pkexec no auth agent, got {other:?}"),
        }
    }

    #[test]
    fn resolve_bundled_vdpi_cli_and_run_bundled_vdpi_cli_behavior() {
        let dir = TestDir::new("bundled-resolve-run");
        let bin_name = expected_cli_binary_name();
        let desktop_name = if cfg!(windows) {
            "vdpi-desktop.exe"
        } else {
            "vdpi-desktop"
        };

        let desktop_file = dir.path().join(desktop_name);
        fs::write(&desktop_file, b"gui").expect("write fake desktop");
        let fake_dir = dir.path().join("subdir").join(bin_name);
        fs::create_dir_all(&fake_dir).expect("create fake bin dir");

        // Missing/invalid candidates return actionable reinstall/quarantine message.
        let missing_err = resolve_bundled_vdpi_cli_from_candidates(&[
            desktop_file.clone(),
            fake_dir.clone(),
            dir.path().join("missing").join(bin_name),
        ])
        .expect_err("missing bundled cli must error");
        assert!(missing_err.contains("Reinstall vdpi Desktop"));
        assert!(missing_err.contains("quarantine"));

        // Valid bundled binary is resolved cleanly.
        let bundled_bin = dir.path().join("resources").join(bin_name);
        fs::create_dir_all(bundled_bin.parent().unwrap()).expect("create resources dir");
        fs::write(&bundled_bin, b"cli").expect("write fake bundled cli");

        let resolved = resolve_bundled_vdpi_cli_from_candidates(&[
            desktop_file,
            fake_dir,
            bundled_bin.clone(),
        ])
        .expect("should resolve valid bundled binary");
        assert_eq!(resolved, strip_windows_verbatim_prefix(&bundled_bin));

        // `run_bundled_vdpi_cli` strictly rejects NUL bytes for both direct and elevated modes.
        for elevated in [false, true] {
            match run_bundled_vdpi_cli(&["install", "bad\0arg"], elevated, 5) {
                SidecarOutcome::Err(msg) => assert!(msg.contains("NUL")),
                other => panic!("expected NUL error, got {other:?}"),
            }
        }

        // `run_bundled_vdpi_cli_with` propagates resolver errors without executing.
        let resolve_err = run_bundled_vdpi_cli_with(
            &["install"],
            true,
            30,
            || Err("bundled missing".to_string()),
            |_, _, _, _, _| panic!("executor must not run when bundled resolution fails"),
        );
        assert_eq!(resolve_err, SidecarOutcome::Err("bundled missing".to_string()));

        // `run_bundled_vdpi_cli_with` forwards resolved path, elevation flag, timeout, and
        // `allow_saved_needs_restart` properly.
        let install_res = run_bundled_vdpi_cli_with(
            &["install", "--tun"],
            true,
            45,
            || Ok(bundled_bin.clone()),
            |bin, args, elevated, timeout, allow_restart| {
                assert_eq!(bin, bundled_bin.as_path());
                assert_eq!(args, &["install", "--tun"]);
                assert!(elevated);
                assert_eq!(timeout, 45);
                assert!(!allow_restart);
                SidecarOutcome::Ok("installed".to_string())
            },
        );
        assert_eq!(install_res, SidecarOutcome::Ok("installed".to_string()));

        let apply_res = run_bundled_vdpi_cli_with(
            &["config", "apply-file", "/tmp/cfg.toml", "--restart"],
            false,
            90,
            || Ok(bundled_bin.clone()),
            |bin, args, elevated, timeout, allow_restart| {
                assert_eq!(bin, bundled_bin.as_path());
                assert_eq!(args[0], "config");
                assert!(!elevated);
                assert_eq!(timeout, 90);
                assert!(allow_restart);
                SidecarOutcome::SavedNeedsRestart("restart pending".to_string())
            },
        );
        assert_eq!(
            apply_res,
            SidecarOutcome::SavedNeedsRestart("restart pending".to_string())
        );
    }

    #[test]
    fn netreset_temp_file_sweep_creation_and_self_exe_validation() {
        let dir = TestDir::new("netreset-helpers");

        // `sweep_stale_temp_files_in` removes orphaned `.vdpi-netreset-*.json` and `.tmp` files.
        let stale_json = dir.path().join(".vdpi-netreset-123.0.deadbeef.json");
        let stale_tmp = dir.path().join(".vdpi-netreset-123.0.deadbeef.tmp");
        let keep_json = dir.path().join("gui-prefs.json");
        fs::write(&stale_json, b"{}").expect("write stale netreset json");
        fs::write(&stale_tmp, b"tmp").expect("write stale netreset tmp");
        fs::write(&keep_json, b"{}").expect("write normal json");

        let removed = sweep_stale_temp_files_in(dir.path());
        assert_eq!(removed, 2);
        assert!(!stale_json.exists());
        assert!(!stale_tmp.exists());
        assert!(keep_json.is_file());

        // Exclusive result file creation creates an empty `.vdpi-netreset-*.json` file
        // that `TempFileGuard` removes on drop, and empty/malformed contents yield `None`.
        let guard = create_exclusive_netreset_result_file(dir.path())
            .expect("create exclusive netreset result file");
        let res_path = guard.path().to_path_buf();
        let res_name = res_path
            .file_name()
            .and_then(OsStr::to_str)
            .expect("utf-8 filename");
        assert!(res_name.starts_with(".vdpi-netreset-"));
        assert!(res_name.ends_with(".json"));
        assert_eq!(
            fs::symlink_metadata(&res_path)
                .expect("stat result file")
                .len(),
            0
        );
        assert!(read_network_reset_report_file(&res_path).is_none());

        fs::write(&res_path, b"not valid json").expect("write malformed json");
        assert!(read_network_reset_report_file(&res_path).is_none());

        drop(guard);
        assert!(!res_path.exists());

        // `validate_self_exe_for_elevation` accepts regular files and rejects directories/missing/traversal.
        let fake_exe = dir.path().join("vdpi-desktop.exe");
        fs::write(&fake_exe, b"bin").expect("write fake exe");
        assert_eq!(
            validate_self_exe_for_elevation(&fake_exe).expect("valid regular file"),
            strip_windows_verbatim_prefix(&fake_exe)
        );
        assert!(validate_self_exe_for_elevation(dir.path()).is_err());
        assert!(validate_self_exe_for_elevation(&dir.path().join("missing.exe")).is_err());
        assert!(validate_self_exe_for_elevation(&dir.path().join("..").join("vdpi-desktop.exe")).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_exe = dir.path().join("link-desktop");
            symlink(&fake_exe, &link_exe).expect("create symlink exe");
            assert!(validate_self_exe_for_elevation(&link_exe).is_err());
        }
    }

    #[test]
    fn bounded_pipe_drain_and_wait_ms_prevent_grandchild_deadlock_and_infinite_wait() {
        // Normal EOF delivers captured bytes promptly.
        let (tx_ok, rx_ok) = mpsc::channel();
        tx_ok.send(b"vdpi 0.6.3\n".to_vec()).expect("send bytes");
        assert_eq!(
            drain_pipe_with_timeout(&rx_ok, Duration::from_millis(200)),
            b"vdpi 0.6.3\n"
        );

        // Open sender (simulating an inherited grandchild handle keeping stdout/stderr open)
        // returns promptly after the bounded timeout instead of deadlocking forever.
        let (_held_tx, rx_stuck) = mpsc::channel::<Vec<u8>>();
        let start = Instant::now();
        let drained = drain_pipe_with_timeout(&rx_stuck, Duration::from_millis(60));
        assert!(drained.is_empty());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "bounded pipe drain must not block indefinitely when a grandchild holds the pipe open"
        );

        // Windows WaitForSingleObject millisecond conversion rounds sub-ms up to 1ms
        // and never returns INFINITE (u32::MAX).
        assert_eq!(duration_to_wait_ms(Duration::ZERO), 0);
        assert_eq!(duration_to_wait_ms(Duration::from_micros(250)), 1);
        assert_eq!(duration_to_wait_ms(Duration::from_millis(120)), 120);
        assert_eq!(
            duration_to_wait_ms(Duration::from_secs(u64::MAX)),
            u32::MAX - 1
        );
        assert_ne!(duration_to_wait_ms(Duration::from_secs(u64::MAX)), u32::MAX);
    }

    #[test]
    fn windows_user_config_dir_prefers_known_local_appdata_and_never_falls_back_to_programdata() {
        let temp_dir = Path::new(r"C:\Windows\Temp");

        // 1. Prefers SHGetKnownFolderPath(FOLDERID_LocalAppData) over env vars and strips verbatim prefix.
        assert_eq!(
            resolve_windows_user_config_dir_from(
                Some(PathBuf::from(r"\\?\C:\Users\Alice\AppData\Local")),
                Some(OsStr::new(r"D:\EnvLocal")),
                Some(OsStr::new(r"E:\EnvProfile")),
                temp_dir,
            )
            .expect("known LocalAppData should win"),
            PathBuf::from(r"C:\Users\Alice\AppData\Local").join("vdpi")
        );

        // 2. Rejects UNC/traversal/temp-dir KnownFolder values and falls back to env vars.
        assert_eq!(
            resolve_windows_user_config_dir_from(
                Some(PathBuf::from(r"\\attacker\share\Local")),
                Some(OsStr::new(r"C:\Users\Bob\AppData\Local")),
                None,
                temp_dir,
            )
            .expect("valid LOCALAPPDATA fallback"),
            PathBuf::from(r"C:\Users\Bob\AppData\Local").join("vdpi")
        );
        assert_eq!(
            resolve_windows_user_config_dir_from(
                Some(PathBuf::from(r"C:\Users\Alice\..\Evil")),
                Some(OsStr::new(r"C:\Windows\Temp")),
                Some(OsStr::new(r"C:\Users\Carol")),
                temp_dir,
            )
            .expect("valid USERPROFILE fallback"),
            PathBuf::from(r"C:\Users\Carol")
                .join("AppData")
                .join("Local")
                .join("vdpi")
        );

        // 3. When all per-user sources are missing or invalid, refuses to fall back to read-only ProgramData.
        let err = resolve_windows_user_config_dir_from(None, None, None, temp_dir)
            .expect_err("must fail instead of falling back to read-only ProgramData");
        assert!(
            err.contains("ProgramData"),
            "error should explain refusal to fall back to ProgramData: {err}"
        );
    }
}
