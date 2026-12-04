//! Pinned SHA-256 on-demand WinDivert driver downloader, verifier, and SCM teardown.

use crate::{PacketDriverProgress, PacketDriverStatus};
use anyhow::{bail, Context, Result};
use ring::digest::{Context as Sha256Context, SHA256};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub const WINDIVERT_VERSION: &str = "2.2.2-A";
pub const WINDIVERT_DOWNLOAD_URL: &str =
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip";
pub const WINDIVERT_ZIP_SHA256: &str =
    "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15";
pub const WINDIVERT_X64_DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
pub const WINDIVERT_X64_SYS_SHA256: &str =
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";
pub const WINDIVERT_X86_DLL_SHA256: &str =
    "a321649090c21aaa7529ce5d019d242b1d5f2a2aff04bc3224db409641604a83";
pub const WINDIVERT_X86_SYS_SHA256: &str =
    "2f43f4251be4d72dd56c91bf6cce475d379eb9ba6c4dda2be3022ea633d5e807";

const SHA256_READ_CHUNK_BYTES: usize = 64 * 1024;

/// The driver has not been removed. Restart Windows and retry cleanup.
#[derive(Debug)]
pub struct PacketDriverRestartRequired;

impl std::fmt::Display for PacketDriverRestartRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WinDivert is still registered or loaded. Restart Windows, then retry cleanup before starting Packet Mode again.")
    }
}

impl std::error::Error for PacketDriverRestartRequired {}

/// Dedicated exit status for a cleanup that requires a restart and retry.
pub const PACKET_DRIVER_RESTART_EXIT_CODE: i32 = 23;

#[cfg(windows)]
const MAX_WINDIVERT_ZIP_BYTES: u64 = 10 * 1024 * 1024;
#[cfg(any(windows, test))]
const MAX_REDIRECT_HOPS: usize = 5;
#[cfg(any(windows, test))]
const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
#[cfg(any(windows, test))]
const GITHUB_WINDIVERT_PATH_PREFIX: &str = "/basil00/WinDivert/releases/download/";

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DriverArchSpec<'a> {
    arch_dir: &'a str,
    dll_filename: &'a str,
    sys_filename: &'a str,
    dll_sha256: &'a str,
    sys_sha256: &'a str,
}

#[cfg(any(windows, test))]
#[allow(dead_code)]
const X64_ARCH_SPEC: DriverArchSpec<'static> = DriverArchSpec {
    arch_dir: "x64",
    dll_filename: "WinDivert.dll",
    sys_filename: "WinDivert64.sys",
    dll_sha256: WINDIVERT_X64_DLL_SHA256,
    sys_sha256: WINDIVERT_X64_SYS_SHA256,
};

#[cfg(any(windows, test))]
#[allow(dead_code)]
const X86_ARCH_SPEC: DriverArchSpec<'static> = DriverArchSpec {
    arch_dir: "x86",
    dll_filename: "WinDivert.dll",
    sys_filename: "WinDivert32.sys",
    dll_sha256: WINDIVERT_X86_DLL_SHA256,
    sys_sha256: WINDIVERT_X86_SYS_SHA256,
};

#[cfg(windows)]
fn current_windows_arch_spec() -> Option<DriverArchSpec<'static>> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(X64_ARCH_SPEC)
    }
    #[cfg(target_arch = "x86")]
    {
        Some(X86_ARCH_SPEC)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        None
    }
}

pub fn default_packet_driver_dir() -> PathBuf {
    #[cfg(windows)]
    {
        win_impl::owned_driver_dir()
            .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData\vdpi\runtime\packet"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/vdpi/packet")
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

/// Computes the lowercase 64-character SHA-256 hex digest of an in-memory slice.
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut ctx = Sha256Context::new(&SHA256);
    ctx.update(data);
    encode_hex_lower(ctx.finish().as_ref())
}

/// Computes the lowercase 64-character SHA-256 hex digest of a regular file on disk.
/// Refuses symlinks and non-regular files to fail closed against path substitution.
pub fn sha256_file(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path).with_context(|| {
        format!(
            "failed to inspect {} before SHA-256 hashing",
            path.display()
        )
    })?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing to hash non-regular file or symlink at {}",
            path.display()
        );
    }

    let file = fs::File::open(path)
        .with_context(|| format!("failed to open {} for SHA-256 hashing", path.display()))?;
    sha256_reader(file).with_context(|| format!("failed reading {} during SHA-256", path.display()))
}

fn sha256_reader(mut file: impl Read) -> io::Result<String> {
    let mut ctx = Sha256Context::new(&SHA256);
    let mut buf = [0u8; SHA256_READ_CHUNK_BYTES];

    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => ctx.update(&buf[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    Ok(encode_hex_lower(ctx.finish().as_ref()))
}

/// Verifies that `path` is a regular file whose SHA-256 digest matches `expected_hex`.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid expected SHA-256 digest '{expected_hex}'");
    }

    let actual = sha256_file(path)?;
    if !constant_time_eq_bytes(actual.as_bytes(), expected.as_bytes()) {
        bail!(
            "SHA-256 mismatch for {}: expected {expected}, got {actual}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn is_allowed_download_host(host: &str) -> bool {
    ALLOWED_DOWNLOAD_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
}

#[cfg(any(windows, test))]
fn validate_windivert_url(url: &reqwest::Url, label: &str) -> Result<()> {
    if url.scheme() != "https" {
        bail!("refusing non-HTTPS URL for {label}: {url}");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("refusing URL with embedded credentials for {label}: {url}");
    }
    if url.port_or_known_default() != Some(443) {
        bail!("refusing non-standard HTTPS port for {label}: {url}");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("URL for {label} is missing a host: {url}"))?;
    if !is_allowed_download_host(host) {
        bail!(
            "refusing untrusted download host '{host}' for {label} (only github.com, objects.githubusercontent.com, and release-assets.githubusercontent.com are allowed)"
        );
    }
    if host.eq_ignore_ascii_case("github.com") {
        let path = url.path();
        let lower_path = path.to_ascii_lowercase();
        let suffix = path.strip_prefix(GITHUB_WINDIVERT_PATH_PREFIX);
        let valid_release_asset = matches!(
            suffix.map(|s| s.split('/').collect::<Vec<_>>()),
            Some(parts)
                if parts.len() == 2
                    && !parts[0].is_empty()
                    && parts[1] == "WinDivert-2.2.2-A.zip"
        );
        if !valid_release_asset
            || path.contains("..")
            || lower_path.contains("%2e")
            || lower_path.contains("%2f")
            || lower_path.contains("%5c")
            || path.contains('\\')
        {
            bail!(
                "refusing untrusted github.com path '{path}' for {label} (must be under {GITHUB_WINDIVERT_PATH_PREFIX})"
            );
        }
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn validate_windivert_redirect_hop(next_url: &reqwest::Url, previous_hops: usize) -> Result<()> {
    if previous_hops > MAX_REDIRECT_HOPS {
        bail!(
            "too many redirects while downloading WinDivert (exceeded {MAX_REDIRECT_HOPS}-hop limit)"
        );
    }
    validate_windivert_url(next_url, "WinDivert download redirect")
}

#[cfg(any(windows, test))]
fn build_windivert_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        match validate_windivert_redirect_hop(attempt.url(), attempt.previous().len()) {
            Ok(()) => attempt.follow(),
            Err(err) => attempt.error(io::Error::new(
                io::ErrorKind::PermissionDenied,
                err.to_string(),
            )),
        }
    })
}

#[cfg(any(windows, test))]
fn inspect_windows_driver_dir(
    dir: &Path,
    spec: &DriverArchSpec<'_>,
    driver_active: bool,
) -> PacketDriverStatus {
    let dll_path = dir.join(spec.dll_filename);
    let sys_path = dir.join(spec.sys_filename);

    let dll_exists = fs::symlink_metadata(&dll_path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    let sys_exists = fs::symlink_metadata(&sys_path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    let installed = dll_exists && sys_exists;

    let (verified, message) = if installed {
        match (
            verify_file_sha256(&dll_path, spec.dll_sha256),
            verify_file_sha256(&sys_path, spec.sys_sha256),
        ) {
            (Ok(()), Ok(())) => (true, None),
            (Err(err), _) => (
                false,
                Some(format!(
                    "{} failed SHA-256 verification: {err}",
                    spec.dll_filename
                )),
            ),
            (Ok(()), Err(err)) => (
                false,
                Some(format!(
                    "{} failed SHA-256 verification: {err}",
                    spec.sys_filename
                )),
            ),
        }
    } else if dll_exists || sys_exists {
        let missing = if !dll_exists {
            spec.dll_filename
        } else {
            spec.sys_filename
        };
        (
            false,
            Some(format!(
                "Incomplete WinDivert v{WINDIVERT_VERSION} installation in {}: missing {missing}.",
                dir.display()
            )),
        )
    } else {
        (
            false,
            Some(format!(
                "WinDivert v{WINDIVERT_VERSION} driver is not installed yet. It will be downloaded and SHA-256 verified on demand."
            )),
        )
    };

    PacketDriverStatus {
        supported: true,
        backend: "windivert".to_string(),
        requires_driver_download: true,
        installed,
        verified,
        driver_active,
        anticheat_warning: true,
        version: WINDIVERT_VERSION.to_string(),
        install_dir: Some(dir.to_path_buf()),
        message,
    }
}

#[cfg(any(windows, test))]
fn validate_archive_entry(entry: &str) -> Result<()> {
    if entry.is_empty() {
        bail!("archive contains an empty entry path");
    }
    if entry.chars().any(char::is_control) {
        bail!("archive entry contains control characters: {entry:?}");
    }
    if entry.starts_with('/') || entry.starts_with('\\') {
        bail!("archive entry has an absolute path: {entry}");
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

#[cfg(any(windows, test))]
fn same_normalized_prefix(a: &[&str], b: &[&str]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(lhs, rhs)| lhs.eq_ignore_ascii_case(rhs))
}

#[cfg(any(windows, test))]
fn select_windivert_archive_members(
    listing: &str,
    spec: &DriverArchSpec<'_>,
) -> Result<(String, String)> {
    let mut dll_match: Option<(String, Vec<String>)> = None;
    let mut sys_match: Option<(String, Vec<String>)> = None;

    for raw_line in listing.lines() {
        let entry = raw_line.trim_end_matches('\r');
        if entry.is_empty() || entry.ends_with('/') || entry.ends_with('\\') {
            continue;
        }

        let segments: Vec<&str> = entry.split(['/', '\\']).collect();
        if segments.len() < 2 {
            continue;
        }
        let arch_seg = segments[segments.len() - 2];
        let file_seg = segments[segments.len() - 1];

        let is_dll = arch_seg.eq_ignore_ascii_case(spec.arch_dir)
            && file_seg.eq_ignore_ascii_case(spec.dll_filename);
        let is_sys = arch_seg.eq_ignore_ascii_case(spec.arch_dir)
            && file_seg.eq_ignore_ascii_case(spec.sys_filename);

        if !is_dll && !is_sys {
            continue;
        }

        validate_archive_entry(entry)?;
        if segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
        {
            bail!("archive entry has invalid path segment: {entry}");
        }

        let parent: Vec<String> = segments[..segments.len() - 1]
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        if is_dll {
            if dll_match.is_some() {
                bail!(
                    "archive contains duplicate {}/{} entries",
                    spec.arch_dir,
                    spec.dll_filename
                );
            }
            dll_match = Some((entry.to_string(), parent));
        } else if is_sys {
            if sys_match.is_some() {
                bail!(
                    "archive contains duplicate {}/{} entries",
                    spec.arch_dir,
                    spec.sys_filename
                );
            }
            sys_match = Some((entry.to_string(), parent));
        }
    }

    let (dll_entry, dll_parent) = dll_match.ok_or_else(|| {
        anyhow::anyhow!(
            "WinDivert archive does not contain {}/{}",
            spec.arch_dir,
            spec.dll_filename
        )
    })?;
    let (sys_entry, sys_parent) = sys_match.ok_or_else(|| {
        anyhow::anyhow!(
            "WinDivert archive does not contain {}/{}",
            spec.arch_dir,
            spec.sys_filename
        )
    })?;

    let dll_refs: Vec<&str> = dll_parent.iter().map(String::as_str).collect();
    let sys_refs: Vec<&str> = sys_parent.iter().map(String::as_str).collect();
    if !same_normalized_prefix(&dll_refs, &sys_refs) {
        bail!(
            "WinDivert archive entries '{dll_entry}' and '{sys_entry}' do not share the same directory"
        );
    }

    Ok((dll_entry, sys_entry))
}

#[cfg(any(windows, test))]
fn verify_contained_regular_file(path: &Path, canonical_root: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("expected extracted file missing at {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing non-regular extracted entry or symlink at {}",
            path.display()
        );
    }
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("failed to canonicalize extracted file {}", path.display()))?;
    if !canonical.starts_with(canonical_root) {
        bail!(
            "extracted file {} escapes staging directory {}",
            canonical.display(),
            canonical_root.display()
        );
    }
    Ok(canonical)
}

#[cfg(any(windows, test))]
fn replace_file_atomically(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if let Ok(meta) = fs::symlink_metadata(dst) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[cfg(windows)]
                    {
                        #[allow(clippy::permissions_set_readonly_false)]
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(dst, perms);
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        perms.set_mode(0o600);
                        let _ = fs::set_permissions(dst, perms);
                    }
                    if fs::rename(src, dst).is_ok() {
                        return Ok(());
                    }
                }
            }
            Err(first_err).with_context(|| {
                format!(
                    "failed to atomically move {} into {}",
                    src.display(),
                    dst.display()
                )
            })
        }
    }
}

#[cfg(any(windows, test))]
fn install_staged_driver_files(
    staged_dll: &Path,
    staged_sys: &Path,
    target_dir: &Path,
    spec: &DriverArchSpec<'_>,
) -> Result<()> {
    verify_file_sha256(staged_dll, spec.dll_sha256).with_context(|| {
        format!(
            "refusing to install unverified {} from staging",
            spec.dll_filename
        )
    })?;
    verify_file_sha256(staged_sys, spec.sys_sha256).with_context(|| {
        format!(
            "refusing to install unverified {} from staging",
            spec.sys_filename
        )
    })?;

    fs::create_dir_all(target_dir).with_context(|| {
        format!(
            "failed to create packet driver directory {}",
            target_dir.display()
        )
    })?;

    let dest_dll = target_dir.join(spec.dll_filename);
    let dest_sys = target_dir.join(spec.sys_filename);

    replace_file_atomically(staged_dll, &dest_dll)?;
    if let Err(err) = replace_file_atomically(staged_sys, &dest_sys) {
        let _ = fs::remove_file(&dest_dll);
        return Err(err);
    }

    verify_file_sha256(&dest_dll, spec.dll_sha256).with_context(|| {
        format!(
            "post-install SHA-256 check failed for {}",
            dest_dll.display()
        )
    })?;
    verify_file_sha256(&dest_sys, spec.sys_sha256).with_context(|| {
        format!(
            "post-install SHA-256 check failed for {}",
            dest_sys.display()
        )
    })?;

    Ok(())
}

// Retain only explicit local-drive paths. Do not expand environment variables,
// resolve relative paths, or follow an SCM path to check its contents.
#[cfg(any(windows, test))]
fn local_driver_path(raw: &str) -> Option<&str> {
    let raw = raw
        .strip_prefix('"')
        .map_or(Some(raw), |p| p.strip_suffix('"'))?;
    let path = raw
        .strip_prefix(r"\??\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .unwrap_or(raw);
    let [drive, b':', b'\\', ..] = path.as_bytes() else {
        return None;
    };
    (drive.is_ascii_alphabetic()
        && path[3..].split('\\').all(|part| {
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && !part.contains(['/', ':', '"', '%', '~', '*', '?', '<', '>', '|'])
                && !part.chars().any(char::is_control)
        }))
    .then_some(path)
}

#[cfg(any(windows, test))]
fn is_owned_service_path(owned: &str, configured: &str) -> Result<bool> {
    let configured = local_driver_path(configured)
        .context("cannot identify the WinDivert service binary path safely")?;
    if !configured.eq_ignore_ascii_case(owned) {
        return Ok(false);
    }
    if configured != owned {
        bail!(
            "WinDivert path differs from the vdpi cache in case; file identity is not established"
        );
    }
    Ok(true)
}

#[cfg(any(windows, test))]
fn remove_after_service_cleanup(
    cleanup_service: impl FnOnce() -> Result<()>,
    remove_files: impl FnOnce() -> Result<()>,
) -> Result<()> {
    cleanup_service()?;
    remove_files()
}

#[cfg(target_os = "linux")]
fn has_linux_tool(name: &str) -> bool {
    const STANDARD_DIRS: &[&str] = &["/usr/sbin", "/sbin", "/usr/bin", "/bin"];
    for dir in STANDARD_DIRS {
        if Path::new(dir).join(name).is_file() {
            return true;
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    false
}

/// Inspects the current packet driver / kernel backend status without mutating system state.
pub fn inspect_driver_status(dir_override: Option<&Path>) -> PacketDriverStatus {
    #[cfg(windows)]
    {
        let dir = dir_override
            .map(Path::to_path_buf)
            .unwrap_or_else(default_packet_driver_dir);
        let driver_active = is_windivert_service_active();
        let Some(spec) = current_windows_arch_spec() else {
            return PacketDriverStatus {
                supported: false,
                backend: "windivert".to_string(),
                requires_driver_download: false,
                installed: false,
                verified: false,
                driver_active,
                anticheat_warning: true,
                version: WINDIVERT_VERSION.to_string(),
                install_dir: Some(dir),
                message: Some(format!(
                    "WinDivert v{WINDIVERT_VERSION} only provides signed x64 and x86 drivers; architecture '{}' is unsupported.",
                    std::env::consts::ARCH
                )),
            };
        };
        inspect_windows_driver_dir(&dir, &spec, driver_active)
    }

    #[cfg(target_os = "linux")]
    {
        let _ = dir_override;
        let cap = crate::packet_capability();
        if !cap.supported {
            return PacketDriverStatus {
                supported: false,
                backend: cap.backend,
                requires_driver_download: false,
                installed: false,
                verified: false,
                driver_active: false,
                anticheat_warning: false,
                version: String::new(),
                install_dir: None,
                message: cap.reason,
            };
        }
        let has_nft = has_linux_tool("nft");
        let has_iptables = has_linux_tool("iptables");
        let message = if !has_nft && !has_iptables {
            Some(
                "Neither nft (nftables) nor iptables was found in standard paths or PATH; install nftables or iptables to use Linux NFQUEUE Packet Mode."
                    .to_string(),
            )
        } else {
            None
        };
        PacketDriverStatus {
            supported: true,
            backend: "nfqueue".to_string(),
            requires_driver_download: false,
            installed: true,
            verified: true,
            driver_active: false,
            anticheat_warning: false,
            version: "nfqueue".to_string(),
            install_dir: None,
            message,
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = dir_override;
        let cap = crate::packet_capability();
        PacketDriverStatus {
            supported: false,
            backend: cap.backend,
            requires_driver_download: false,
            installed: false,
            verified: false,
            driver_active: false,
            anticheat_warning: false,
            version: String::new(),
            install_dir: None,
            message: cap.reason,
        }
    }
}

/// Ensures the packet driver is downloaded, SHA-256 verified, and ready on the current platform.
pub async fn ensure_driver_installed<F>(
    dir_override: Option<&Path>,
    on_progress: F,
) -> Result<PacketDriverStatus>
where
    F: FnMut(PacketDriverProgress) + Send,
{
    #[cfg(windows)]
    {
        ensure_windivert_installed_windows(dir_override, on_progress).await
    }

    #[cfg(target_os = "linux")]
    {
        let _ = on_progress;
        Ok(inspect_driver_status(dir_override))
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (dir_override, on_progress);
        bail!(
            "Packet Mode is not supported on {}. Use TUN or Proxy mode instead.",
            std::env::consts::OS
        );
    }
}

/// Removes only pinned WinDivert binaries from the vdpi cache, after safe SCM cleanup.
pub fn remove_driver_files(dir_override: Option<&Path>) -> Result<()> {
    #[cfg(windows)]
    {
        win_impl::cleanup_owned_windivert(dir_override, true)
    }

    #[cfg(not(windows))]
    {
        if let Some(dir) = dir_override {
            for filename in ["WinDivert.dll", "WinDivert64.sys", "WinDivert32.sys"] {
                let path = dir.join(filename);
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("failed to remove driver file {}", path.display())
                        })
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::OsString;
    use std::io::Write;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use windows_sys::Win32::Foundation::{
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QueryServiceStatus, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT,
        SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_KERNEL_DRIVER, SERVICE_QUERY_CONFIG,
        SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOPPED,
    };

    const WINDIVERT_V2_SERVICE: &str = "WinDivert";
    const WINDIVERT_SERVICE_NAMES: &[&str] = &["WinDivert1.4", WINDIVERT_V2_SERVICE];
    const WIN32_DELETE: u32 = 0x0001_0000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SERVICE_REMOVAL_TIMEOUT: Duration = Duration::from_secs(2);
    const SERVICE_POLL_INTERVAL: Duration = Duration::from_millis(50);
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_LIST_DIRECTORY: u32 = 1;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const GENERIC_READ: u32 = 0x8000_0000;
    const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
    const DOWNLOAD_TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
    const CACHE_FILES: &[(&str, &[&str])] = &[
        (
            X64_ARCH_SPEC.dll_filename,
            &[X64_ARCH_SPEC.dll_sha256, X86_ARCH_SPEC.dll_sha256],
        ),
        (X64_ARCH_SPEC.sys_filename, &[X64_ARCH_SPEC.sys_sha256]),
        (X86_ARCH_SPEC.sys_filename, &[X86_ARCH_SPEC.sys_sha256]),
    ];

    static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

    struct ScHandleGuard(SC_HANDLE);

    impl ScHandleGuard {
        fn new(handle: SC_HANDLE) -> Option<Self> {
            if handle.is_null() {
                None
            } else {
                Some(Self(handle))
            }
        }

        fn raw(&self) -> SC_HANDLE {
            self.0
        }
    }

    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid non-null SC_HANDLE owned by this guard.
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn create_inside(parent: &Path) -> Result<Self> {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create target packet driver directory {}",
                    parent.display()
                )
            })?;
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".windivert-staging-{pid}-{nanos}-{seq}"));
            fs::create_dir(&path).with_context(|| {
                format!("failed to create staging directory {}", path.display())
            })?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn is_windivert_service_active() -> bool {
        // SAFETY: Passing null machine/database opens the local active SCM database.
        let scm_raw = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        let Some(scm) = ScHandleGuard::new(scm_raw) else {
            return false;
        };

        for service_name in WINDIVERT_SERVICE_NAMES {
            let wide_name = to_wide_null(service_name);
            // SAFETY: `scm` is valid and `wide_name` is a NUL-terminated UTF-16 string.
            let svc_raw =
                unsafe { OpenServiceW(scm.raw(), wide_name.as_ptr(), SERVICE_QUERY_STATUS) };
            let Some(svc) = ScHandleGuard::new(svc_raw) else {
                continue;
            };

            let mut status = SERVICE_STATUS::default();
            // SAFETY: `svc` is valid and `status` is a writable `SERVICE_STATUS`.
            let ok = unsafe { QueryServiceStatus(svc.raw(), &mut status) };
            if ok != 0 && status.dwCurrentState != 0 && status.dwCurrentState != SERVICE_STOPPED {
                return true;
            }
        }

        false
    }

    pub(super) fn owned_driver_dir() -> Result<PathBuf> {
        #[link(name = "shell32")]
        extern "system" {
            fn SHGetKnownFolderPath(
                id: *const windows_sys::core::GUID,
                flags: u32,
                token: *mut std::ffi::c_void,
                path: *mut *mut u16,
            ) -> i32;
        }
        #[link(name = "ole32")]
        extern "system" {
            fn CoTaskMemFree(value: *mut std::ffi::c_void);
        }
        let id = windows_sys::core::GUID::from_u128(0x62ab5d82_fdc1_4dc3_a9dd_070d1d495d97);
        let mut path = ptr::null_mut();
        // SAFETY: `id` is the ProgramData GUID and `path` is a writable output pointer.
        let hr = unsafe { SHGetKnownFolderPath(&id, 0, ptr::null_mut(), &mut path) };
        let result = if hr >= 0 && !path.is_null() {
            // SAFETY: The API returns a NUL-terminated string in task-allocated memory.
            let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
            let wide = unsafe { std::slice::from_raw_parts(path, len) };
            Ok(PathBuf::from(OsString::from_wide(wide)).join(r"vdpi\runtime\packet"))
        } else {
            Err(anyhow::anyhow!(
                "could not resolve the Windows ProgramData folder ({hr:#x})"
            ))
        };
        // SAFETY: The API requires CoTaskMemFree even on failure; null is legal.
        unsafe { CoTaskMemFree(path.cast()) };
        result
    }

    // Hold the local cache path open without sharing delete access. Reject reparse points
    // before descending. Verification and removal of each file use the same handle.
    pub(super) fn lock_cache_path(dir: &Path) -> Result<Vec<fs::File>> {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetDriveTypeW(root: *const u16) -> u32;
        }
        let text = dir
            .to_str()
            .context("WinDivert cache path is not Unicode")?;
        let local = local_driver_path(text)
            .filter(|p| *p == text)
            .context("WinDivert cache is not a plain local drive path")?;
        let root = to_wide_null(&local[..3]);
        // SAFETY: `root` is a NUL-terminated drive root.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != 3
        /* DRIVE_FIXED */
        {
            bail!("WinDivert cache is not on a fixed drive");
        }
        let ancestors: Vec<_> = dir.ancestors().collect();
        let mut guards = Vec::new();
        for path in ancestors.into_iter().rev() {
            let file = match fs::OpenOptions::new()
                .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
            {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to inspect {}", path.display()))
                }
            };
            let meta = file.metadata()?;
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                bail!(
                    "refusing WinDivert cleanup through non-directory or reparse point {}",
                    path.display()
                );
            }
            guards.push(file);
        }
        Ok(guards)
    }

    pub(super) fn open_pinned_file(
        path: &Path,
        hashes: &[&str],
        delete: bool,
    ) -> Result<Option<fs::File>> {
        let file = match fs::OpenOptions::new()
            .access_mode(GENERIC_READ | if delete { WIN32_DELETE } else { 0 })
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to open {} for cleanup", path.display()))
            }
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!(
                "refusing to clean up non-regular WinDivert file {}",
                path.display()
            );
        }
        let hash = sha256_reader(&file)?;
        if !hashes.contains(&hash.as_str()) {
            bail!(
                "refusing to clean up unverified WinDivert file {}",
                path.display()
            );
        }
        Ok(Some(file))
    }

    pub(super) fn delete_pinned_file(file: fs::File, path: &Path) -> Result<()> {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetFileInformationByHandle(
                file: *mut std::ffi::c_void,
                class: i32,
                info: *const std::ffi::c_void,
                size: u32,
            ) -> i32;
        }
        // SAFETY: FILE_DISPOSITION_INFO contains a single BOOL. The handle points
        // to the verified file and was granted DELETE access.
        let delete: i32 = 1;
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                4, /* FileDispositionInfo */
                ptr::from_ref(&delete).cast(),
                size_of::<i32>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("failed to remove {}", path.display()));
        }
        drop(file);
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => {
                Err(err).with_context(|| format!("cannot confirm removal of {}", path.display()))
            }
            Ok(_) => bail!(
                "WinDivert file removal is pending or the file was recreated: {}",
                path.display()
            ),
        }
    }

    #[derive(PartialEq, Eq)]
    struct ServiceConfig {
        service_type: u32,
        start_type: u32,
        path: String,
    }

    fn query_service_config(svc: &ScHandleGuard) -> Result<ServiceConfig> {
        // QueryServiceConfigW supports up to 8 KiB, including the header and strings.
        let mut buffer = [0usize; 8192 / size_of::<usize>()];
        let bytes = size_of_val(&buffer);
        let data = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut needed = 0;
        // SAFETY: `buffer` supplies aligned, writable storage for the header and strings.
        if unsafe { QueryServiceConfigW(svc.raw(), data, bytes as u32, &mut needed) } == 0 {
            return Err(io::Error::last_os_error()).context("QueryServiceConfigW");
        }
        let config = unsafe { *data };
        let path_offset = config
            .lpBinaryPathName
            .addr()
            .checked_sub(data.addr())
            .filter(|offset| {
                *offset >= size_of::<QUERY_SERVICE_CONFIGW>() && *offset < bytes && *offset % 2 == 0
            })
            .context("SCM returned an invalid WinDivert binary path pointer")?;
        // SAFETY: Offset and alignment checked above; derive the pointer from the buffer.
        let wide = unsafe {
            std::slice::from_raw_parts(
                data.cast::<u8>().add(path_offset).cast::<u16>(),
                (bytes - path_offset) / 2,
            )
        };
        let end = wide
            .iter()
            .position(|&ch| ch == 0)
            .context("unterminated SCM binary path")?;
        Ok(ServiceConfig {
            service_type: config.dwServiceType,
            start_type: config.dwStartType,
            path: String::from_utf16(&wide[..end]).context("invalid SCM binary path")?,
        })
    }

    fn query_stopped(svc: &ScHandleGuard) -> Result<bool> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: `svc` is valid and `status` is a writable output buffer.
        if unsafe { QueryServiceStatus(svc.raw(), &mut status) } == 0 {
            return Err(io::Error::last_os_error()).context("QueryServiceStatus");
        }
        Ok(status.dwCurrentState == SERVICE_STOPPED)
    }

    fn open_service(scm: &ScHandleGuard, name: &str, access: u32) -> io::Result<ScHandleGuard> {
        let wide = to_wide_null(name);
        // SAFETY: `scm` is valid and `wide` is NUL-terminated.
        ScHandleGuard::new(unsafe { OpenServiceW(scm.raw(), wide.as_ptr(), access) })
            .ok_or_else(io::Error::last_os_error)
    }

    pub(super) fn confirm_service_removed(
        mut probe: impl FnMut() -> io::Result<()>,
        mut retry: impl FnMut() -> bool,
    ) -> Result<()> {
        loop {
            let marked = match probe() {
                Err(err) if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
                    return Ok(())
                }
                Err(err) if err.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => true,
                Err(err) => return Err(err).context("cannot confirm WinDivert service removal"),
                Ok(()) => false,
            };
            if !retry() {
                if marked {
                    return Err(PacketDriverRestartRequired.into());
                }
                bail!("WinDivert service is still present or was recreated; cached files were retained");
            }
        }
    }

    fn wait_for_service_removal(scm: &ScHandleGuard, name: &str) -> Result<()> {
        let deadline = Instant::now() + SERVICE_REMOVAL_TIMEOUT;
        confirm_service_removed(
            || open_service(scm, name, SERVICE_QUERY_STATUS).map(drop),
            || {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(SERVICE_POLL_INTERVAL);
                true
            },
        )
    }

    fn cleanup_service(
        scm: &ScHandleGuard,
        name: &str,
        dir: &Path,
        remove_files: bool,
    ) -> Result<()> {
        let query = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS;
        let service = match open_service(scm, name, query) {
            Err(err) if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
                return Ok(())
            }
            Err(err) if err.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => {
                // WinDivert 2.2.2 normally marks its shared SCM service for deletion
                // right after startup. This is not proof that the driver is unloaded.
                return wait_for_service_removal(scm, name);
            }
            result => result.context("OpenServiceW for WinDivert configuration")?,
        };
        let config = query_service_config(&service)?;

        let mut owned = None;
        for spec in [X64_ARCH_SPEC, X86_ARCH_SPEC] {
            let path = dir.join(spec.sys_filename);
            let expected = path
                .to_str()
                .context("WinDivert cache path is not Unicode")?;
            if is_owned_service_path(expected, &config.path)? {
                owned = Some((path, spec.sys_sha256));
                break;
            }
        }
        let Some((path, sha256)) = owned else {
            if remove_files {
                // Another registration might reach these files through a junction or
                // alias; an active registration can also differ from current config.
                bail!("WinDivert is configured outside the vdpi cache; cannot rule out use of cached files, so they were retained");
            }
            return Ok(());
        };
        if name != WINDIVERT_V2_SERVICE
            || config.service_type != SERVICE_KERNEL_DRIVER
            || !matches!(config.start_type, SERVICE_DEMAND_START | SERVICE_DISABLED)
        {
            bail!("cannot prove ownership of the configured WinDivert service");
        }
        let _pinned_sys = open_pinned_file(&path, &[sha256], false)?.context(
            "cannot prove WinDivert service ownership: the configured vdpi file is missing",
        )?;
        let delete_handle = match open_service(scm, name, query | WIN32_DELETE) {
            Err(err) if err.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => {
                drop(service);
                return wait_for_service_removal(scm, name);
            }
            result => result.context("OpenServiceW for WinDivert deletion")?,
        };
        if query_service_config(&delete_handle)? != config {
            bail!("WinDivert configuration changed during cleanup; refusing deletion");
        }
        // The configured path and pinned file do not identify the loaded image or
        // its users. Never request a stop on an active shared WinDivert service.
        if !query_stopped(&delete_handle)? {
            return Err(PacketDriverRestartRequired.into());
        }
        // SAFETY: We kept the original SCM handle open to pin the registration, and
        // rechecked the configuration and stopped state via the DELETE-capable handle.
        if unsafe { DeleteService(delete_handle.raw()) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) {
                return Err(err).context("DeleteService for WinDivert");
            }
        }
        drop(delete_handle);
        drop(service);
        wait_for_service_removal(scm, name)
    }

    pub(super) fn cleanup_owned_windivert(
        dir_override: Option<&Path>,
        remove_files: bool,
    ) -> Result<()> {
        let dir = owned_driver_dir()?;
        if dir_override.is_some_and(|path| path != dir) {
            bail!("refusing to clean up WinDivert outside vdpi's ProgramData cache");
        }
        let guards = lock_cache_path(&dir)?;
        if guards.is_empty() {
            return Ok(());
        }
        let mut cache_exists = false;
        for (name, _) in CACHE_FILES {
            let path = dir.join(name);
            match fs::symlink_metadata(&path) {
                Ok(_) => cache_exists = true,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to inspect {}", path.display()))
                }
            }
        }
        if !cache_exists {
            return Ok(());
        }
        remove_after_service_cleanup(
            || {
                // SAFETY: Null machine/database opens the local active SCM database.
                let raw = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
                let scm = ScHandleGuard::new(raw)
                    .ok_or_else(io::Error::last_os_error)
                    .context("OpenSCManagerW")?;
                for name in WINDIVERT_SERVICE_NAMES {
                    cleanup_service(&scm, name, &dir, remove_files)
                        .with_context(|| format!("cleaning up SCM service '{name}'"))?;
                }
                Ok(())
            },
            || {
                if remove_files {
                    let mut pinned = Vec::new();
                    for (name, hashes) in CACHE_FILES {
                        let path = dir.join(name);
                        if let Some(file) = open_pinned_file(&path, hashes, true)? {
                            pinned.push((file, path));
                        }
                    }
                    for (file, path) in pinned {
                        delete_pinned_file(file, &path)?;
                    }
                }
                Ok(())
            },
        )
    }

    fn windows_system_directory() -> Result<PathBuf> {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
        }

        let mut buf = vec![0u16; 260];
        loop {
            // SAFETY: `buf` is a writable UTF-16 buffer of length `buf.len()`.
            let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
            if len == 0 {
                bail!("GetSystemDirectoryW failed while locating Windows System32 directory");
            }
            if (len as usize) < buf.len() {
                let dir = OsString::from_wide(&buf[..len as usize]);
                if dir.is_empty() {
                    bail!("GetSystemDirectoryW returned an empty System32 directory path");
                }
                return Ok(PathBuf::from(dir));
            }
            buf.resize(len as usize + 1, 0);
        }
    }

    fn resolve_windows_system_tar() -> Result<PathBuf> {
        let tar_path = windows_system_directory()?.join("tar.exe");
        if !tar_path.is_file() {
            bail!(
                "Windows system tar.exe not found at {}; refusing to search PATH",
                tar_path.display()
            );
        }
        Ok(tar_path)
    }

    fn build_windivert_http_client() -> Result<reqwest::Client> {
        reqwest::Client::builder()
            .https_only(true)
            .user_agent(concat!("vdpi/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
            .timeout(DOWNLOAD_TOTAL_TIMEOUT)
            .redirect(build_windivert_redirect_policy())
            .build()
            .context("failed to build HTTPS client for WinDivert download")
    }

    fn extract_verified_windivert_members(
        zip_path: &Path,
        extract_dir: &Path,
        spec: &DriverArchSpec<'_>,
    ) -> Result<(PathBuf, PathBuf)> {
        let tar_exe = resolve_windows_system_tar()?;

        let list_out = Command::new(&tar_exe)
            .creation_flags(CREATE_NO_WINDOW)
            .arg("-tf")
            .arg(zip_path)
            .output()
            .with_context(|| format!("failed to run {} -tf", tar_exe.display()))?;
        if !list_out.status.success() {
            bail!(
                "tar.exe failed while listing WinDivert archive (exit {:?}): {}",
                list_out.status.code(),
                String::from_utf8_lossy(&list_out.stderr).trim()
            );
        }

        let listing = std::str::from_utf8(&list_out.stdout)
            .context("WinDivert archive entry listing is not valid UTF-8")?;
        let (dll_member, sys_member) = select_windivert_archive_members(listing, spec)?;

        fs::create_dir_all(extract_dir).with_context(|| {
            format!(
                "failed to create extraction staging directory {}",
                extract_dir.display()
            )
        })?;

        let extract_out = Command::new(&tar_exe)
            .creation_flags(CREATE_NO_WINDOW)
            .arg("-xf")
            .arg(zip_path)
            .arg("-C")
            .arg(extract_dir)
            .arg("--")
            .arg(&dll_member)
            .arg(&sys_member)
            .output()
            .with_context(|| format!("failed to run {} -xf", tar_exe.display()))?;
        if !extract_out.status.success() {
            bail!(
                "tar.exe failed while extracting WinDivert archive (exit {:?}): {}",
                extract_out.status.code(),
                String::from_utf8_lossy(&extract_out.stderr).trim()
            );
        }

        let canonical_root = fs::canonicalize(extract_dir).with_context(|| {
            format!(
                "failed to canonicalize extraction directory {}",
                extract_dir.display()
            )
        })?;

        let extracted_dll =
            verify_contained_regular_file(&extract_dir.join(&dll_member), &canonical_root)?;
        let extracted_sys =
            verify_contained_regular_file(&extract_dir.join(&sys_member), &canonical_root)?;

        Ok((extracted_dll, extracted_sys))
    }

    pub(super) async fn ensure_windivert_installed_windows<F>(
        dir_override: Option<&Path>,
        mut on_progress: F,
    ) -> Result<PacketDriverStatus>
    where
        F: FnMut(PacketDriverProgress) + Send,
    {
        let dir = dir_override
            .map(Path::to_path_buf)
            .unwrap_or_else(default_packet_driver_dir);
        let spec = current_windows_arch_spec().ok_or_else(|| {
            anyhow::anyhow!(
                "WinDivert v{WINDIVERT_VERSION} only provides signed x64 and x86 drivers; architecture '{}' is unsupported.",
                std::env::consts::ARCH
            )
        })?;

        let current = inspect_driver_status(Some(&dir));
        if current.installed && current.verified {
            on_progress(PacketDriverProgress {
                stage: "ready".to_string(),
                downloaded_bytes: 0,
                total_bytes: Some(0),
                message: format!(
                    "WinDivert v{WINDIVERT_VERSION} is already installed and verified."
                ),
            });
            return Ok(current);
        }

        let initial_url = reqwest::Url::parse(WINDIVERT_DOWNLOAD_URL)
            .context("invalid pinned WINDIVERT_DOWNLOAD_URL")?;
        validate_windivert_url(&initial_url, "WinDivert download")?;

        let staging = TempDirGuard::create_inside(&dir)?;
        let zip_path = staging.path().join("WinDivert.zip");
        let extract_dir = staging.path().join("extracted");

        on_progress(PacketDriverProgress {
            stage: "downloading".to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            message: format!("Connecting to GitHub Releases for WinDivert v{WINDIVERT_VERSION}..."),
        });

        let client = build_windivert_http_client()?;
        let mut resp = client
            .get(initial_url)
            .send()
            .await
            .with_context(|| format!("failed to download {WINDIVERT_DOWNLOAD_URL}"))?;

        if !resp.status().is_success() {
            bail!(
                "WinDivert download failed with HTTP {}",
                resp.status().as_u16()
            );
        }
        validate_windivert_url(resp.url(), "WinDivert final download URL")?;

        let total_bytes = resp.content_length();
        if let Some(len) = total_bytes.filter(|&len| len > MAX_WINDIVERT_ZIP_BYTES) {
            bail!(
                "refusing oversized WinDivert archive ({len} bytes exceeds {MAX_WINDIVERT_ZIP_BYTES}-byte cap)"
            );
        }

        let mut zip_file = fs::File::create(&zip_path)
            .with_context(|| format!("failed to create staging archive {}", zip_path.display()))?;
        let mut downloaded_bytes: u64 = 0;

        on_progress(PacketDriverProgress {
            stage: "downloading".to_string(),
            downloaded_bytes: 0,
            total_bytes,
            message: format!("Downloading WinDivert v{WINDIVERT_VERSION}..."),
        });

        while let Some(chunk) = resp
            .chunk()
            .await
            .context("failed while streaming WinDivert archive download")?
        {
            downloaded_bytes = downloaded_bytes.saturating_add(chunk.len() as u64);
            if downloaded_bytes > MAX_WINDIVERT_ZIP_BYTES {
                drop(zip_file);
                bail!(
                    "WinDivert archive download exceeded {MAX_WINDIVERT_ZIP_BYTES}-byte safety cap"
                );
            }
            zip_file
                .write_all(&chunk)
                .with_context(|| format!("failed writing to {}", zip_path.display()))?;
            on_progress(PacketDriverProgress {
                stage: "downloading".to_string(),
                downloaded_bytes,
                total_bytes,
                message: format!("Downloading WinDivert v{WINDIVERT_VERSION}..."),
            });
        }
        zip_file
            .flush()
            .with_context(|| format!("failed flushing {}", zip_path.display()))?;
        zip_file
            .sync_all()
            .with_context(|| format!("failed syncing {}", zip_path.display()))?;
        drop(zip_file);

        on_progress(PacketDriverProgress {
            stage: "verifying".to_string(),
            downloaded_bytes,
            total_bytes: Some(downloaded_bytes),
            message: "Verifying WinDivert archive SHA-256 digest...".to_string(),
        });
        verify_file_sha256(&zip_path, WINDIVERT_ZIP_SHA256)
            .context("downloaded WinDivert archive failed pinned SHA-256 verification")?;

        on_progress(PacketDriverProgress {
            stage: "extracting".to_string(),
            downloaded_bytes,
            total_bytes: Some(downloaded_bytes),
            message: format!(
                "Extracting {} and {}...",
                spec.dll_filename, spec.sys_filename
            ),
        });
        let (extracted_dll, extracted_sys) =
            extract_verified_windivert_members(&zip_path, &extract_dir, &spec)?;

        on_progress(PacketDriverProgress {
            stage: "verifying".to_string(),
            downloaded_bytes,
            total_bytes: Some(downloaded_bytes),
            message: format!(
                "Verifying {} and {} SHA-256 digests...",
                spec.dll_filename, spec.sys_filename
            ),
        });
        verify_file_sha256(&extracted_dll, spec.dll_sha256)
            .context("extracted WinDivert.dll failed pinned SHA-256 verification")?;
        verify_file_sha256(&extracted_sys, spec.sys_sha256)
            .context("extracted WinDivert .sys driver failed pinned SHA-256 verification")?;

        on_progress(PacketDriverProgress {
            stage: "installing".to_string(),
            downloaded_bytes,
            total_bytes: Some(downloaded_bytes),
            message: format!("Installing verified WinDivert v{WINDIVERT_VERSION} driver files..."),
        });

        install_staged_driver_files(&extracted_dll, &extracted_sys, &dir, &spec)?;
        drop(staging);

        let final_status = inspect_driver_status(Some(&dir));
        if !final_status.installed || !final_status.verified {
            bail!(
                "WinDivert driver verification failed immediately after installation: {}",
                final_status
                    .message
                    .unwrap_or_else(|| "unknown verification failure".to_string())
            );
        }

        on_progress(PacketDriverProgress {
            stage: "ready".to_string(),
            downloaded_bytes,
            total_bytes: Some(downloaded_bytes),
            message: format!("WinDivert v{WINDIVERT_VERSION} installed and verified."),
        });

        Ok(final_status)
    }
}

#[cfg(windows)]
use win_impl::{ensure_windivert_installed_windows, is_windivert_service_active};

/// Removes a stopped, verified vdpi WinDivert registration. Never force-stops the shared driver.
#[cfg(windows)]
pub fn stop_and_delete_windivert_service() -> Result<()> {
    win_impl::cleanup_owned_windivert(None, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn windivert_service_path_requires_an_exact_unambiguous_match() {
        let owned = r"C:\ProgramData\vdpi\runtime\packet\WinDivert64.sys";
        let external = r"C:\OtherApp\WinDivert64.sys";
        assert!(!is_owned_service_path(owned, external).unwrap());
        assert!(is_owned_service_path(owned, owned).unwrap());
        let quoted_nt = format!(r#""\??\{owned}""#);
        assert!(is_owned_service_path(owned, &quoted_nt).unwrap());
        for ambiguous in [
            r"%ProgramData%\vdpi\runtime\packet\WinDivert64.sys",
            r"C:\ProgramData\vdpi\runtime\packet\..\packet\WinDivert64.sys",
            r"\\server\vdpi\runtime\packet\WinDivert64.sys",
            r"C:\ProgramData\vdpi\runtime\packet\WinDivert64.sys:other",
            r#""C:\ProgramData\vdpi\runtime\packet\WinDivert64.sys" extra"#,
        ] {
            assert!(
                is_owned_service_path(owned, ambiguous).is_err(),
                "{ambiguous}"
            );
        }
    }

    #[test]
    fn windivert_scm_failure_preserves_files_and_file_failure_reaches_the_caller() {
        let err = remove_after_service_cleanup(
            || bail!("pending removal"),
            || panic!("must not remove driver files while SCM removal is pending"),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "pending removal");
        let err =
            remove_after_service_cleanup(|| Ok(()), || bail!("locked driver file")).unwrap_err();
        assert_eq!(err.to_string(), "locked driver file");
    }

    #[cfg(windows)]
    #[test]
    fn windivert_removal_requires_scm_to_confirm_absence() {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
        };
        let winerr = |code| Err(io::Error::from_raw_os_error(code as i32));
        let mut responses = [
            winerr(ERROR_SERVICE_MARKED_FOR_DELETE),
            Ok(()),
            winerr(ERROR_SERVICE_DOES_NOT_EXIST),
        ]
        .into_iter();
        win_impl::confirm_service_removed(|| responses.next().unwrap(), || true).unwrap();
        assert!(responses.next().is_none());
        let pending =
            win_impl::confirm_service_removed(|| winerr(ERROR_SERVICE_MARKED_FOR_DELETE), || false)
                .unwrap_err();
        assert!(pending.is::<PacketDriverRestartRequired>());
        let recreated = win_impl::confirm_service_removed(|| Ok(()), || false).unwrap_err();
        assert!(!recreated.is::<PacketDriverRestartRequired>());
        let denied = win_impl::confirm_service_removed(
            || winerr(ERROR_ACCESS_DENIED),
            || panic!("SCM access errors must not be retried as pending removal"),
        )
        .unwrap_err();
        assert_eq!(
            denied.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(ERROR_ACCESS_DENIED as i32)
        );
    }

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("vdpi-packet-{prefix}-{pid}-{nanos}-{seq}"));
            fs::create_dir_all(&path).expect("create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn pinned_digests_and_download_url_are_valid() {
        for digest in [
            WINDIVERT_ZIP_SHA256,
            WINDIVERT_X64_DLL_SHA256,
            WINDIVERT_X64_SYS_SHA256,
            WINDIVERT_X86_DLL_SHA256,
            WINDIVERT_X86_SYS_SHA256,
        ] {
            assert_eq!(digest.len(), 64);
            assert!(digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }

        let parsed = reqwest::Url::parse(WINDIVERT_DOWNLOAD_URL).expect("parse pinned URL");
        validate_windivert_url(&parsed, "pinned download URL")
            .expect("pinned WINDIVERT_DOWNLOAD_URL must pass allowlist");
        let _policy = build_windivert_redirect_policy();
    }

    #[test]
    fn sha256_bytes_and_file_verification_work_and_fail_closed() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let tmp = TestTempDir::new("sha256");
        let file_path = tmp.path().join("sample.bin");
        let payload = b"vdpi windivert integrity test payload";
        fs::write(&file_path, payload).expect("write payload");

        let expected = sha256_bytes(payload);
        verify_file_sha256(&file_path, &expected).expect("matching lowercase digest must pass");
        verify_file_sha256(&file_path, &expected.to_ascii_uppercase())
            .expect("matching uppercase digest must pass");

        let mut wrong = expected.clone();
        wrong.replace_range(0..1, if expected.starts_with('0') { "1" } else { "0" });
        let mismatch_err = verify_file_sha256(&file_path, &wrong)
            .expect_err("mismatched SHA-256 must fail closed");
        assert!(mismatch_err.to_string().contains("SHA-256 mismatch"));

        assert!(verify_file_sha256(&file_path, "not-a-valid-hex-digest").is_err());
        assert!(verify_file_sha256(&tmp.path().join("missing.bin"), &expected).is_err());
    }

    #[test]
    fn redirect_allowlist_accepts_trusted_hosts_and_rejects_untrusted() {
        let allowed_urls = [
            WINDIVERT_DOWNLOAD_URL,
            "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345?X-Amz-Signature=deadbeef",
            "https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/12345?sig=ok",
        ];
        for raw in allowed_urls {
            let parsed = reqwest::Url::parse(raw).expect("parse allowed URL");
            validate_windivert_redirect_hop(&parsed, 1)
                .unwrap_or_else(|e| panic!("expected allowed URL '{raw}' to pass, got: {e}"));
        }

        let rejected_urls = [
            "http://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
            "http://objects.githubusercontent.com/asset.zip",
            "https://evil.example/WinDivert-2.2.2-A.zip",
            "https://github.com.evil.example/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
            "https://raw.githubusercontent.com/basil00/WinDivert/master/WinDivert-2.2.2-A.zip",
            "https://objects.githubusercontent.com:8443/asset.zip",
            "https://user:pass@objects.githubusercontent.com/asset.zip",
            "https://github.com/attacker/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
            "https://github.com/basil00/WinDivert/releases/download/v2.2.2/%2e%2e/evil.zip",
            "https://127.0.0.1/WinDivert-2.2.2-A.zip",
        ];
        for raw in rejected_urls {
            let parsed = reqwest::Url::parse(raw).expect("parse rejected URL");
            assert!(
                validate_windivert_redirect_hop(&parsed, 1).is_err(),
                "expected untrusted URL '{raw}' to be rejected"
            );
        }

        let valid_hop = reqwest::Url::parse(
            "https://objects.githubusercontent.com/github-production-release-asset/test",
        )
        .expect("parse valid hop");
        assert!(validate_windivert_redirect_hop(&valid_hop, MAX_REDIRECT_HOPS).is_ok());
        assert!(validate_windivert_redirect_hop(&valid_hop, MAX_REDIRECT_HOPS + 1).is_err());
    }

    #[test]
    fn inspect_windows_driver_dir_handles_missing_partial_verified_and_tampered() {
        let tmp = TestTempDir::new("inspect");
        let dll_bytes = b"synthetic-windivert-dll-bytes";
        let sys_bytes = b"synthetic-windivert-sys-bytes";
        let dll_hash = sha256_bytes(dll_bytes);
        let sys_hash = sha256_bytes(sys_bytes);

        let spec = DriverArchSpec {
            arch_dir: "x64",
            dll_filename: "WinDivert.dll",
            sys_filename: "WinDivert64.sys",
            dll_sha256: &dll_hash,
            sys_sha256: &sys_hash,
        };

        let empty_status = inspect_windows_driver_dir(tmp.path(), &spec, false);
        assert!(empty_status.supported);
        assert_eq!(empty_status.backend, "windivert");
        assert!(empty_status.requires_driver_download);
        assert!(!empty_status.installed);
        assert!(!empty_status.verified);
        assert!(!empty_status.driver_active);
        assert_eq!(empty_status.install_dir.as_deref(), Some(tmp.path()));
        assert!(empty_status.message.is_some());

        fs::write(tmp.path().join("WinDivert.dll"), dll_bytes).expect("write dll");
        let partial_status = inspect_windows_driver_dir(tmp.path(), &spec, false);
        assert!(!partial_status.installed);
        assert!(!partial_status.verified);
        assert!(partial_status
            .message
            .as_deref()
            .unwrap_or("")
            .contains("WinDivert64.sys"));

        fs::write(tmp.path().join("WinDivert64.sys"), sys_bytes).expect("write sys");
        let verified_status = inspect_windows_driver_dir(tmp.path(), &spec, true);
        assert!(verified_status.installed);
        assert!(verified_status.verified);
        assert!(verified_status.driver_active);
        assert!(verified_status.message.is_none());

        fs::write(tmp.path().join("WinDivert64.sys"), b"tampered-sys-bytes")
            .expect("write tampered sys");
        let tampered_sys_status = inspect_windows_driver_dir(tmp.path(), &spec, false);
        assert!(tampered_sys_status.installed);
        assert!(!tampered_sys_status.verified);
        assert!(tampered_sys_status
            .message
            .as_deref()
            .unwrap_or("")
            .contains("SHA-256"));

        fs::write(tmp.path().join("WinDivert64.sys"), sys_bytes).expect("restore sys");
        fs::write(tmp.path().join("WinDivert.dll"), b"tampered-dll-bytes")
            .expect("write tampered dll");
        let tampered_dll_status = inspect_windows_driver_dir(tmp.path(), &spec, false);
        assert!(tampered_dll_status.installed);
        assert!(!tampered_dll_status.verified);
        assert!(tampered_dll_status
            .message
            .as_deref()
            .unwrap_or("")
            .contains("WinDivert.dll"));
    }

    #[test]
    fn install_staged_driver_files_moves_verified_and_rejects_mismatch() {
        let tmp = TestTempDir::new("stage-install");
        let staging_dir = tmp.path().join("staging");
        let target_dir = tmp.path().join("target");
        fs::create_dir_all(&staging_dir).expect("create staging dir");

        let dll_bytes = b"verified-dll-content";
        let sys_bytes = b"verified-sys-content";
        let dll_hash = sha256_bytes(dll_bytes);
        let sys_hash = sha256_bytes(sys_bytes);
        let spec = DriverArchSpec {
            arch_dir: "x64",
            dll_filename: "WinDivert.dll",
            sys_filename: "WinDivert64.sys",
            dll_sha256: &dll_hash,
            sys_sha256: &sys_hash,
        };

        // Fail closed when staged .sys digest mismatches: nothing is moved into target_dir.
        let bad_dll = staging_dir.join("good.dll");
        let bad_sys = staging_dir.join("bad.sys");
        fs::write(&bad_dll, dll_bytes).expect("write good dll");
        fs::write(&bad_sys, b"corrupted-sys-content").expect("write bad sys");

        let err = install_staged_driver_files(&bad_dll, &bad_sys, &target_dir, &spec)
            .expect_err("tampered staged .sys must fail closed before move");
        assert!(format!("{err:#}").contains("SHA-256"));
        assert!(!target_dir.join("WinDivert.dll").exists());
        assert!(!target_dir.join("WinDivert64.sys").exists());

        // Succeed and atomically place both files when digests match.
        let good_sys = staging_dir.join("good.sys");
        fs::write(&good_sys, sys_bytes).expect("write good sys");

        let canonical_staging = fs::canonicalize(&staging_dir).expect("canonicalize staging");
        verify_contained_regular_file(&good_sys, &canonical_staging)
            .expect("staged file inside staging dir must pass containment check");
        let outside_file = tmp.path().join("outside.sys");
        fs::write(&outside_file, sys_bytes).expect("write outside file");
        assert!(
            verify_contained_regular_file(&outside_file, &canonical_staging).is_err(),
            "file outside staging dir must fail containment check"
        );

        install_staged_driver_files(&bad_dll, &good_sys, &target_dir, &spec)
            .expect("verified staged files must install cleanly");

        let status = inspect_windows_driver_dir(&target_dir, &spec, false);
        assert!(status.installed);
        assert!(status.verified);
        assert!(!bad_dll.exists(), "staged dll should be moved, not copied");
        assert!(!good_sys.exists(), "staged sys should be moved, not copied");
    }

    #[test]
    fn archive_member_selection_picks_exact_arch_and_rejects_traversal() {
        let listing = "\
WinDivert-2.2.2-A/README
WinDivert-2.2.2-A/x64/WinDivert.dll
WinDivert-2.2.2-A/x64/WinDivert64.sys
WinDivert-2.2.2-A/x86/WinDivert.dll
WinDivert-2.2.2-A/x86/WinDivert32.sys
";
        let (x64_dll, x64_sys) =
            select_windivert_archive_members(listing, &X64_ARCH_SPEC).expect("select x64");
        assert_eq!(x64_dll, "WinDivert-2.2.2-A/x64/WinDivert.dll");
        assert_eq!(x64_sys, "WinDivert-2.2.2-A/x64/WinDivert64.sys");

        let (x86_dll, x86_sys) =
            select_windivert_archive_members(listing, &X86_ARCH_SPEC).expect("select x86");
        assert_eq!(x86_dll, "WinDivert-2.2.2-A/x86/WinDivert.dll");
        assert_eq!(x86_sys, "WinDivert-2.2.2-A/x86/WinDivert32.sys");

        let traversal = "../x64/WinDivert.dll\n../x64/WinDivert64.sys\n";
        assert!(select_windivert_archive_members(traversal, &X64_ARCH_SPEC).is_err());

        let absolute = "/x64/WinDivert.dll\n/x64/WinDivert64.sys\n";
        assert!(select_windivert_archive_members(absolute, &X64_ARCH_SPEC).is_err());

        let mismatched_dirs = "a/x64/WinDivert.dll\nb/x64/WinDivert64.sys\n";
        assert!(select_windivert_archive_members(mismatched_dirs, &X64_ARCH_SPEC).is_err());

        let missing_sys = "WinDivert-2.2.2-A/x64/WinDivert.dll\n";
        assert!(select_windivert_archive_members(missing_sys, &X64_ARCH_SPEC).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windivert_file_removal_requires_a_matching_digest() {
        let tmp = TestTempDir::new("remove");
        let path = tmp.path().join("WinDivert64.sys");
        let hash = sha256_bytes(b"test fixture");
        assert!(win_impl::open_pinned_file(&path, &[&hash], true)
            .unwrap()
            .is_none());
        fs::write(&path, b"unknown driver").unwrap();
        assert!(win_impl::open_pinned_file(&path, &[&hash], true).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"unknown driver");
        fs::write(&path, b"test fixture").unwrap();
        let file = win_impl::open_pinned_file(&path, &[&hash], true)
            .unwrap()
            .unwrap();
        win_impl::delete_pinned_file(file, &path).unwrap();
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windivert_cache_directory_cannot_be_renamed_while_locked() {
        let tmp = TestTempDir::new("lock-cache");
        let cache = tmp.path().join("packet");
        let renamed = tmp.path().join("moved");
        fs::create_dir(&cache).unwrap();
        let guards = win_impl::lock_cache_path(&cache).unwrap();
        assert!(!guards.is_empty());
        assert!(fs::rename(&cache, &renamed).is_err());
        drop(guards);
        fs::rename(cache, renamed).unwrap();
    }

    #[test]
    fn inspect_driver_status_on_temp_dir_reports_platform_state() {
        let tmp = TestTempDir::new("platform-inspect");
        let status = inspect_driver_status(Some(tmp.path()));

        #[cfg(windows)]
        {
            assert_eq!(status.backend, "windivert");
            assert!(!status.installed);
            assert!(!status.verified);
            assert_eq!(status.install_dir.as_deref(), Some(tmp.path()));

            // Unverified dummy files must fail closed (`verified: false`).
            if let Some(spec) = current_windows_arch_spec() {
                fs::write(tmp.path().join(spec.dll_filename), b"fake-dll").expect("write fake dll");
                fs::write(tmp.path().join(spec.sys_filename), b"fake-sys").expect("write fake sys");
                let tampered = inspect_driver_status(Some(tmp.path()));
                assert!(tampered.installed);
                assert!(!tampered.verified);
                assert!(tampered
                    .message
                    .as_deref()
                    .unwrap_or("")
                    .contains("SHA-256"));
            }
        }

        #[cfg(target_os = "linux")]
        {
            assert!(status.supported);
            assert_eq!(status.backend, "nfqueue");
            assert!(!status.requires_driver_download);
            assert!(status.installed);
            assert!(status.verified);
        }

        #[cfg(not(any(windows, target_os = "linux")))]
        {
            assert!(!status.supported);
            assert_eq!(status.backend, "unsupported");
            assert!(!status.installed);
            assert!(!status.verified);
        }
    }
}
