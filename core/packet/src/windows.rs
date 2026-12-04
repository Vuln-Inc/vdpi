//! Dynamic Windows WinDivert 2.2.2-A FFI packet engine.
//!
//! Security and lifecycle invariants:
//! - Fail closed: `WinDivert.dll` and `WinDivert64.sys`/`WinDivert32.sys` MUST pass
//!   pinned SHA-256 verification via `crate::driver::inspect_driver_status` before
//!   `LoadLibraryExW` is ever invoked.
//! - Safe DLL loading: loads strictly by fully-qualified path with
//!   `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` (never
//!   untrusted CWD or PATH search).
//! - Handshake-only filter: captures only outbound non-loopback TCP 80/443 with
//!   payload and outbound UDP 443 / STUN / Discord-voice ranges with payload so
//!   bulk downloads and unrelated gaming traffic stay at native line rate.
//! - Strict RAII teardown: `WinDivertSession::drop` executes `WinDivertShutdown`,
//!   `WinDivertClose`, `FreeLibrary`, and `crate::driver::stop_and_delete_windivert_service`
//!   in strict order so pausing, stopping, or switching modes cleanly unloads
//!   `WinDivert64.sys` for anti-cheat compatibility.

mod stream;
use stream::TcpBridge;
use vdpi_core::desync::EngineContext;
use crate::craft::craft_desync_packets;
use crate::{PacketEngineConfig, PacketEngineStats};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::ffi::{c_void, CString};
use std::fmt;
use std::mem::ManuallyDrop;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use windows_sys::core::{BOOL, PCSTR};
use windows_sys::Win32::Foundation::{
    FreeLibrary, GetLastError, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_HANDLE, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, HANDLE, HMODULE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};

/// Maximum IP packet buffer size matching `WINDIVERT_MTU_MAX` (`40 + 0xFFFF`).
pub const WINDIVERT_MTU_MAX: usize = 40 + 0xFFFF;

/// WinDivert `WINDIVERT_LAYER_NETWORK` layer constant.
pub const WINDIVERT_LAYER_NETWORK: i32 = 0;

/// WinDivert `WINDIVERT_SHUTDOWN_RECV` constant.
pub const WINDIVERT_SHUTDOWN_RECV: i32 = 0x1;
/// WinDivert `WINDIVERT_SHUTDOWN_SEND` constant.
pub const WINDIVERT_SHUTDOWN_SEND: i32 = 0x2;
/// WinDivert `WINDIVERT_SHUTDOWN_BOTH` constant.
pub const WINDIVERT_SHUTDOWN_BOTH: i32 = 0x3;

/// WinDivert `WinDivertHelperCalcChecksums` exclusion flags.
pub const WINDIVERT_HELPER_NO_IP_CHECKSUM: u64 = 1;
pub const WINDIVERT_HELPER_NO_ICMP_CHECKSUM: u64 = 2;
pub const WINDIVERT_HELPER_NO_ICMPV6_CHECKSUM: u64 = 4;
pub const WINDIVERT_HELPER_NO_TCP_CHECKSUM: u64 = 8;
pub const WINDIVERT_HELPER_NO_UDP_CHECKSUM: u64 = 16;

const BIT_SNIFFED: u32 = 1 << 16;
const BIT_OUTBOUND: u32 = 1 << 17;
const BIT_LOOPBACK: u32 = 1 << 18;
const BIT_IMPOSTOR: u32 = 1 << 19;
const BIT_IPV6: u32 = 1 << 20;
const BIT_IP_CHECKSUM: u32 = 1 << 21;
const BIT_TCP_CHECKSUM: u32 = 1 << 22;
const BIT_UDP_CHECKSUM: u32 = 1 << 23;

const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 64;

/// WinDivert 2.2.2 `WINDIVERT_DATA_NETWORK` padded to the 64-byte union size.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertDataNetwork {
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub _pad: [u8; 56],
}

/// WinDivert 2.2.2 64-byte union payload inside `WINDIVERT_ADDRESS`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union WinDivertAddressData {
    pub network: WinDivertDataNetwork,
    pub reserved3: [u8; 64],
    pub _align: [u64; 8],
}

/// Exact WinDivert 2.2.2 `WINDIVERT_ADDRESS` ABI layout (80 bytes total).
///
/// Layout:
/// - `timestamp: i64` (8 bytes)
/// - `bitfield0: u32` (4 bytes: Layer:8, Event:8, Sniffed:1, Outbound:1,
///   Loopback:1, Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1,
///   UDPChecksum:1, Reserved1:8)
/// - `reserved2: u32` (4 bytes)
/// - `data: WinDivertAddressData` (64 bytes, 8-byte aligned)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub bitfield0: u32,
    pub reserved2: u32,
    pub data: WinDivertAddressData,
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bitfield0: 0,
            reserved2: 0,
            data: WinDivertAddressData { reserved3: [0u8; 64] },
        }
    }
}

impl fmt::Debug for WinDivertAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinDivertAddress")
            .field("timestamp", &self.timestamp)
            .field("layer", &self.layer())
            .field("event", &self.event())
            .field("sniffed", &self.sniffed())
            .field("outbound", &self.outbound())
            .field("loopback", &self.loopback())
            .field("impostor", &self.impostor())
            .field("ipv6", &self.ipv6())
            .field("ip_checksum", &self.ip_checksum())
            .field("tcp_checksum", &self.tcp_checksum())
            .field("udp_checksum", &self.udp_checksum())
            .field("if_idx", &self.if_idx())
            .field("sub_if_idx", &self.sub_if_idx())
            .finish()
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn layer(&self) -> u8 {
        (self.bitfield0 & 0xFF) as u8
    }

    #[inline]
    pub fn set_layer(&mut self, value: u8) {
        self.bitfield0 = (self.bitfield0 & !0xFF) | u32::from(value);
    }

    #[inline]
    pub fn event(&self) -> u8 {
        ((self.bitfield0 >> 8) & 0xFF) as u8
    }

    #[inline]
    pub fn set_event(&mut self, value: u8) {
        self.bitfield0 = (self.bitfield0 & !(0xFF << 8)) | (u32::from(value) << 8);
    }

    #[inline]
    pub fn sniffed(&self) -> bool {
        (self.bitfield0 & BIT_SNIFFED) != 0
    }

    #[inline]
    pub fn set_sniffed(&mut self, value: bool) {
        self.set_flag(BIT_SNIFFED, value);
    }

    #[inline]
    pub fn outbound(&self) -> bool {
        (self.bitfield0 & BIT_OUTBOUND) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, value: bool) {
        self.set_flag(BIT_OUTBOUND, value);
    }

    #[inline]
    pub fn loopback(&self) -> bool {
        (self.bitfield0 & BIT_LOOPBACK) != 0
    }

    #[inline]
    pub fn set_loopback(&mut self, value: bool) {
        self.set_flag(BIT_LOOPBACK, value);
    }

    #[inline]
    pub fn impostor(&self) -> bool {
        (self.bitfield0 & BIT_IMPOSTOR) != 0
    }

    #[inline]
    pub fn set_impostor(&mut self, value: bool) {
        self.set_flag(BIT_IMPOSTOR, value);
    }

    #[inline]
    pub fn ipv6(&self) -> bool {
        (self.bitfield0 & BIT_IPV6) != 0
    }

    #[inline]
    pub fn set_ipv6(&mut self, value: bool) {
        self.set_flag(BIT_IPV6, value);
    }

    #[inline]
    pub fn ip_checksum(&self) -> bool {
        (self.bitfield0 & BIT_IP_CHECKSUM) != 0
    }

    #[inline]
    pub fn set_ip_checksum(&mut self, value: bool) {
        self.set_flag(BIT_IP_CHECKSUM, value);
    }

    #[inline]
    pub fn tcp_checksum(&self) -> bool {
        (self.bitfield0 & BIT_TCP_CHECKSUM) != 0
    }

    #[inline]
    pub fn set_tcp_checksum(&mut self, value: bool) {
        self.set_flag(BIT_TCP_CHECKSUM, value);
    }

    #[inline]
    pub fn udp_checksum(&self) -> bool {
        (self.bitfield0 & BIT_UDP_CHECKSUM) != 0
    }

    #[inline]
    pub fn set_udp_checksum(&mut self, value: bool) {
        self.set_flag(BIT_UDP_CHECKSUM, value);
    }

    #[inline]
    pub fn if_idx(&self) -> u32 {
        // SAFETY: `network` is a valid view over the 64-byte POD union.
        unsafe { self.data.network.if_idx }
    }

    #[inline]
    pub fn set_if_idx(&mut self, value: u32) {
        self.data.network.if_idx = value;
    }

    #[inline]
    pub fn sub_if_idx(&self) -> u32 {
        // SAFETY: `network` is a valid view over the 64-byte POD union.
        unsafe { self.data.network.sub_if_idx }
    }

    #[inline]
    pub fn set_sub_if_idx(&mut self, value: u32) {
        self.data.network.sub_if_idx = value;
    }

    #[inline]
    fn set_flag(&mut self, mask: u32, value: bool) {
        if value {
            self.bitfield0 |= mask;
        } else {
            self.bitfield0 &= !mask;
        }
    }
}

type WinDivertOpenFn = unsafe extern "C" fn(
    filter: PCSTR,
    layer: i32,
    priority: i16,
    flags: u64,
) -> HANDLE;

type WinDivertRecvFn = unsafe extern "C" fn(
    handle: HANDLE,
    p_packet: *mut c_void,
    packet_len: u32,
    p_recv_len: *mut u32,
    p_addr: *mut WinDivertAddress,
) -> BOOL;

type WinDivertSendFn = unsafe extern "C" fn(
    handle: HANDLE,
    p_packet: *const c_void,
    packet_len: u32,
    p_send_len: *mut u32,
    p_addr: *const WinDivertAddress,
) -> BOOL;

type WinDivertCloseFn = unsafe extern "C" fn(handle: HANDLE) -> BOOL;

type WinDivertShutdownFn = unsafe extern "C" fn(handle: HANDLE, how: i32) -> BOOL;

type WinDivertHelperCalcChecksumsFn = unsafe extern "C" fn(
    p_packet: *mut c_void,
    packet_len: u32,
    p_addr: *mut WinDivertAddress,
    flags: u64,
) -> BOOL;

/// Builds a handshake-only outbound WinDivert 2.2.2 filter string.
///
/// Excludes loopback and impostor traffic, and restricts interception strictly
/// to outbound TCP 80/443 with payload and outbound UDP 443 / STUN / Discord-voice
/// ranges with payload so bulk downloads and unrelated gaming traffic remain at
/// native line rate.
pub fn build_windivert_filter(cfg: &PacketEngineConfig) -> Result<String> {
    let mut clauses: Vec<&'static str> = Vec::with_capacity(2);

    if cfg.desync_tcp {
        clauses.push(
            "(tcp and (tcp.DstPort == 80 or tcp.DstPort == 443))",
        );
    }

    if cfg.desync_udp {
        clauses.push(
            "(udp and udp.PayloadLength > 0 and (udp.DstPort == 443 or (udp.DstPort >= 3478 and udp.DstPort <= 3481) or (udp.DstPort >= 19302 and udp.DstPort <= 19309) or (udp.DstPort >= 50000 and udp.DstPort <= 65535)))",
        );
    } else if cfg.block_quic {
        clauses.push("(udp and udp.PayloadLength > 0 and udp.DstPort == 443)");
    }

    if clauses.is_empty() {
        anyhow::bail!(
            "Packet Mode filter cannot be built: enable at least one of desync_tcp, desync_udp, or block_quic"
        );
    }

    let filter = format!(
        "outbound and not loopback and not impostor and ({})",
        clauses.join(" or ")
    );
    Ok(filter)
}

/// Computes `WinDivertHelperCalcChecksums` flags and whether `TCPChecksum`
/// must be forced to `1` in `WinDivertAddress` to preserve an intentional bad
/// TCP checksum against NIC checksum offloading.
#[inline]
fn checksum_flags_for_packet(is_fake: bool, is_tcp: bool, bad_checksum_fake: bool) -> (u64, bool) {
    if is_fake && is_tcp && bad_checksum_fake {
        (WINDIVERT_HELPER_NO_TCP_CHECKSUM, true)
    } else {
        (0, false)
    }
}

/// Temporary RAII guard for an `HMODULE` while symbols are being resolved.
struct ModuleGuard {
    module: HMODULE,
}

impl ModuleGuard {
    fn into_raw(mut self) -> HMODULE {
        let raw = self.module;
        self.module = std::ptr::null_mut();
        raw
    }
}

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                FreeLibrary(self.module);
            }
            self.module = std::ptr::null_mut();
        }
    }
}

/// Dynamically loaded `WinDivert.dll` handle and resolved function table.
struct WinDivertLibrary {
    module: HMODULE,
    open: WinDivertOpenFn,
    recv: WinDivertRecvFn,
    send: WinDivertSendFn,
    close: WinDivertCloseFn,
    shutdown: WinDivertShutdownFn,
    calc_checksums: WinDivertHelperCalcChecksumsFn,
}

// SAFETY: `WinDivert.dll` exports thread-safe C entry points and `HMODULE` is a
// process-global module handle only freed once in `Drop`.
unsafe impl Send for WinDivertLibrary {}
unsafe impl Sync for WinDivertLibrary {}

impl WinDivertLibrary {
    fn load(dll_path: &Path) -> Result<Self> {
        if !dll_path.is_absolute() {
            anyhow::bail!(
                "Refusing to load WinDivert.dll from non-absolute path: {}",
                dll_path.display()
            );
        }

        let wide_raw: Vec<u16> = dll_path.as_os_str().encode_wide().collect();
        if wide_raw.contains(&0) {
            anyhow::bail!("WinDivert.dll path contains an interior NUL character");
        }
        let mut wide = Vec::with_capacity(wide_raw.len() + 1);
        wide.extend_from_slice(&wide_raw);
        wide.push(0);

        // Strictly restrict DLL search to the verified install directory and System32.
        // Never allow untrusted CWD or PATH search.
        let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), flags) };
        if module.is_null() {
            let err = unsafe { GetLastError() };
            anyhow::bail!(
                "LoadLibraryExW failed for `{}` (Win32 error {err})",
                dll_path.display()
            );
        }

        let guard = ModuleGuard { module };

        let open: WinDivertOpenFn = unsafe { resolve_symbol(guard.module, b"WinDivertOpen\0")? };
        let recv: WinDivertRecvFn = unsafe { resolve_symbol(guard.module, b"WinDivertRecv\0")? };
        let send: WinDivertSendFn = unsafe { resolve_symbol(guard.module, b"WinDivertSend\0")? };
        let close: WinDivertCloseFn =
            unsafe { resolve_symbol(guard.module, b"WinDivertClose\0")? };
        let shutdown: WinDivertShutdownFn =
            unsafe { resolve_symbol(guard.module, b"WinDivertShutdown\0")? };
        let calc_checksums: WinDivertHelperCalcChecksumsFn =
            unsafe { resolve_symbol(guard.module, b"WinDivertHelperCalcChecksums\0")? };

        Ok(Self {
            module: guard.into_raw(),
            open,
            recv,
            send,
            close,
            shutdown,
            calc_checksums,
        })
    }
}

impl Drop for WinDivertLibrary {
    fn drop(&mut self) {
        if !self.module.is_null() {
            let ok = unsafe { FreeLibrary(self.module) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                tracing::warn!(error = err, "FreeLibrary(WinDivert.dll) failed during teardown");
            }
            self.module = std::ptr::null_mut();
        }
    }
}

/// Resolves a single exported WinDivert symbol by NUL-terminated ASCII name.
unsafe fn resolve_symbol<T>(module: HMODULE, name: &[u8]) -> Result<T> {
    debug_assert_eq!(name.last(), Some(&0));
    let Some(func) = GetProcAddress(module, name.as_ptr()) else {
        let err = GetLastError();
        let sym = String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]);
        anyhow::bail!(
            "GetProcAddress failed for WinDivert symbol `{sym}` (Win32 error {err})"
        );
    };
    debug_assert_eq!(
        std::mem::size_of::<unsafe extern "system" fn() -> isize>(),
        std::mem::size_of::<T>()
    );
    Ok(std::mem::transmute_copy(&func))
}

/// Strict RAII owner of a live WinDivert session.
///
/// Teardown order in `Drop` is strictly:
/// 1. `WinDivertShutdown(handle, WINDIVERT_SHUTDOWN_BOTH)`
/// 2. `WinDivertClose(handle)`
/// 3. `FreeLibrary(module)` (via `WinDivertLibrary::drop`)
/// 4. `crate::driver::stop_and_delete_windivert_service()`
struct WinDivertSession {
    lib: ManuallyDrop<WinDivertLibrary>,
    handle: HANDLE,
    shutdown_triggered: AtomicBool,
}

// SAFETY: `WinDivertSession` exposes only thread-safe WinDivert operations on an
// immutable handle; `WinDivertClose` and `FreeLibrary` execute exclusively in
// `Drop` once the last `Arc<WinDivertSession>` reference is released.
unsafe impl Send for WinDivertSession {}
unsafe impl Sync for WinDivertSession {}

impl WinDivertSession {
    fn open(dll_path: &Path, filter: &str) -> Result<Self> {
        let lib = WinDivertLibrary::load(dll_path)?;
        let c_filter = CString::new(filter)
            .context("WinDivert filter string unexpectedly contained a NUL byte")?;

        let handle = unsafe {
            (lib.open)(
                c_filter.as_ptr() as PCSTR,
                WINDIVERT_LAYER_NETWORK,
                0,
                0,
            )
        };

        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            drop(lib);
            let _ = crate::driver::stop_and_delete_windivert_service();
            anyhow::bail!("{}", format_windivert_open_error(err));
        }

        Ok(Self {
            lib: ManuallyDrop::new(lib),
            handle,
            shutdown_triggered: AtomicBool::new(false),
        })
    }

    /// Signals `WinDivertShutdown(handle, WINDIVERT_SHUTDOWN_BOTH)` at most once
    /// to unblock any in-flight `WinDivertRecv` immediately.
    fn shutdown(&self) {
        if !self.shutdown_triggered.swap(true, Ordering::AcqRel)
            && !self.handle.is_null()
            && self.handle != INVALID_HANDLE_VALUE
        {
            let ok = unsafe { (self.lib.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                tracing::debug!(
                    error = err,
                    "WinDivertShutdown returned non-success status"
                );
            }
        }
    }

    #[inline]
    fn is_shutdown(&self) -> bool {
        self.shutdown_triggered.load(Ordering::Acquire)
    }
}

impl Drop for WinDivertSession {
    fn drop(&mut self) {
        // 1. Unblock any pending I/O.
        self.shutdown();

        // 2. Close WinDivert handle so the kernel driver reference count hits zero.
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            let ok = unsafe { (self.lib.close)(self.handle) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                tracing::warn!(error = err, "WinDivertClose failed during teardown");
            }
            self.handle = INVALID_HANDLE_VALUE;
        }

        // 3. Unload WinDivert.dll before stopping/deleting the SCM driver service.
        unsafe {
            ManuallyDrop::drop(&mut self.lib);
        }

        // 4. Stop and delete the WinDivert SCM service so WinDivert64.sys is
        //    unloaded from the kernel for anti-cheat compatibility.
        if let Err(err) = crate::driver::stop_and_delete_windivert_service() {
            tracing::warn!(
                error = %err,
                "Failed to stop and delete WinDivert SCM service during teardown"
            );
        }
    }
}

/// Ensures `WinDivertShutdown` fires and the watcher task is aborted even if the
/// parent `run_windivert_engine` future is dropped/cancelled mid-flight.
struct CancelShutdownGuard {
    session: Arc<WinDivertSession>,
    watcher_handle: Option<JoinHandle<()>>,
}

impl Drop for CancelShutdownGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.watcher_handle.take() {
            handle.abort();
        }
        self.session.shutdown();
    }
}

/// Verifies `WinDivert.dll` and `WinDivert64.sys`/`WinDivert32.sys` via
/// `crate::driver::inspect_driver_status` (fail closed) and returns the clean
/// absolute path to `WinDivert.dll`.
fn resolve_verified_driver_dll(dir_override: Option<&Path>) -> Result<PathBuf> {
    let status = crate::driver::inspect_driver_status(dir_override);
    if !status.supported {
        anyhow::bail!(
            "Packet Mode is not supported on this host: {}",
            status
                .message
                .unwrap_or_else(|| "unsupported platform".to_string())
        );
    }
    if !status.installed {
        anyhow::bail!(
            "WinDivert driver files are not installed (download and verify WinDivert {} first){}",
            status.version,
            status
                .message
                .as_deref()
                .map(|m| format!(": {m}"))
                .unwrap_or_default()
        );
    }
    if !status.verified {
        anyhow::bail!(
            "Refusing to load WinDivert: SHA-256 integrity verification failed for WinDivert.dll or kernel driver{}",
            status
                .message
                .as_deref()
                .map(|m| format!(" ({m})"))
                .unwrap_or_default()
        );
    }

    let install_dir = status
        .install_dir
        .context("Driver status verified without an install directory")?;

    let abs_dir = normalize_absolute_windows_dir(&install_dir)?;
    let dll_path = abs_dir.join("WinDivert.dll");
    let sys_name = if cfg!(target_pointer_width = "64") {
        "WinDivert64.sys"
    } else {
        "WinDivert32.sys"
    };
    let sys_path = abs_dir.join(sys_name);

    if !dll_path.is_file() {
        anyhow::bail!(
            "Verified WinDivert.dll is missing at `{}`",
            dll_path.display()
        );
    }
    if !sys_path.is_file() {
        anyhow::bail!(
            "Verified {} is missing at `{}`",
            sys_name,
            sys_path.display()
        );
    }

    Ok(dll_path)
}

/// Converts a driver directory path into an absolute standard Windows path
/// (without `\\?\` extended prefix so WinDivert's own `CreateServiceW` lookup
/// for `WinDivert64.sys` succeeds cleanly).
fn normalize_absolute_windows_dir(dir: &Path) -> Result<PathBuf> {
    let candidate = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .context("Failed to resolve current working directory for driver path")?
            .join(dir)
    };

    let resolved = std::fs::canonicalize(&candidate).unwrap_or(candidate);
    if let Some(raw) = resolved.to_str() {
        if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
            return Ok(PathBuf::from(format!(r"\\{stripped}")));
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return Ok(PathBuf::from(stripped));
        }
    }
    Ok(resolved)
}

fn format_windivert_open_error(err: u32) -> String {
    match err {
        ERROR_ACCESS_DENIED => {
            "WinDivertOpen failed with ERROR_ACCESS_DENIED (5): Administrator privileges are required for Packet Mode".to_string()
        }
        2 => {
            "WinDivertOpen failed with ERROR_FILE_NOT_FOUND (2): WinDivert64.sys/WinDivert32.sys was not found next to WinDivert.dll".to_string()
        }
        87 => {
            "WinDivertOpen failed with ERROR_INVALID_PARAMETER (87): invalid WinDivert filter or parameter".to_string()
        }
        577 => {
            "WinDivertOpen failed with ERROR_INVALID_IMAGE_HASH (577): Windows rejected the WinDivert driver signature".to_string()
        }
        1275 => {
            "WinDivertOpen failed with ERROR_DRIVER_BLOCKED (1275): WinDivert driver is blocked by Windows security policy or anti-cheat".to_string()
        }
        other => format!("WinDivertOpen failed (Win32 error {other})"),
    }
}

/// Runs the Windows WinDivert 2.2.2 raw-packet desync engine until `shutdown_rx`
/// signals `true` or closes.
pub async fn run_windivert_engine(
    cfg: PacketEngineConfig,
    stats: Arc<PacketEngineStats>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    if *shutdown_rx.borrow() {
        return Ok(());
    }

    let ctx = EngineContext::new(Default::default())?;
    prepare_windivert_engine(cfg, stats, shutdown_rx, ctx).await?.await
}

pub async fn prepare_windivert_engine(
    cfg: PacketEngineConfig,
    stats: Arc<PacketEngineStats>,
    shutdown_rx: watch::Receiver<bool>,
    ctx: EngineContext,
) -> Result<impl std::future::Future<Output = Result<()>> + Send> {
    // 1. Fail closed before loading any DLL: verify WinDivert.dll + .sys SHA-256.
    let dll_path = resolve_verified_driver_dll(cfg.driver_dir.as_deref())?;
    let filter = build_windivert_filter(&cfg)?;

    tracing::info!(
        dll = %dll_path.display(),
        filter = %filter,
        "Opening WinDivert 2.2.2 packet engine"
    );

    // 2. Load WinDivert.dll dynamically and open the network filter handle on a
    //    blocking thread so SCM driver startup does not stall the Tokio runtime.
    let open_dll_path = dll_path.clone();
    let open_filter = filter.clone();
    let session = Arc::new(
        tokio::task::spawn_blocking(move || WinDivertSession::open(&open_dll_path, &open_filter))
            .await
            .context("WinDivert startup task panicked")??,
    );

    Ok(run_open_session(session, cfg, stats, shutdown_rx, ctx))
}

async fn run_open_session(
    session: Arc<WinDivertSession>, cfg: PacketEngineConfig, stats: Arc<PacketEngineStats>,
    mut shutdown_rx: watch::Receiver<bool>, ctx: EngineContext,
) -> Result<()> {
    // Handle shutdown signaled while WinDivertOpen was starting up.
    if *shutdown_rx.borrow() {
        let _ = tokio::task::spawn_blocking(move || drop(session)).await;
        return Ok(());
    }

    // 3. Spawn dedicated blocking capture/desync worker.
    let bridge = cfg.desync_tcp.then(|| TcpBridge::start(session.clone(), ctx, stats.clone(), shutdown_rx.clone()));
    let worker_session = Arc::clone(&session);
    let worker_stats = Arc::clone(&stats);
    let worker_handle = tokio::task::spawn_blocking(move || {
        run_packet_loop(worker_session, cfg, worker_stats, bridge)
    });

    // 4. Spawn async shutdown watcher that immediately calls WinDivertShutdown
    //    when shutdown_rx triggers, unblocking WinDivertRecv without delay.
    let watcher_session = Arc::clone(&session);
    let watcher_handle = tokio::spawn(async move {
        wait_for_shutdown(&mut shutdown_rx).await;
        tracing::info!("Shutdown signal received; invoking WinDivertShutdown");
        watcher_session.shutdown();
    });

    let mut cancel_guard = CancelShutdownGuard {
        session: Arc::clone(&session),
        watcher_handle: Some(watcher_handle),
    };

    let worker_result = worker_handle
        .await
        .context("WinDivert packet worker thread panicked")?;

    // Ensure the watcher task is stopped and releases its Arc<WinDivertSession>
    // before we run final RAII teardown.
    if let Some(handle) = cancel_guard.watcher_handle.take() {
        handle.abort();
        let _ = handle.await;
    }
    drop(cancel_guard);

    // Drop the final Arc<WinDivertSession> on a blocking thread so WinDivertClose,
    // FreeLibrary, and stop_and_delete_windivert_service never block Tokio workers.
    let _ = tokio::task::spawn_blocking(move || drop(session)).await;

    worker_result
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            return;
        }
    }
}

fn run_packet_loop(
    session: Arc<WinDivertSession>,
    cfg: PacketEngineConfig,
    stats: Arc<PacketEngineStats>,
    mut bridge: Option<TcpBridge>,
) -> Result<()> {
    let bypass_set: HashSet<IpAddr> = cfg.bypass_ips.iter().copied().collect();
    let mut buf = vec![0u8; WINDIVERT_MTU_MAX];
    let mut consecutive_errors: u32 = 0;

    loop {
        if session.is_shutdown() {
            break;
        }

        let mut recv_len: u32 = 0;
        let mut addr = WinDivertAddress::default();

        let ok = unsafe {
            (session.lib.recv)(
                session.handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr as *mut WinDivertAddress,
            )
        };

        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_DATA || (err == ERROR_OPERATION_ABORTED && session.is_shutdown()) {
                tracing::debug!(error = err, "WinDivertRecv unblocked cleanly by shutdown");
                break;
            }
            if session.is_shutdown() {
                break;
            }

            stats.errors.fetch_add(1, Ordering::Relaxed);

            if err == ERROR_INVALID_HANDLE || err == ERROR_ACCESS_DENIED {
                anyhow::bail!("Fatal WinDivertRecv error (Win32 error {err})");
            }

            if err == ERROR_INSUFFICIENT_BUFFER {
                tracing::debug!("WinDivertRecv skipped oversized packet");
                continue;
            }

            consecutive_errors = consecutive_errors.saturating_add(1);
            if consecutive_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                anyhow::bail!(
                    "WinDivertRecv failed {consecutive_errors} consecutive times (last Win32 error {err})"
                );
            }
            tracing::debug!(
                error = err,
                consecutive_errors,
                "Transient WinDivertRecv error"
            );
            continue;
        }

        consecutive_errors = 0;
        let packet_len = (recv_len as usize).min(buf.len());
        if packet_len == 0 {
            continue;
        }

        stats.packets_inspected.fetch_add(1, Ordering::Relaxed);
        let raw_packet = &buf[..packet_len];

        // Bypass configured IPs untouched.
        if !bypass_set.is_empty() {
            if let Some(dst_ip) = extract_dst_ip(raw_packet) {
                if bypass_set.contains(&dst_ip) {
                    if let Err(err) = inject_packet(&session, raw_packet, &addr) {
                        stats.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(error = %err, "Failed to re-inject bypassed packet");
                    }
                    continue;
                }
            }
        }

        if extract_transport_protocol(raw_packet) == Some(6) {
            if !bridge.as_mut().is_some_and(|b| b.route(raw_packet, &addr)) {
                inject_packet(&session, raw_packet, &addr)?;
            }
            continue;
        }

        // Prevent new QUIC connections without dropping unrelated UDP on port 443.
        if cfg.block_quic && is_quic_initial_on_443(raw_packet) {
            stats.udp_desynced.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        // Skip UDP crafting if UDP desync is disabled (e.g. only block_quic was active).
        let should_craft = match extract_transport_protocol(raw_packet) {
            Some(6) => cfg.desync_tcp,
            Some(17) => cfg.desync_udp,
            _ => false,
        };

        if !should_craft {
            if let Err(err) = inject_packet(&session, raw_packet, &addr) {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(error = %err, "Failed to re-inject passthrough packet");
            }
            continue;
        }

        match craft_desync_packets(
            raw_packet,
            cfg.bad_checksum_fake,
            cfg.low_ttl_fake,
            cfg.split_pos,
            cfg.fake_repeats,
        ) {
            Ok(Some(mut seq)) => {
                if seq.is_tcp {
                    stats.tcp_desynced.fetch_add(1, Ordering::Relaxed);
                } else {
                    stats.udp_desynced.fetch_add(1, Ordering::Relaxed);
                }
                if seq.fake_count > 0 {
                    stats
                        .fakes_injected
                        .fetch_add(seq.fake_count as u64, Ordering::Relaxed);
                }

                for (idx, pkt) in seq.packets.iter_mut().enumerate() {
                    if pkt.is_empty() {
                        continue;
                    }
                    let is_fake = idx < seq.fake_count;
                    let mut send_addr = addr;
                    send_addr.set_outbound(true);
                    send_addr.set_loopback(false);
                    send_addr.set_impostor(is_fake);
                    send_addr.set_ipv6(pkt.first().is_some_and(|b| (b >> 4) == 6));

                    let (calc_flags, force_tcp_checksum_valid) =
                        checksum_flags_for_packet(is_fake, seq.is_tcp, cfg.bad_checksum_fake);

                    if let Ok(len_u32) = u32::try_from(pkt.len()) {
                        unsafe {
                            (session.lib.calc_checksums)(
                                pkt.as_mut_ptr() as *mut c_void,
                                len_u32,
                                &mut send_addr as *mut WinDivertAddress,
                                calc_flags,
                            );
                        }
                        if force_tcp_checksum_valid {
                            // Never let WinDivert/NDIS checksum offload overwrite our
                            // intentional bad TCP checksum on fake packets.
                            send_addr.set_tcp_checksum(true);
                        }
                    }

                    if let Err(err) = inject_packet(&session, pkt, &send_addr) {
                        stats.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(
                            error = %err,
                            is_fake,
                            idx,
                            "Failed to inject crafted packet"
                        );
                    }
                }
            }
            Ok(None) => {
                if let Err(err) = inject_packet(&session, raw_packet, &addr) {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(error = %err, "Failed to re-inject unmodified packet");
                }
            }
            Err(err) => {
                // Fail open per-packet: re-inject original untouched so traffic never stalls.
                stats.errors.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(error = %err, "Packet crafting error; re-injecting original");
                if let Err(send_err) = inject_packet(&session, raw_packet, &addr) {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        error = %send_err,
                        "Failed to re-inject original packet after craft error"
                    );
                }
            }
        }
    }

    Ok(())
}

fn inject_packet(
    session: &WinDivertSession,
    packet: &[u8],
    addr: &WinDivertAddress,
) -> Result<()> {
    let len = u32::try_from(packet.len()).context("Packet exceeds WinDivert u32 length limit")?;
    let mut send_len: u32 = 0;
    let ok = unsafe {
        (session.lib.send)(
            session.handle,
            packet.as_ptr() as *const c_void,
            len,
            &mut send_len,
            addr as *const WinDivertAddress,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        anyhow::bail!("WinDivertSend failed (Win32 error {err})");
    }
    Ok(())
}

fn extract_dst_ip(raw: &[u8]) -> Option<IpAddr> {
    let version = raw.first()? >> 4;
    match version {
        4 if raw.len() >= 20 => {
            Some(IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19])))
        }
        6 if raw.len() >= 40 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Returns `(protocol, transport_header_offset)` for a raw IPv4 or IPv6 packet.
fn parse_ip_transport(raw: &[u8]) -> Option<(u8, usize)> {
    let version = raw.first()? >> 4;
    match version {
        4 if raw.len() >= 20 => {
            let ihl = ((raw[0] & 0x0F) as usize) * 4;
            if ihl < 20 || raw.len() < ihl {
                return None;
            }
            Some((raw[9], ihl))
        }
        6 if raw.len() >= 40 => {
            let mut next_hdr = raw[6];
            let mut offset = 40usize;
            for _ in 0..8 {
                match next_hdr {
                    // Hop-by-Hop (0), Routing (43), Destination Options (60)
                    0 | 43 | 60 => {
                        if raw.len() < offset + 2 {
                            return None;
                        }
                        let ext_len = (usize::from(raw[offset + 1]) + 1) * 8;
                        if raw.len() < offset + ext_len {
                            return None;
                        }
                        next_hdr = raw[offset];
                        offset += ext_len;
                    }
                    // Fragment (44): fixed 8-byte header
                    44 => {
                        if raw.len() < offset + 8 {
                            return None;
                        }
                        next_hdr = raw[offset];
                        offset += 8;
                    }
                    _ => return Some((next_hdr, offset)),
                }
            }
            Some((next_hdr, offset))
        }
        _ => None,
    }
}

fn extract_transport_protocol(raw: &[u8]) -> Option<u8> {
    parse_ip_transport(raw).map(|(proto, _)| proto)
}

fn is_quic_initial_on_443(raw: &[u8]) -> bool {
    let Some((proto, offset)) = parse_ip_transport(raw) else {
        return false;
    };
    if proto != 17 || raw.len() < offset + 8 {
        return false;
    }
    let dst_port = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]);
    let udp_len = usize::from(u16::from_be_bytes([raw[offset + 4], raw[offset + 5]]));
    dst_port == 443 && raw.get(offset + 8..offset + udp_len)
        .is_some_and(vdpi_core::tls::is_quic_long_header_initial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn windivert_address_abi_size_is_80_bytes() {
        assert_eq!(size_of::<WinDivertAddress>(), 80);
        assert_eq!(align_of::<WinDivertAddress>(), 8);
        assert_eq!(size_of::<WinDivertDataNetwork>(), 64);
        assert_eq!(size_of::<WinDivertAddressData>(), 64);
        assert_eq!(offset_of!(WinDivertAddress, timestamp), 0);
        assert_eq!(offset_of!(WinDivertAddress, bitfield0), 8);
        assert_eq!(offset_of!(WinDivertAddress, reserved2), 12);
        assert_eq!(offset_of!(WinDivertAddress, data), 16);
    }

    #[test]
    fn windivert_address_bitfields_do_not_overlap() {
        let mut addr = WinDivertAddress::default();
        assert_eq!(addr.bitfield0, 0);
        assert_eq!(addr.layer(), 0);
        assert_eq!(addr.event(), 0);
        assert!(!addr.sniffed());
        assert!(!addr.outbound());
        assert!(!addr.loopback());
        assert!(!addr.impostor());
        assert!(!addr.ipv6());
        assert!(!addr.ip_checksum());
        assert!(!addr.tcp_checksum());
        assert!(!addr.udp_checksum());

        addr.set_layer(0xAB);
        assert_eq!(addr.layer(), 0xAB);
        assert_eq!(addr.bitfield0, 0x0000_00AB);

        addr.set_event(0xCD);
        assert_eq!(addr.event(), 0xCD);
        assert_eq!(addr.layer(), 0xAB);
        assert_eq!(addr.bitfield0, 0x0000_CDAB);

        addr.set_sniffed(true);
        assert!(addr.sniffed());
        assert_eq!(addr.bitfield0 & BIT_SNIFFED, BIT_SNIFFED);

        addr.set_outbound(true);
        assert!(addr.outbound());
        assert_eq!(addr.bitfield0 & BIT_OUTBOUND, BIT_OUTBOUND);

        addr.set_loopback(true);
        assert!(addr.loopback());
        assert_eq!(addr.bitfield0 & BIT_LOOPBACK, BIT_LOOPBACK);

        addr.set_impostor(true);
        assert!(addr.impostor());
        assert_eq!(addr.bitfield0 & BIT_IMPOSTOR, BIT_IMPOSTOR);

        addr.set_ipv6(true);
        assert!(addr.ipv6());
        assert_eq!(addr.bitfield0 & BIT_IPV6, BIT_IPV6);

        addr.set_ip_checksum(true);
        assert!(addr.ip_checksum());
        assert_eq!(addr.bitfield0 & BIT_IP_CHECKSUM, BIT_IP_CHECKSUM);

        addr.set_tcp_checksum(true);
        assert!(addr.tcp_checksum());
        assert_eq!(addr.bitfield0 & BIT_TCP_CHECKSUM, BIT_TCP_CHECKSUM);

        addr.set_udp_checksum(true);
        assert!(addr.udp_checksum());
        assert_eq!(addr.bitfield0 & BIT_UDP_CHECKSUM, BIT_UDP_CHECKSUM);

        // Clearing one flag must leave all others intact.
        addr.set_loopback(false);
        assert!(!addr.loopback());
        assert!(addr.sniffed());
        assert!(addr.outbound());
        assert!(addr.impostor());
        assert!(addr.ipv6());
        assert!(addr.ip_checksum());
        assert!(addr.tcp_checksum());
        assert!(addr.udp_checksum());
        assert_eq!(addr.layer(), 0xAB);
        assert_eq!(addr.event(), 0xCD);

        addr.set_if_idx(7);
        addr.set_sub_if_idx(12);
        assert_eq!(addr.if_idx(), 7);
        assert_eq!(addr.sub_if_idx(), 12);
    }

    fn has_balanced_parens(s: &str) -> bool {
        let mut depth: i32 = 0;
        for ch in s.chars() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ => {}
            }
        }
        depth == 0
    }

    #[test]
    fn filter_builder_default_produces_valid_windivert_22_syntax() {
        let cfg = PacketEngineConfig::default();
        let filter = build_windivert_filter(&cfg).expect("default filter should succeed");

        assert!(filter.starts_with("outbound and not loopback and not impostor and ("));
        assert!(!filter.contains("tcp.PayloadLength > 0"), "stream routing must receive the opening SYN and subsequent ACKs");
        assert!(filter.contains("tcp.DstPort == 80 or tcp.DstPort == 443"));
        assert!(filter.contains("udp.PayloadLength > 0"));
        assert!(filter.contains("udp.DstPort == 443"));
        assert!(filter.contains("udp.DstPort >= 3478 and udp.DstPort <= 3481"));
        assert!(filter.contains("udp.DstPort >= 50000 and udp.DstPort <= 65535"));
        assert!(!filter.contains(".."), "WinDivert does not support `..` ranges");
        assert!(has_balanced_parens(&filter));
        assert!(CString::new(filter).is_ok());
    }

    #[test]
    fn filter_builder_respects_protocol_switches() {
        let tcp_only = PacketEngineConfig {
            desync_tcp: true,
            desync_udp: false,
            block_quic: false,
            ..PacketEngineConfig::default()
        };
        let f_tcp = build_windivert_filter(&tcp_only).expect("tcp-only filter");
        assert!(f_tcp.contains("tcp.DstPort == 443"));
        assert!(!f_tcp.contains("udp."));
        assert!(has_balanced_parens(&f_tcp));

        let udp_only = PacketEngineConfig {
            desync_tcp: false,
            desync_udp: true,
            block_quic: false,
            ..PacketEngineConfig::default()
        };
        let f_udp = build_windivert_filter(&udp_only).expect("udp-only filter");
        assert!(!f_udp.contains("tcp."));
        assert!(f_udp.contains("udp.DstPort >= 50000 and udp.DstPort <= 65535"));
        assert!(has_balanced_parens(&f_udp));

        let quic_block_only = PacketEngineConfig {
            desync_tcp: false,
            desync_udp: false,
            block_quic: true,
            ..PacketEngineConfig::default()
        };
        let f_quic = build_windivert_filter(&quic_block_only).expect("quic-block filter");
        assert!(!f_quic.contains("tcp."));
        assert!(f_quic.contains("udp.DstPort == 443"));
        assert!(!f_quic.contains("50000"));
        assert!(has_balanced_parens(&f_quic));

        let none_enabled = PacketEngineConfig {
            desync_tcp: false,
            desync_udp: false,
            block_quic: false,
            ..PacketEngineConfig::default()
        };
        assert!(build_windivert_filter(&none_enabled).is_err());
    }

    #[test]
    fn checksum_flags_preserve_intentional_bad_tcp_checksum_for_fakes() {
        assert_eq!(
            checksum_flags_for_packet(true, true, true),
            (WINDIVERT_HELPER_NO_TCP_CHECKSUM, true)
        );
        assert_eq!(checksum_flags_for_packet(false, true, true), (0, false));
        assert_eq!(checksum_flags_for_packet(true, true, false), (0, false));
        assert_eq!(checksum_flags_for_packet(true, false, true), (0, false));
    }

    #[test]
    fn packet_inspection_parses_ipv4_and_ipv6_quic() {
        // Minimal IPv4 + UDP header targeting 1.1.1.1:443
        let mut v4 = vec![0u8; 28];
        v4[0] = 0x45; // IPv4, IHL=20
        v4[9] = 17; // UDP
        v4[16..20].copy_from_slice(&[1, 1, 1, 1]);
        v4[22..24].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(extract_dst_ip(&v4), Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert_eq!(extract_transport_protocol(&v4), Some(17));
        // A RakNet ping on 443 is still game traffic, not QUIC.
        v4.extend_from_slice(&[0x01; 32]);
        v4[24..26].copy_from_slice(&40u16.to_be_bytes());
        assert!(!is_quic_initial_on_443(&v4));

        // Minimal IPv6 + UDP header targeting 2606:4700:4700::1111 port 443
        let mut v6 = vec![0u8; 48];
        v6[0] = 0x60; // IPv6
        v6[6] = 17; // Next Header = UDP
        let dst_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        v6[24..40].copy_from_slice(&dst_v6.octets());
        v6[42..44].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(extract_dst_ip(&v6), Some(IpAddr::V6(dst_v6)));
        assert_eq!(extract_transport_protocol(&v6), Some(17));
        v6.extend_from_slice(&[0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 32]);
        v6.extend_from_slice(&[0; 32]);
        v6[44..46].copy_from_slice(&57u16.to_be_bytes());
        assert!(is_quic_initial_on_443(&v6));

        // Truncated packet must not panic
        assert_eq!(extract_dst_ip(&[0x45, 0x00]), None);
        assert!(!is_quic_initial_on_443(&[0x45, 0x00]));
    }
}
