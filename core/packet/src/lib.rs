//! Opt-in raw-packet anti-DPI engine for `vdpi`.
//!
//! - **Windows**: Dynamically loads the official signed `WinDivert` v2.2.2 driver
//!   fetched on demand over HTTPS and verified against pinned SHA-256 digests
//!   (never bundled in default `vdpi` releases). Cleanly stops and deletes the
//!   `WinDivert` SCM service when paused, stopped, switched back to TUN/Proxy,
//!   or uninstalled.
//! - **Linux**: Uses native kernel `NFQUEUE` via pure-Rust netlink (`AF_NETLINK` /
//!   `NETLINK_NETFILTER`) plus `IPPROTO_RAW` (`IP_HDRINCL`, `SO_MARK`) injection
//!   and scoped `nft`/`iptables` rules with guaranteed RAII teardown.
//! - **macOS**: Unsupported; users stay on `TUN` (`utun`) or `Proxy`.
//! - **Android / iOS**: Never compiled into mobile targets.

pub mod craft;
pub mod driver;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::watch;

/// Platform capability metadata for Packet Mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PacketCapability {
    pub supported: bool,
    pub backend: String,
    pub requires_driver_download: bool,
    pub anticheat_warning: bool,
    pub reason: Option<String>,
}

/// Live status of the on-demand packet driver (WinDivert on Windows, NFQUEUE on Linux).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PacketDriverStatus {
    pub supported: bool,
    pub backend: String,
    pub requires_driver_download: bool,
    pub installed: bool,
    pub verified: bool,
    pub driver_active: bool,
    pub anticheat_warning: bool,
    pub version: String,
    pub install_dir: Option<PathBuf>,
    pub message: Option<String>,
}

/// Download/install progress event emitted while fetching WinDivert on Windows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PacketDriverProgress {
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub message: String,
}

/// Runtime tuning for raw-packet desync.
#[derive(Debug, Clone)]
pub struct PacketEngineConfig {
    pub desync_tcp: bool,
    pub desync_udp: bool,
    pub bad_checksum_fake: bool,
    pub low_ttl_fake: u8,
    pub split_pos: usize,
    pub fake_repeats: u8,
    pub block_quic: bool,
    pub bypass_ips: Vec<IpAddr>,
    pub driver_dir: Option<PathBuf>,
}

impl Default for PacketEngineConfig {
    fn default() -> Self {
        Self {
            desync_tcp: true,
            desync_udp: true,
            bad_checksum_fake: true,
            low_ttl_fake: 3,
            split_pos: 2,
            fake_repeats: 2,
            block_quic: false,
            bypass_ips: Vec::new(),
            driver_dir: None,
        }
    }
}

/// Lock-free telemetry counters for Packet Mode.
#[derive(Debug, Default)]
pub struct PacketEngineStats {
    pub packets_inspected: AtomicU64,
    pub tcp_desynced: AtomicU64,
    pub udp_desynced: AtomicU64,
    pub fakes_injected: AtomicU64,
    pub errors: AtomicU64,
}

impl PacketEngineStats {
    pub fn snapshot(&self) -> PacketEngineStatsSnapshot {
        PacketEngineStatsSnapshot {
            packets_inspected: self.packets_inspected.load(Ordering::Relaxed),
            tcp_desynced: self.tcp_desynced.load(Ordering::Relaxed),
            udp_desynced: self.udp_desynced.load(Ordering::Relaxed),
            fakes_injected: self.fakes_injected.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PacketEngineStatsSnapshot {
    pub packets_inspected: u64,
    pub tcp_desynced: u64,
    pub udp_desynced: u64,
    pub fakes_injected: u64,
    pub errors: u64,
}

/// Returns compile-time and platform capability information for Packet Mode.
pub fn packet_capability() -> PacketCapability {
    #[cfg(windows)]
    {
        PacketCapability {
            supported: true,
            backend: "windivert".to_string(),
            requires_driver_download: true,
            anticheat_warning: true,
            reason: None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        if std::path::Path::new("/.flatpak-info").exists() {
            return PacketCapability {
                supported: false,
                backend: "nfqueue".to_string(),
                requires_driver_download: false,
                anticheat_warning: false,
                reason: Some(
                    "Packet mode is unavailable inside a Flatpak sandbox because NFQUEUE requires host root network privileges. Use TUN or Proxy mode, or install the native Linux package."
                        .to_string(),
                ),
            };
        }
        return PacketCapability {
            supported: true,
            backend: "nfqueue".to_string(),
            requires_driver_download: false,
            anticheat_warning: false,
            reason: None,
        };
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        PacketCapability {
            supported: false,
            backend: "unsupported".to_string(),
            requires_driver_download: false,
            anticheat_warning: false,
            reason: Some(
                "Packet Mode is only available on Windows (WinDivert) and Linux (NFQUEUE). Use TUN or Proxy mode on this platform."
                    .to_string(),
            ),
        }
    }
}

/// Queries the current packet driver / kernel backend status without mutating system state.
pub fn inspect_packet_driver_status(dir_override: Option<&std::path::Path>) -> PacketDriverStatus {
    driver::inspect_driver_status(dir_override)
}

/// Downloads and verifies the on-demand packet driver if required by the current OS.
pub async fn ensure_packet_driver_installed<F>(
    dir_override: Option<&std::path::Path>,
    on_progress: F,
) -> Result<PacketDriverStatus>
where
    F: FnMut(PacketDriverProgress) + Send,
{
    driver::ensure_driver_installed(dir_override, on_progress).await
}

/// Cleanly stops and unloads the active packet driver/rules without deleting cached driver files.
pub fn stop_packet_driver_service() -> Result<()> {
    #[cfg(windows)]
    {
        driver::stop_and_delete_windivert_service()
    }
    #[cfg(target_os = "linux")]
    {
        linux::cleanup_stale_nfqueue_rules()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(())
    }
}

/// Stops/unloads the packet driver and removes any downloaded driver files or kernel rules.
pub fn remove_packet_driver(dir_override: Option<&std::path::Path>) -> Result<()> {
    let _ = stop_packet_driver_service();
    driver::remove_driver_files(dir_override)
}

/// Runs the raw-packet desync engine until `shutdown_rx` signals `true` or closes.
pub async fn run_packet_engine(
    cfg: PacketEngineConfig,
    stats: Arc<PacketEngineStats>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    #[cfg(windows)]
    {
        windows::run_windivert_engine(cfg, stats, shutdown_rx).await
    }
    #[cfg(target_os = "linux")]
    {
        linux::run_nfqueue_engine(cfg, stats, shutdown_rx).await
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (cfg, stats, shutdown_rx);
        anyhow::bail!(
            "Packet Mode is not supported on this platform. Use TUN or Proxy mode instead."
        )
    }
}
