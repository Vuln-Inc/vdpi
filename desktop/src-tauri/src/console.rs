use crate::models::DesktopStatusSnapshotDto;
use std::sync::{Mutex, OnceLock};
use vdpi::logging::EventRing;

fn history() -> &'static EventRing {
    static HISTORY: OnceLock<EventRing> = OnceLock::new();
    HISTORY.get_or_init(EventRing::new)
}

pub(crate) fn record(_level: &'static str, source: &'static str, message: impl Into<String>) {
    // The existing callers pass display strings. Never copy a free-form string
    // or its suffix into the Console; admit only known state transitions.
    let message = message.into();
    let history = history();
    match (source, message.as_str()) {
        ("startup", "desktop application started") => {
            history.push_client("info", "startup", "desktop application started");
        }
        ("operation", "status refresh completed") => {
            history.push_client("debug", "operation", "status refresh completed");
        }
        ("operation", "operation interrupted before final status refresh") => {
            history.push_client(
                "warn",
                "operation",
                "operation interrupted before final status refresh",
            );
        }
        ("operation", message) => {
            if let Some(operation) = message.strip_suffix(" started").filter(|op| {
                matches!(
                    *op,
                    "Installing"
                        | "Upgrading"
                        | "Repairing"
                        | "Uninstalling"
                        | "ResettingNetwork"
                        | "Resuming"
                        | "Pausing"
                        | "SwitchingEngine"
                        | "SavingConfig"
                        | "StartingSession"
                        | "StoppingSession"
                        | "UpdatingApp"
                        | "InstallingPacketDriver"
                        | "RemovingPacketDriver"
                        | "ProbingNetwork"
                )
            }) {
                history.push_client("info", "operation", format!("{operation} started"));
            }
        }
        ("updater", message) => {
            let phase = message
                .strip_prefix("phase=")
                .and_then(|rest| rest.split_ascii_whitespace().next());
            let (level, event) = match phase {
                Some("Checking") => ("info", "phase=Checking"),
                Some("Verifying") => ("info", "phase=Verifying"),
                Some("Extracting") => ("info", "phase=Extracting"),
                Some("Installing") => ("info", "phase=Installing"),
                Some("Restarting") => ("info", "phase=Restarting"),
                Some("Failed") => ("warn", "phase=Failed"),
                _ => return,
            };
            history.push_client(level, "updater", event);
        }
        _ => {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConsoleState {
    service: crate::models::ServiceStateDto,
    engine: crate::models::EngineModeDto,
    live: bool,
    win_tun_ready: bool,
    cli: crate::models::CliVersionRelationDto,
    temporary: bool,
    version_stale: bool,
    vpn_conflict: bool,
    can_install_from_bundle: bool,
}

fn safe_state(status: &DesktopStatusSnapshotDto) -> ConsoleState {
    ConsoleState {
        service: status.service_state,
        engine: status
            .live
            .as_ref()
            .map_or(status.configured_engine, |live| live.engine),
        live: status.live.as_ref().is_some_and(|live| live.running),
        win_tun_ready: status.wintun.ready,
        cli: status.cli_version_relation,
        temporary: status.temporary_session,
        version_stale: status.live_version_stale,
        vpn_conflict: status.vpn_conflict.is_some(),
        can_install_from_bundle: status.can_install_from_bundle,
    }
}

pub(crate) fn observe(status: &DesktopStatusSnapshotDto) {
    static LAST: Mutex<Option<ConsoleState>> = Mutex::new(None);
    let state = safe_state(status);
    let mut last = LAST.lock().unwrap_or_else(|err| err.into_inner());
    if last.as_ref() != Some(&state) {
        history().push_client(
            "info",
            "status",
            format!(
                "service={:?} engine={:?} live={} temporary={} wintun-ready={}",
                state.service, state.engine, state.live, state.temporary, state.win_tun_ready,
            ),
        );
        history().push_client(
            "debug",
            "status",
            format!(
                "cli={:?} stale-engine={} vpn-conflict={} bundle-install={}",
                state.cli, state.version_stale, state.vpn_conflict, state.can_install_from_bundle,
            ),
        );
        *last = Some(state);
    }
}

#[tauri::command]
pub(crate) fn get_console_log(full: bool) -> String {
    let label = concat!("vdpi desktop console v", env!("CARGO_PKG_VERSION"));
    let body = if full {
        history().console_text()
    } else {
        history().console_tail_text()
    };
    format!(
        "{label} ({}/{})\n{body}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_export_only_include_reviewed_client_details() {
        record("info", "startup", "desktop application started");
        record("info", "operation", "StartingSession started");
        record("warn", "updater", "phase=Failed bytes=9876543 total=None");
        record("error", "operation", "private.example with credentials");
        record("warn", "updater", "phase=private.example bytes=0");
        record("debug", "metrics", "connections=24 dns=42");

        let mut status: DesktopStatusSnapshotDto = serde_json::from_value(serde_json::json!({
            "snapshotSeq": 1, "appVersion": "0.7.0", "platform": "windows",
            "serviceState": "running", "configuredEngine": "tun",
            "vpnConflict": "private-vpn-name", "wintun": {"required": true, "ready": true},
            "splitTunnelMode": "all", "splitTunnelCount": 3,
            "configPath": "private-path", "logsDir": "private-path", "traySupported": true,
            "cliVersionRelation": "up_to_date", "canInstallFromBundle": true,
            "liveVersionStale": false, "runningFromReadonlyDmg": false,
            "live": {
                "running": true, "engine": "tun", "addr": "192.0.2.1", "port": 1234,
                "physicalNic": "private-nic", "dohEnabled": true, "dnsDisplay": "private.example",
                "blockQuic": false, "activeConnections": 17, "totalConnections": 41,
                "learnedHosts": 2, "udpFlowsActive": 5, "quicBlocked": 0, "dnsQueries": 99,
                "bytesRx": 97436, "bytesTx": 73476, "rxRateBps": 44, "txRateBps": 21,
                "tlsHandshakes": 9, "autoHealEscalations": 2
            }
        }))
        .unwrap();
        observe(&status);
        let previous = safe_state(&status);
        status.live.as_mut().unwrap().bytes_rx += 1;
        assert_eq!(safe_state(&status), previous);

        for full in [false, true] {
            let text = get_console_log(full);
            assert!(text.contains("desktop application started"));
            assert!(text.contains("StartingSession started"));
            assert!(text.contains("phase=Failed"));
            assert!(text.contains("service=Running"));
            assert!(text.contains("vpn-conflict=true"));
            for excluded in [
                "9876543",
                "private.example",
                "private-path",
                "private-nic",
                "private-vpn-name",
                "credentials",
                "connections=",
                "97436B",
                "192.0.2.1",
            ] {
                assert!(!text.contains(excluded), "unexpected detail: {excluded}");
            }
        }
    }
}
