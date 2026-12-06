# Changelog

All notable changes to `vdpi` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.3] - 2026-12-07

- Windows Desktop Setup copies pinned wintun.dll next to the app so TUN Mode starts without a separate Wintun download.

## [0.7.2] - 2026-12-03

- Fixed switching to Packet Mode when the Windows background service uses an older engine build.
- Fixed Windows Packet Mode startup status and traffic counters.
- Allow WinDivert cleanup from vdpi Settings after leaving Packet Mode without removing another app's driver registration.
- Ask running vdpi processes to close before uninstalling and show when a Windows restart is required to finish cleanup.
- Added severity filters, search, and a live or paused indicator to the Desktop Console.

## [0.7.1] - 2026-12-02

- Added Windows Desktop Setup and kept the portable ZIP.
- Added verified Wintun downloads in Windows Desktop. Proxy Mode still works without Wintun.
- Added a local Console on Desktop, Android, and iOS for client events. Copied logs exclude traffic, destinations, and credentials.
- Fixed Windows LAN address detection when a tunnel owns the default route.
- Fixed Desktop Auto-Probe results that counted successful TLS replies as failures.
- Fixed the update action in Desktop Settings for packages that support in-app updates.
- Simplified the Packet Mode warning and added an option to remove vdpi's WinDivert files after switching modes on Windows.

## [0.7.0] - 2026-12-02

### Added
- Expanded the adaptive userspace TLS desync engine to 11 stages and added userspace UDP/QUIC low-TTL pre-burst across Windows, macOS, Linux, Android, and iOS.
- Added optional last-resort Packet Mode using on-demand SHA-256-verified WinDivert v2.2.2-A on Windows (never bundled in default releases, with automatic driver stop and unload on pause, stop, or switch to TUN) and NFQUEUE on Linux.
- Added fast 5-second Auto-Probe (`vdpi probe`) to detect and cache a working desync strategy for the current ISP.
- Added opt-in LAN and Console Share (`--lan-share`) restricted to local RFC1918 subnets.

### Changed
- Updated Desktop onboarding, README documentation, and engine switchers to explain TUN (default), Proxy, and Packet Mode along with Packet Mode anticheat and antivirus warnings.

## [0.6.6] - 2026-12-01

### Added
- Added SHA-256-verified in-app self-updater for Desktop (Windows, macOS, and Linux AppImage/deb/Flatpak) and Android (in-app APK download and install prompt).

### Fixed
- Fixed Android 13+ (API 33+) VPN startup failing on loopback route exclusion and improved interface error reporting.

### Changed
- Expanded default direct-bypass list for game launchers and backend services.
- Improved DNS failover reliability for filtered DoH presets and alternate UDP fallback ports.
- Added separate TCP and TLS timing details to Diagnostics checks.

## [0.6.5] - 2026-11-29

### Added
- Guided 4-step desktop onboarding and replayable tutorial (accessible anytime from Settings) with upfront English/Turkish language selection, visual TUN vs. Proxy overview, everyday control summary, and setup mode picker.
- Temporary "Run for now" desktop session mode (`--stop-file` and `--parent-pid` graceful shutdown watchers) so users can run TUN or Proxy for the current session without installing a permanent background service, stopping cleanly on close or manual stop.

### Changed
- Set TUN as the default desktop engine across first-run onboarding, Installation, and fresh desktop configuration fallbacks.
- Refined iOS navigation header symmetry and monochrome Liquid Glass controls.

## [0.6.4] - 2026-11-28

### Added
- Self-hosted Linux Flatpak single-file bundle (`vdpi-desktop-linux-x86_64.flatpak`) built in release CI under `desktop/flatpak/` with GNOME 48 WebKitGTK 4.1 runtime and bundled Ayatana tray libraries.

### Changed
- Adopted Apple HIG monochrome template menu bar icons on macOS so status icons automatically adapt to light and dark menu bars.
- Hardened Android release APK signing with explicit v1 + v2 + v3 schemes, disabled Google Play dependency metadata blocks, and enforced `usesCleartextTraffic="false"`.
- Restored clean repository root layout with packaging metadata scoped under platform directories.

## [0.6.3] - 2026-11-27

### Fixed
- **Windows TUN multicast self-loop, memory/handle leak, and Roblox Error Code 277**:
  - Dropped multicast (`224.0.0.0/4`, `ff00::/8`), link-local, Class E, `0.0.0.0/8`, and `vdpi0` `/30` non-DNS UDP packets at TUN ingress and bound `IP_MULTICAST_IF` / `IPV6_MULTICAST_IF` with multicast loopback disabled on Windows UDP sockets, eliminating the 55,000 pps self-loop that pegged UDP flows at 512, leaked RAM/handles, and disconnected games.
  - Added two-tier UDP NAT idle timeouts (`25s` unreplied / `120s` established) with `has_rx`-protected LRU eviction, raised desktop UDP flow capacity to `1024`, released the NAT read lock before `try_send_to`, deduplicated concurrent in-flight UDP binds, disabled false-positive Windows `SystemTime` NTP sleep-jump drains, and exempted RakNet offline handshakes and DTLS 1.3 ACKs from UDP/443 QUIC blocking.
- **Windows audio/PC stutter and DPC latency under TUN**:
  - Lowered `DESKTOP_MTU` / `VDPI_TUN_MTU` to `4096` (inside the Windows NT LFH `16368`-byte ceiling), reduced Wintun ring allocation to `4 MiB`, capped TX batches to `32` packets, added TCP socket/control buffer pooling (`SocketBufferPool`) and `256 KiB` desktop smoltcp buffers, fixed `TIME_WAIT` reaping without unsolicited `RST`, filtered IPv6 RFC 4941 temporary privacy addresses and NDIS route/unicast callbacks, cached `DnsFlushResolverCache` and split-tunnel process/table snapshots, and removed synchronous UI-thread Win32 roundtrips and `document.body` `MutationObserver` churn from the Desktop GUI.
- **Windows Proxy Mode and TUN <-> Proxy switching**:
  - Switched Windows service registration (`BINARY_PATH_NAME`) to config-driven `"vdpi.exe" --service` so `C:\ProgramData\vdpi\config.toml` is the single source of truth instead of legacy baked `--tun` flags overriding Proxy mode.
  - Synthesized valid `0x46` `DefaultConnectionSettings` / `SavedLegacySettings` blobs when missing or malformed, cleared the WPAD `0x08` bit while `vdpi` PAC is active (restoring original auto-detect state on stop), added Session-0 -> Session-1 interactive WinINET notification (`--internal-wininet-notify`) plus Desktop GUI session refresh, started the HTTP/PAC listener before activating system proxy, raised `MAX_CLIENT_SESSIONS` from `256` to `2048` with clean `503` overload responses, switched `/vdpi.pac` to `Cache-Control: no-cache, max-age=0, private` with per-session `?v=<nonce>` cache-busting, and registered `SERVICE_ACCEPT_PRESHUTDOWN` with unloaded-hive backup preservation.
- **Windows IPv6 DNS leak (`DNS-Client 8048`), Radmin VPN, adaptive cache poisoning, and service logs**:
  - Installed a managed Windows NRPT DNS policy rule while TUN is active (cleaned up on every stop, crash recovery, and `reset-network`), kept IPv4 DoH and non-port-53 UDP servers ahead of IPv6, suppressed `HTTPS`/`SVCB`/`ANY` leaks in IPv4-only mode, and restored DoH failover on `SERVFAIL`/`REFUSED`.
  - Classified Radmin VPN and Hamachi as LAN-overlay adapters so they are never ranked as physical NICs or false-yielded, prevented `FineFragment` and alternate-IP failovers from poisoning `global_isp_stage` (bumping adaptive cache schema to `v2` so stale `v0.6.2` caches auto-reset), added Microsoft OS update/telemetry domains to default bypasses while removing ISP-blocked Proton/consumer-VPN web domains, and enabled non-blocking rotating service logs in `C:\Program Files\vdpi\logs\vdpi.log`.
- **Desktop GUI, CLI, macOS, and Linux reliability**:
  - Fixed Desktop UI `activeEngine` precedence, mismatched-engine revert clicks, `ReadinessWait::LiveEngine` verification, portable `Proxy -> TUN` Wintun fallback, yielded-to-VPN pause button, Installation retry routing, DNS/Split Tunnel/Settings/Diagnostics state races, and `DiagnosticsView` / `SettingsView` layout alignment.
  - Fixed macOS offline TUN teardown ordering and non-root proxy reset, Linux manual-proxy preservation and IPv6 routing guards, SOCKS5 `UDP ASSOCIATE` bind ordering, foreground running-service conflict guards, and updater Defender rename retries with direct `.no_proxy()` fallback.

## [0.6.2] - 2026-11-27

### Added
- **One-click "Reset Network to Defaults" recovery across CLI, TUI, and Desktop GUI (Windows, macOS, Linux)**:
  - **CLI**: `vdpi reset-network` (alias `vdpi fix-network`) with `--json` and `--no-elevate` flags stops `vdpi` and unconditionally resets OS proxy/PAC, `DefaultConnectionSettings`, 64-bit & 32-bit WinHTTP, proxy environment variables, orphan TUN adapters & routes, stuck DNS overrides, and OS DNS caches.
  - **Control Center TUI**: press `n` -> `y` / `e` for instant 2-keypress network recovery from any state (installed, paused, or not installed) while preserving your `vdpi` config.
  - **Desktop GUI**: available in Settings, Diagnostics, and the Installation tab (including the antivirus-quarantine banner) - runs directly from the self-elevated `vdpi-desktop` binary so it still recovers your system even if Windows Defender deleted or quarantined `vdpi.exe` and `wintun.dll`.
- **Proxy mode clarity for desktop games**: added a clear Overview hint explaining that Proxy mode covers browsers while native desktop games like Roblox and Discord voice require TUN mode.

### Fixed
- **Valorant `VAL 29`, third-party VPN failures (including ExpressVPN), and stuck Windows networking after crash or Windows Defender removal**:
  - Synchronized Windows `Connections\DefaultConnectionSettings` and `SavedLegacySettings` binary blobs alongside flat `AutoConfigURL`/`ProxyEnable` writes and cleared stale `ProxyServer`/`ProxyOverride`/`ALL_PROXY`/`NO_PROXY` entries so stopped or removed `vdpi` never triggers WinHTTP error `12167` (`ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT`).
  - Added Riot/Valorant (`*.riotgames.net`, `*.valorant.com`, `*.rdatasrv.net`, `*.leagueoflegends.com`, plus `riotclientcrashhandler` & `vgm` companions) and major third-party VPN control-plane APIs (`*.expressvpn.com`, `*.expressapisv2.net`, `*.xvnet.net`, `*.mullvad.net`, `*.protonvpn.com`, `*.nordvpn.com`, `*.surfshark.com`, `*.cloudflareclient.com`, `*.tailscale.com`, and more) to built-in bypasses and `/vdpi.pac` `DIRECT` rules, and switched `/vdpi.pac` to `Cache-Control: no-store, max-age=0`.
  - Replaced locale-dependent `netsh.exe winhttp` parsing (which broke on Turkish Windows) with native `winhttp.dll` calls plus 32-bit `WOW6432Node` WinHTTP cleanup, and cleared proxy settings on Windows shutdown/reboot.
  - Hardened Windows TUN teardown and orphan recovery (`DeleteIpForwardEntry2`, `SetInterfaceDnsSettings(empty)`, residual `Tcpip{,6}\Parameters\Interfaces` key cleanup, `WintunDeleteDriver`, unconditional DNS cache flush) and added macOS/Linux stateless TUN/DNS recovery.
- **Reduced Windows Defender false-positive triggers**:
  - Replaced all production `reg.exe`, `netsh.exe`, `cmd.exe`, `ping.exe`, and `taskkill.exe` shell-outs with native Win32 APIs (`Advapi32`, `WinHTTP`, `MoveFileExW`, `TerminateProcess`), removed browser `OpenProcess` scanning, added an embedded Windows `RT_MANIFEST`, and switched updater elevation working directory to `System32`.
- **Clearer Releases & README download guide**: updated `.github/workflows/release.yml`, `README.md`, and `README.tr.md` with a clear Desktop App (GUI) vs Terminal TUI/CLI vs Mobile download table and `CHANGELOG.md`-sourced release notes.

## [0.6.1] - 2026-11-27

### Added
- **Dedicated `Installation` (`Kurulum`) tab & automatic launch update check in Desktop GUI**:
  - Bottom-docked `Installation` tab right above the sidebar engine status pill with a right-aligned update indicator icon whenever a newer release or bundled engine upgrade is available.
  - Non-blocking automatic update check on GUI launch with a clean, dismissible in-app GUI update prompt (no OS messageboxes).
  - Full installation lifecycle management from the GUI: first-time Proxy vs TUN mode setup, 1-click Proxy/TUN mode switching, in-place bundled engine upgrade with strict semver downgrade protection, Repair / Reinstall, and Uninstall.
- **Native OS Split Tunnel app icons**:
  - Extracts and caches native application icons (`.exe` / `.app` / `.desktop`) for installed apps in Split Tunneling with clean monogram fallback.
- **Full Turkish (`Türkçe`) and English language support across every platform**:
  - **Desktop GUI & System Tray / Menu Bar**: added `System / English / Türkçe` language preference in Settings (`gui-prefs.json`), auto-detecting OS locale and updating all views, dialogs, toasts, and native system tray / menu bar labels live without restarting.
  - **Core Control Center TUI, Live Dashboard & Split Tunnel TUI**: added `language = "auto" | "en" | "tr"` in `config.toml`, `VDPI_LANG` / OS locale auto-detection, and instant `g` hotkey language toggle in the Control Center TUI.
  - **Android app**: added `values-tr/strings.xml`, Android 13+ per-app `locales_config.xml`, in-app `System / English / Türkçe` selector in Settings, and localized Compose UI, notifications, Quick Settings tile, and home screen widget.
  - **iOS / iPadOS app**: added `CFBundleLocalizations` (`en`, `tr`), `AppLanguage` persistence, in-app `System / English / Türkçe` picker in Settings, and localized SwiftUI views, sheets, diagnostics, and App Intents.
  - **Documentation**: added full Turkish `README.tr.md`, language switchers, and Desktop GUI screenshots/install guides in `README.md`.

### Changed
- Hardened Windows, macOS, and Linux service installation and upgrades (fail-closed Windows System `Path` updates, Defender rename retries, non-fatal Proxy-mode `wintun.dll` handling, macOS `osascript` invoking-user resolution, atomic Linux systemd unit writes with real `systemctl` error propagation, and single-flight GUI operation locking).
- Shipped Windows Desktop GUI exclusively as a clean portable archive (`vdpi-desktop-windows-x86_64-portable.zip`) with `vdpi-desktop.exe`, `vdpi.exe`, and SHA-256-verified `wintun.dll` (removed Windows setup `.exe` installer).
- Redesigned GitHub Release notes layout into clean `### Changes` bullets and grouped `### Downloads` links (Desktop App GUI, CLI, Mobile, and `SHA256SUMS.txt`).

## [0.6.0] - 2026-11-27

### Added
- **Native cross-platform Desktop GUI (`vdpi Desktop`) for Windows, macOS, and Linux**:
  - Built with Tauri v2 + React 19 with a clean Light/Dark/System aesthetic (no neon glows or clutter), Overview live status & throughput chart, visual Split Tunneling with search, one-click app/game presets, companion process inspection, and custom app picker, DNS & Rules editor with custom DoH token redaction, built-in read-only Diagnostics with redacted report copy, and Settings.
  - Optional system tray / menu bar behavior (`Keep in system tray when closed`, `Minimize to tray`, `Start minimized to tray`, and `Show taskbar/Dock icon when minimized`) — stays out of the tray/taskbar completely when disabled.
  - Bundled `vdpi` CLI sidecar with OS-native privilege prompts (`ShellExecuteExW` UAC on Windows, `osascript` on macOS, `pkexec` with AppImage FUSE staging on Linux) and argv-free owner-only atomic config handoff (`vdpi config apply-file`).
  - Added Desktop release artifacts for Windows (NSIS installer & portable zip with loose WHQL-signed `wintun.dll`), macOS universal `.dmg` (`arm64` + `x86_64`), and Linux `.deb` + `.AppImage`.

### Changed
- **Hardened core engine, service control, split tunneling, and mobile apps**:
  - Added wildcard (`*.example.org`, `.example.org`) and anchored plain-domain translation for `include_domains` while preserving raw regex compatibility.
  - Hardened service installation, config persistence, DNS/DoH redaction, Windows `ProgramData` ACLs & symlink/reparse checks, macOS LaunchDaemon/pf & Linux systemd/ostree/Wayland compatibility, and Android/iOS TUN parity.
  - Guarded Windows console pause prompts so hidden elevated sidecar runs never stall waiting for input.

## [0.5.8] - 2026-11-27

### Added
- **Fail-open PAC system proxy on Windows & macOS**:
  - Served a local PAC script at `GET /vdpi.pac` returning `PROXY 127.0.0.1:<port>; DIRECT` and configured OS proxy integration via Windows `AutoConfigURL` and macOS `AutoProxyURL` so terminating, crashing, or quarantining `vdpi` automatically falls back to `DIRECT` and can never leave a user's internet broken.
- **Windows PE `VS_VERSION_INFO` metadata & loose `wintun.dll` packaging**:
  - Embedded Windows PE `VS_VERSION_INFO` metadata (`ProductName`, `CompanyName`, `FileDescription`, `ProductVersion`) directly into `vdpi.exe`.
  - Packaged the unmodified WHQL-signed `wintun.dll` and `WINTUN-LICENSE.txt` as loose sidecar files inside `vdpi-windows-x86_64.zip` instead of embedding a binary blob inside `vdpi.exe`, minimizing antivirus false positives.

## [0.5.7] - 2026-11-27

### Added
- **Standalone Windows `vdpi.exe` with embedded WHQL-signed Wintun**:
  - Release CI now downloads and verifies Wintun `0.14.1` (archive SHA-256, DLL SHA-256, and `WireGuard LLC` Authenticode signature) prior to compilation and embeds it directly inside `vdpi.exe` via `VDPI_EMBED_WINTUN_DLL`, shipping a single standalone `vdpi.exe` inside `vdpi-windows-x86_64.zip` with no loose `wintun.dll` sidecar.
- **Interactive TUI `[7] Custom DNS` IP & DoH picker**:
  - Added `[7] Custom DNS` input in the Control Center DNS server selector and unified CLI (`vdpi dns`) + TUI validation via `vdpi_core::dns::validate_custom_dns_input`, accepting preset names as well as any valid IPv4, IPv6, or `https://` DoH URL.
  - Added compact formatting and truncation for long custom DoH URLs in the live TUI dashboard so panel borders stay intact down to `46x18`.

### Fixed
- **Gigabit TUN + zero-audio-stutter overhaul**:
  - Capped foreground Tokio runtime worker threads (`2..=4`) so high-throughput desktop TUN traffic never preempts real-time audio engines such as VoiceMeeter.
  - Updated Windows missing-`wintun.dll` hints to note embedded Wintun in official release builds.

## [0.5.6] - 2026-11-26

### Added
- **Interactive TUI screens for Software Update and Network Diagnostics**:
  - Added full `ratatui` TUI views for **Software Update** (live GitHub release check spinner, word-wrapped release notes, one-key update) and **Network Diagnostics** (live per-check progress and latency).

### Changed
- **Persistent Control Center workflow**:
  - Control Center now stays open with live status notices after Update, Diagnostics, Install, and Uninstall instead of abruptly closing the terminal.
- **Seamless automatic elevation & clean approval prompt**:
  - Added automatic `sudo` (macOS/Linux) and UAC (Windows) elevation across Update, LaunchDaemon/systemd upgrade, Split Tunneling save, `vdpi config`, and foreground TUN start, eliminating raw permission and LaunchDaemon errors.
  - Added a clean rounded-card administrator approval prompt for `sudo` with proper alignment and clean screen transitions.

## [0.5.5] - 2026-11-26

### Added
- **Live dashboard attach for running background service**:
  - Added Control Center `[1] Open live dashboard` (hotkey `l`) to attach in real time to the running background TUN or Proxy service without restarting it.
  - Added `vdpi dashboard` (alias `dash`) CLI command for direct live dashboard attach.
  - Displays live RX/TX throughput sparkline, active/total connections, DoH queries, TLS/auto-heal telemetry, ISP stage, process RSS, inline diagnostics (`d`), and automatic reconnect on service restart.
- **Desktop Per-App Split Tunneling**:
  - Added cross-platform per-app split tunneling across Windows (`GetExtendedTcpTable`/`GetExtendedUdpTable`), macOS (`lsof` + `.app` bundle discovery), and Linux (pure `/proc` + `.desktop` discovery) in both TUN and Proxy modes.
  - Added interactive TUI Split-Tunneling App Picker (`s` in Control Center or `vdpi split` / `vdpi apps`) with live instant fuzzy search (`/`), All / Include / Exclude mode switcher (`Tab`), running-app indicators, and custom executable entry (`a`).
  - Added persistent `split_tunnel_mode` and `split_tunnel_apps` in `config.toml`, CLI flags (`--split-mode`, `--split-app`), and `vdpi split` subcommands.

## [0.5.4] - 2026-11-25

### Added
- **Desktop TUI DNS server picker & `vdpi dns` CLI command (`core/src/launcher.rs`, `core/src/launcher/tui.rs`, `core/src/service.rs`, `core/src/config.rs`, `core/src/main.rs`)**:
  - Added an inline DNS server selector in the interactive Control Center TUI (`Choose DNS server` menu entry and `d` hotkey) with built-in DoH presets: Cloudflare (`1.1.1.1`), Google (`8.8.8.8`), AdGuard (`94.140.14.14`), AdGuard Unfiltered (`94.140.14.140`), Quad9 (`9.9.9.9`), and Cloudflare Family (`1.1.1.3`), plus `[Active]` indicator and fallback non-TUI console selection.
  - Added `vdpi dns [SERVER]` CLI command and `set_service_dns` persistence/restart support across Windows, macOS, and Linux (auto-elevates cleanly when updating an installed system service and restarts the running service immediately).

## [0.5.3] - 2026-11-25

### Fixed
- **iOS / TUN TCP netstack `SynReceived` + `RST` -> `Listen` deadlock & session starvation (`core/tun/src/netstack.rs`, `core/tun/src/config.rs`)**:
  - Tracked `saw_non_listen` so `smoltcp` 0.14 sockets reverted from `SynReceived` back to `Listen` on client `RST` are aborted immediately instead of poisoning `listening_dsts` for 30s and wedging subsequent SYNs.
  - Replaced the single `pending_frame` halt with a bounded `deferred_syns` queue + 3s orphan `Listen` reaper so `tcp_in_rx` never stops draining ACKs, FINs, RSTs, or other destinations.
  - Counted only active non-closing sockets (`Listen`, `SynReceived`, `Established`) against `max_tcp_sessions`, added fast `TimeWait` (2s) & closing-state (5s) reapers with oldest-reclaimable eviction at `2 * max_tcp_sessions`, emitted RFC-valid IPv4/IPv6 TCP `RST+ACK` on hard capacity overflow, removed the `VirtualDevice::receive()` ACK gate, and doubled `LOW_MEMORY` `max_tcp_sessions` from `64` -> `128` (48 UDP flows, safely under iOS 256 `RLIMIT_NOFILE`).
- **iOS `utun` direct-FD congestion & proc-UUID TX framing (`core/tun/src/fd.rs`)**:
  - Matched TX `writev` prefix length (`4B` or `20B`) to `UTUN_FLAGS_ENABLE_PROC_UUID`, added bounded `ENOSPC`/`ENOBUFS` backoff retries instead of silent drops/mbuf leaks on XNU Skywalk `utun`, added transient `ENOBUFS` read recovery, and added cooperative yields on full I/O batches.
- **TUN pipeline L3 demux isolation (`core/tun/src/pipeline.rs`)**:
  - Switched `tun_to_stack` TCP forwarding to non-blocking `try_send`, moved UDP Cone-NAT slow paths off the demux loop onto bounded spawned tasks, bounded UDP/53 DNS queries to 5s, bypassed `tcp_slots` for TCP/53 DNS fallback, and bounded normal `tcp_slots` acquisition to 250ms.
- **TLS 1.3 HRR, 0-RTT, Akamai `MSG_OOB`, idle keep-alives & DoH hardening (`core/engine/src/desync.rs`, `core/engine/src/dns.rs`)**:
  - Reordered `ALL_STAGES` so clean non-OOB strategies (`Primary`, `FineFragment`, `DeepRecordStorm`, `SlowSniSlice`) precede `OobSniDesync`/`MultiRecordOob` (eliminating Akamai 2s `MSG_OOB` blackholes on `tr.rbxcdn.com`/`fts.rbxcdn.com`), normalized promotion votes by parent domain, and added sibling-CDN `*.<parent>` cache hint sharing.
  - Detected TLS 1.3 `HelloRetryRequest` and applied desync to ClientHello #2; avoided deadlocking on split/incomplete coalesced 0-RTT records; added idle-aware bidirectional relay timeout (`120s` mobile / `300s` desktop).
  - Treated sinkholed DoH responses (`0.0.0.0`/`127.0.0.1`) as DNS protocol errors instead of transport outages, required 3 consecutive full-ring DoH failures for a short 5s backoff (never 30s on one ad domain), and added HTTP/2 + TCP keepalives with `reqwest::Client` pool reset on route change.
- **iOS Sideloadly live-reload, kqueue ordering, Personal Hotspot IPv6 & MTU migration (`ios/`)**:
  - Passed settings JSON in `ProviderMessage.reloadEngineWithSettings` so live setting changes apply cleanly even without App Group sharing (fixing the infinite Reconnect banner loop).
  - Stopped previous native tunnel before registering the new `utun` fd or loading `adaptive-cache.json`, required 2 consecutive unhealthy telemetry samples before locking UI into `.error`, fixed Personal Hotspot Wi-Fi (`isExpensive == true`) IPv6 interface selection, excluded volatile IPv6 privacy addresses from path signatures, and migrated legacy `mtu = 1400` saved settings to `4064`.

## [0.5.2] - 2026-11-25

### Fixed

- macOS TUN `ERR_NAME_NOT_RESOLVED`: replaced `networksetup -setdnsservers` (which scoped `198.18.0.2` onto physical `en0` and broke `mDNSResponder`) with native `SCDynamicStore` session keys bound to `utunN` (`State:/Network/Service/com.vdpi.tun/*`, automatically cleaned by `configd` on exit or crash), added explicit `-ifscope` default routes plus 8 non-zero-anchor split routes (`1.0.0.0/8`..`128.0.0.0/1`) so `IP_BOUND_IF` never hits `ENETUNREACH`, fixed `/sbin/route add` exit-0 `"File exists"` handling and `link#` gateway rejection, wired `route_rx` into macOS TUN pipeline, and added automatic startup cleanup for any stale v0.5.x `198.18.0.2` Wi-Fi DNS entry.
- Desktop TUN Gigabit throughput & low latency across Windows, macOS, and Linux: replaced `netstack-smoltcp` with an in-tree `smoltcp` 0.14 TCP runner (`ack_delay = None`, `nagle = false`, `Checksum::Tx`, poll-to-quiescence, zero silent TCP drops), raised desktop TUN MTU to `16384` (with `9000`/`1500` fallback on macOS and RFC 9715 1232-byte DNS cap), upgraded desktop TCP buffers to `512 KiB` (activating RFC 7323 window scaling), raised Wintun rings to 16 MiB/direction with batched RX/TX and 1ms Windows timer resolution, raised desktop relay buffers to `128 KiB`, and bumped Linux TUN `txqueuelen` to `4096`.
- Windows service TUN mode now passes `route_rx` into the TUN pipeline so uplink switches immediately drain and rebind UDP Cone-NAT flows, and statically links the MSVC CRT (`+crt-static`) in release builds so `vdpi.exe` runs with zero `VCRUNTIME140.dll` dependency on clean Windows machines and WinGet validation VMs.
- Linux TUN & `systemd` reliability: guarded `--internal-linux-tun-cleanup` (`ExecStopPost`) with non-blocking `flock` on `/run/vdpi/tun.lock`, fixed non-stub `/run/systemd/resolve/resolv.conf` detection and `nmcli general reload`, removed `CapabilityBoundingSet=CAP_NET_ADMIN` from the root `systemd` unit, ordered `After=systemd-resolved.service NetworkManager.service`, and added fast-fail detection for non-root Linux TUN errors.
- Bound DoH & UDP DNS hardening: skipped HTTP/2-only Quad9 endpoints in HTTP/1.1 bound DoH, added `Content-Length` fast-return and chunked decoding, appended RFC 2308 Authority SOA records on negative/NODATA replies, widened raw UDP DNS buffers to 4096 bytes with stray-packet skipping, expanded raw UDP failover across all configured servers, capped DoH failover concurrency to 2 (preventing iOS 256-FD `EMFILE`), added IPv6 DoH fallbacks, and guaranteed `DirectPassthrough` + coalesced TLS 1.3 0-RTT auto-heal.
- iOS `NEPacketTunnelProvider` overhaul: added direct `dup(utun_fd)` -> Rust `AsyncFd` I/O (with Apple `target_vendor` PI & iOS 26 20-byte proc-UUID framing) plus a dedicated-thread batched `packetFlow` fallback (`4064` MTU), fixed false IPv6 detection on IPv4-only Wi-Fi (`pdp_ip*`/`ipsec*`) and `fc00::/7` IPv6 DNS self-exclusion, added `excludeLocalNetworks = true` / `excludeAPNs` / `excludeCellularServices` / CGNAT `100.64.0.0/10` (fixing LAN & XMEye/home cameras), enabled `LOW_MEMORY` QUIC ICMP Port Unreachable + 32 KiB/64-session Jetsam-safe limits, fixed `netstack` 256-SYN Jetsam bomb / infinite `FIN_WAIT_2` permit leak / parallel-SYN cross-wiring, added Sideloadly-proof `providerConfiguration` + `options` config delivery & wildcard App Group filtering, wired `defaultPath` KVO + `notifyRouteChange` (without wiping `adaptive-cache.json`), and surfaced startup/disconnect errors via `fetchLastDisconnectError`.

### Docs

- Documented Proxy (default) vs TUN engine modes and switching workflows in `README.md`, and fixed relative links for crates.io rendering.

## [0.5.1] - 2026-11-25

### Fixed

- macOS and Linux interactive `sudo` elevation prompt when switching between Proxy and TUN mode, installing/pausing/resuming/uninstalling a root TUN service, or starting foreground TUN from the Control Center TUI (matching Windows UAC elevation).
- Windows foreground TUN start from Control Center now prompts for UAC elevation when not running as Administrator.
- macOS `LaunchDaemon` engine switch and resume no longer `kickstart -k` immediately after `bootstrap` (`RunAtLoad=true`), always updates `/usr/local/bin/vdpi` to the current binary, and waits up to 2.5s for TUN `/vdpi-health` readiness.
- `load_configured_engine()` now prefers system `config.toml` when a TUN system daemon or Windows service is installed so paused TUN services display the correct engine mode in Control Center and `vdpi status`.

## [0.5.0] - 2026-11-25

### Added

- Desktop Transparent TUN Mode across Windows (Wintun), macOS (`utun`), and Linux (`/dev/net/tun`) for system-wide DPI bypass without per-app proxy configuration.
- `VpnGuard` desktop VPN coexistence with 0ms yield when a third-party VPN connects and 3s automatic recovery after the VPN disconnects.
- Persistent `config.toml` configuration along with `vdpi engine` and `vdpi config` CLI subcommands.
- Control Center v2 and Foreground Dashboard v2 with engine mode switching, live TUN/Proxy status telemetry, and updated diagnostics.
- Pinned Wintun `0.14.1` packaging in `vdpi-windows-x86_64.zip` (`wintun.dll` and `WINTUN-LICENSE.txt` beside `vdpi.exe`) verified by archive SHA-256, DLL SHA-256, and `WireGuard LLC` Authenticode signature in CI.
- Automated `cargo tree` mobile and cross-OS crate isolation gate in release CI verifying `vdpi-android` and `vdpi-ios` never pull `vdpi`, `ratatui`, `crossterm`, `clap`, or `windows-sys`.

### Changed

- Preserved Desktop Proxy Mode continuity with zero-disruption `vdpi update` in-place upgrades.
- Split the workspace into acyclic `vdpi-core` and `vdpi-tun` crates shared across desktop, Android, and iOS.
- Streamlined `README.md` and reorganized platform and architecture guides into `docs/`.

### Fixed

- Added zero-lag UDP fast-path with Windows `SIO_UDP_CONNRESET` handling and clean ICMP-backed QUIC fallback.
- Improved `isp_stage` promotion hygiene so isolated host anomalies no longer over-promote global ISP desync stages.

## [0.4.2] - 2026-11-24

### Added

- Interactive `ratatui` Control Center showing live Service state and Anti-DPI engine telemetry (desync mode, DoH, QUIC blocking, active connections, cached hosts) with `r` live refresh.
- Temporary background service pause and resume (`vdpi pause` / `vdpi stop`, `vdpi resume`, and 1-press toggle inside the TUI) without uninstalling files or service registration.
- Interactive `Uninstall vdpi` with inline confirmation and `Run diagnostics` directly from the Control Center TUI.

### Changed

- Enriched local `/vdpi-health` telemetry JSON with live Anti-DPI engine metrics and upgraded `vdpi status` output.

## [0.4.1] - 2026-11-24

### Added

- Dynamic iOS App Group and PacketTunnel extension bundle ID auto-detection (`embedded.mobileprovision` + `PlugIns/*.appex/Info.plist`) so paid Apple Developer / Sideloadly / Feather re-signing connects without manual Swift edits.
- One-line SHA-256-verified desktop install scripts (`install.sh` for macOS/Linux and `install.ps1` for Windows) hosted on GitHub Pages alongside direct Scoop (`vdpi.json`) and AltStore/SideStore/Feather (`apps.json`) feeds.

### Changed

- Android release APKs are now signed with the persistent repository release keystore (`VDPI_KEYSTORE_BASE64`) for seamless in-place upgrades via GitHub Releases and Obtainium.

## [0.4.0] - 2026-11-24

### Added

- `ratatui` console launcher and live foreground dashboard with 60s throughput sparkline, scrollable event log, diagnostics overlay, and version-aware 1-press updater.
- `vdpi update` SHA-256-verified self-updater on desktop and quiet GitHub Releases update checker on Android and iOS.
- Persistent adaptive DPI stage cache across Windows, macOS, Linux, Android, and iOS.
- Android and iOS UI additions: Activity-Monitor throughput sparkline, numeric ticker transitions, dark-mode specular card hairlines, settings JSON backup/restore, and 1-tap shareable diagnostics reports.
- Android minimal Home Screen toggle widget and iOS Siri Shortcuts / Automations via `AppIntents`.

### Changed

- Reorganized monorepo into colocated `core/`, `android/`, and `ios/` directories.

## [0.3.4] - 2026-11-23

### Added

- Apple Liquid Glass navigation bar, adaptive landscape layouts, and GitHub attribution across Android and iOS.

### Fixed

- Qualified `Network.NWPath` in iOS `PacketTunnelProvider` to resolve `NetworkExtension` type ambiguity.
- Restored desktop `launcher.rs` after CRLF normalization truncation.
- Resolved mobile UI and runtime QA issues.

## [0.3.3] - 2026-11-23

### Changed

- Apple HIG mobile UI overhaul with Split-Packet DPI app icon and WCAG AA contrast improvements across Android and iOS.

## [0.3.2] - 2026-11-23

### Added

- Mobile Liquid Glass UI redesign, cross-tab "Settings Changed" reconnect prompt, and top-pinned Android VPN status notification.
- Unsigned `vdpi-ios-unsigned.ipa` release packaging with ad-hoc `arm64` entitlements via `ldid-procursus`.

### Fixed

- Configured `CODE_SIGN_ENTITLEMENTS` in iOS `project.yml` so XcodeGen preserves `.entitlements` files.
- Fixed release workflow entitlement verification and restricted automatic release runs to version tags and manual dispatch.

[Unreleased]: https://github.com/Vuln-Inc/vdpi/compare/v0.7.3...HEAD
[0.7.3]: https://github.com/Vuln-Inc/vdpi/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/Vuln-Inc/vdpi/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/Vuln-Inc/vdpi/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/Vuln-Inc/vdpi/compare/v0.6.6...v0.7.0
[0.6.6]: https://github.com/Vuln-Inc/vdpi/compare/v0.6.5...v0.6.6
[0.6.5]: https://github.com/Vuln-Inc/vdpi/compare/v0.6.4...v0.6.5
[0.6.4]: https://github.com/Vuln-Inc/vdpi/compare/v0.6.3...v0.6.4
[0.6.3]: https://github.com/Vuln-Inc/vdpi/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/Vuln-Inc/vdpi/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/Vuln-Inc/vdpi/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.8...v0.6.0
[0.5.8]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.7...v0.5.8
[0.5.7]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.6...v0.5.7
[0.5.6]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.5...v0.5.6
[0.5.5]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/Vuln-Inc/vdpi/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Vuln-Inc/vdpi/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/Vuln-Inc/vdpi/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/Vuln-Inc/vdpi/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Vuln-Inc/vdpi/compare/v0.3.4...v0.4.0
[0.3.4]: https://github.com/Vuln-Inc/vdpi/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Vuln-Inc/vdpi/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Vuln-Inc/vdpi/compare/v0.3.1...v0.3.2
