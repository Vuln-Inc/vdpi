<div align="center">

**English** | [Türkçe](./README.tr.md)

# <sup><img src="./desktop/src-tauri/icons/128x128.png" width="26" height="26" align="middle" alt=""></sup> vdpi

Open blocked websites and online games on your own device.  
vdpi runs 100% locally on desktop and mobile with no external relays or remote servers. Your traffic goes straight to the internet.

[![Release](https://img.shields.io/badge/Release-v0.7.1-38bdf8?style=for-the-badge&logo=github)](https://github.com/Vuln-Inc/vdpi/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=for-the-badge)](./LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android%20%7C%20iOS-818cf8?style=for-the-badge)](#install)

[Install](#install) | [How It Works](#how-it-works) | [Commands](#commands) | [Docs](#documentation) | [Releases](https://github.com/Vuln-Inc/vdpi/releases/latest) | [Security](./SECURITY.md)

</div>

## Screenshots

Screenshots from earlier versions.

<p align="center">
  <img src="docs/screenshots/desktop-gui-overview.png" alt="vdpi Desktop app showing connection status, Proxy and TUN switch, and live speed graph" width="49%">
  <img src="docs/screenshots/desktop-gui-split.png" alt="vdpi Desktop app picker for routing specific apps" width="49%">
</p>

<p align="center">
  <img src="docs/screenshots/hero-showcase.png" alt="vdpi Desktop, terminal interface, and mobile app" width="100%">
</p>

<p align="center">
  <img src="docs/screenshots/tui-showcase.png" alt="vdpi diagnostics and DNS selector in the terminal" width="49%">
  <img src="docs/screenshots/mobile-showcase.png" alt="vdpi mobile Settings, Tunnel, and Diagnostics screens" width="49%">
</p>

---

## Why Sites Get Blocked and What vdpi Changes

Many internet providers read the site name in your first packet and drop the connection. That filter is called DPI.

A regular VPN works around this by routing everything through a remote server. That extra hop adds lag and usually requires a paid account.

vdpi runs 100% locally on your own device with zero external relays. It uses an 11-stage adaptive userspace desync engine and UDP/QUIC low-TTL pre-burst across all 5 platforms (Windows, macOS, Linux, Android, and iOS) so the provider filter stops matching your connection. It also encrypts your DNS lookups so your provider can't redirect site addresses. Because your traffic still goes straight to the website, your speed stays normal.

### Everyday Uses

- Run fast 5-second Auto-Probe (`vdpi probe`) to test your provider and save a working desync strategy automatically.
- Pick which apps go through vdpi. For example, select Discord and Roblox so those apps open while your browser uses your normal connection for banking or local sites.
- Share protection with game consoles or smart TVs on your home network using opt-in LAN and Console Share (`--lan-share`). It accepts connections only from local RFC1918 subnets.
- View client events in Console on Desktop, Android, or iOS. Logs stay on the device until you copy them.
- Keep your regular VPN installed. When Mullvad or ProtonVPN connects, vdpi pauses automatically so the two tools do not fight over your network routes, then resumes when you disconnect.
- Use TUN for games that ignore proxy settings. On Windows, TUN uses signed Wintun instead of WinDivert. Anticheat compatibility varies by game.
- Switch between English and Turkish. vdpi starts in your system language and lets you change it in Settings.

---

## Install

Install the Desktop App if you use a normal computer. It bundles the window and the background engine together so you only download one package.

You can also browse all downloads at [vuln-inc.github.io/vdpi](https://vuln-inc.github.io/vdpi/).

### Desktop App

#### Windows (Windows 10 and 11)

Run [vdpi Desktop Setup](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-windows-x86_64-setup.exe), then open **vdpi Desktop** from Start. Setup installs the app and CLI only. It requires WebView2.

For full-PC protection, open **Installation** and select **Download verified Wintun**. Proxy Mode does not require Wintun.

For a portable copy, extract [vdpi-desktop-windows-x86_64-portable.zip](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-windows-x86_64-portable.zip) and open `vdpi-desktop.exe`.

Other install options in PowerShell:

```powershell
# Installer script (verifies the file hash and adds a Start Menu shortcut)
irm https://vuln-inc.github.io/vdpi/install-desktop.ps1 | iex

# Scoop
scoop install https://vuln-inc.github.io/vdpi/vdpi-desktop.json

# WinGet (pending review)
winget install Vuln-Inc.vdpi.Desktop
```

#### macOS (Apple Silicon and Intel)

Run this command in Terminal to install into Applications:

```bash
curl -fsSL https://vuln-inc.github.io/vdpi/install-desktop.sh | sh
```

To install manually, download [vdpi-desktop-macos-universal.dmg](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-macos-universal.dmg) and drag vdpi Desktop into Applications.

#### Linux

Run the install script to install .deb on Debian or Ubuntu, or AppImage on other distributions:

```bash
curl -fsSL https://vuln-inc.github.io/vdpi/install-desktop.sh | sh
```

To install the Flatpak bundle directly without Flathub, run:

```bash
curl -fsSLO https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-linux-x86_64.flatpak && flatpak install --user -y vdpi-desktop-linux-x86_64.flatpak
```

Direct Linux files:

- Debian or Ubuntu: [vdpi-desktop-linux-x86_64.deb](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-linux-x86_64.deb)
- AppImage: [vdpi-desktop-linux-x86_64.AppImage](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-linux-x86_64.AppImage)
- Flatpak bundle: [vdpi-desktop-linux-x86_64.flatpak](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-linux-x86_64.flatpak)

### Mobile

Android (8.0 and newer):

1. Download [vdpi-android-universal.apk](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-android-universal.apk) and install it.
2. Open vdpi and tap Connect.
3. To get automatic updates, add `https://github.com/Vuln-Inc/vdpi` in [Obtainium](https://github.com/ImranR98/Obtainium).

iOS and iPadOS (16 and newer):

- Add `https://vuln-inc.github.io/vdpi/apps.json` in AltStore or SideStore.
- Or download [vdpi-ios-unsigned.ipa](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-ios-unsigned.ipa) for TrollStore or a paid signing certificate.

Apple blocks free Apple IDs from signing local VPN extensions. Because of that restriction, iOS requires TrollStore or a paid Apple Developer certificate.

### Terminal Only

Use this version if you prefer running commands in a terminal or managing a Linux server.

Windows PowerShell:

```powershell
irm https://vuln-inc.github.io/vdpi/install.ps1 | iex
# Or via Scoop / WinGet / Cargo:
scoop install https://vuln-inc.github.io/vdpi/vdpi.json
winget install Vuln-Inc.vdpi
cargo binstall vdpi
```

macOS and Linux:

```bash
curl -fsSL https://vuln-inc.github.io/vdpi/install.sh | sh
# Or via Cargo:
cargo binstall vdpi
```

Direct terminal archives: [Windows zip](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-windows-x86_64.zip), [macOS tar.gz](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-macos-universal.tar.gz), [Linux x86_64 tar.gz](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-linux-x86_64.tar.gz), and [Linux arm64 tar.gz](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-linux-arm64.tar.gz).

If you install with `cargo install vdpi` on Windows, Proxy mode works right away. To switch to TUN mode later, copy `wintun.dll` from the Windows zip next to `vdpi.exe` so Windows can create the virtual adapter.

---

## How It Works

vdpi has three desktop engine modes. You can switch between them in the Desktop App header or from the terminal.

### TUN Mode (Default, Recommended)

TUN mode creates a virtual network adapter on your computer so every app and game passes through vdpi automatically.

- Windows uses signed Wintun 0.14.1. macOS uses `utun` and Linux uses `/dev/net/tun`.
- Covers apps that ignore system proxy settings, such as Roblox or Discord voice chat.
- Asks for administrator permission once because your operating system requires it to create a virtual network adapter.

### Proxy Mode

Proxy mode routes web browsers and chat apps like Discord through a local proxy on your computer without installing a driver or virtual adapter.

- Runs with a regular user account on macOS and Linux (and foreground Windows), so it does not prompt for administrator access.
- Leaves your network adapter untouched, and browsers reconnect directly if you close vdpi.

### Packet Mode (Optional Last Resort - Windows and Linux)

Packet mode modifies raw TCP and UDP packets directly using WinDivert on Windows or NFQUEUE on Linux. Most users do not need it because TUN mode runs 11-stage adaptive desync and UDP/QUIC low-TTL pre-burst in userspace.

> [!WARNING]
> **Packet Mode Warning**
>
> - Only use Packet Mode if TUN and Proxy do not work on your ISP.
> - On Windows, Packet Mode downloads the signed WinDivert v2.2.2-A driver on demand and verifies its SHA-256 hash. Default downloads omit WinDivert.
> - WinDivert conflicts with kernel anticheats (Riot Vanguard, FACEIT AC, and occasionally EAC or BattlEye) and may trigger antivirus PUA warnings.
> - On Windows, Desktop offers to remove vdpi's WinDivert files after you leave Packet Mode. You can also remove them in Settings when the driver is inactive.

Click TUN, Proxy, or Packet in the Desktop App header to switch modes. In the terminal, run `vdpi engine tun`, `vdpi engine proxy`, or `vdpi engine packet`.

---

## Commands

These terminal commands cover daily use:

```bash
vdpi                       # Open the interactive terminal menu
vdpi start                 # Run vdpi in the current terminal window
vdpi start --lan-share     # Share protection on local RFC1918 subnets (consoles, smart TVs)
vdpi probe                 # Run fast 5-second Auto-Probe to find a working ISP strategy
vdpi engine tun            # Switch desktop engine (tun, proxy, or packet)
vdpi install               # Start vdpi automatically when your computer boots
vdpi pause                 # Pause protection (run vdpi resume to turn it back on)
vdpi dns                   # View or change your encrypted DNS server
vdpi split                 # Pick which apps use vdpi
vdpi doctor                # Test if blocked sites and DNS work
vdpi update                # Download and install the latest release safely
vdpi uninstall             # Remove vdpi and restore default network settings
```

---

## Documentation

Read the docs folder for technical details:

- [Engine Modes (TUN, Proxy, and Packet)](docs/engines.md)
- [VPN Coexistence and Custom Bypass Rules](docs/vpn-and-bypass.md)
- [Full CLI and config.toml Reference](docs/cli.md)
- [Diagnostics and Troubleshooting](docs/diagnostics.md)
- [Building from Source](docs/building.md)
- [Security and SHA-256 Verification](./SECURITY.md)
- [Changelog](./CHANGELOG.md)

---

## License

Released under the [MIT License](./LICENSE). Copyright (c) 2026 [Vuln-Inc](https://github.com/Vuln-Inc).  
Windows archives include the unmodified signed Wintun 0.14.1 driver from WireGuard LLC under the Wintun / GPLv2 license ([wintun.net](https://www.wintun.net/)).  
Optional Windows Packet Mode downloads the unmodified signed WinDivert 2.2.2-A driver on demand under the LGPLv3 / GPLv2 license ([reqrypt.org/windivert.html](https://reqrypt.org/windivert.html)). It is not bundled in default releases.
