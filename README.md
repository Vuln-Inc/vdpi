<div align="center">

**English** | [Türkçe](./README.tr.md)

# vdpi

Open blocked websites and online games on your own device.  
vdpi runs locally on desktop and mobile so your traffic goes straight to the internet instead of a remote VPN server.

[![Release](https://img.shields.io/badge/Release-v0.6.6-38bdf8?style=for-the-badge&logo=github)](https://github.com/Vuln-Inc/vdpi/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399?style=for-the-badge)](./LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android%20%7C%20iOS-818cf8?style=for-the-badge)](#install)

[Install](#install) | [How It Works](#how-it-works) | [Commands](#commands) | [Docs](#documentation) | [Releases](https://github.com/Vuln-Inc/vdpi/releases/latest) | [Security](./SECURITY.md)

</div>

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

vdpi changes how your device sends that first packet so the provider filter stops matching it. It also encrypts your DNS lookups so your provider cannot redirect site addresses. Because your traffic still goes straight to the website, your speed stays normal.

### Everyday Uses

- Pick which apps go through vdpi. For example, select Discord and Roblox so those apps open while your browser uses your normal connection for banking or local sites.
- Keep your regular VPN installed. When Mullvad or ProtonVPN connects, vdpi pauses automatically so the two tools do not fight over your network routes, then resumes when you disconnect.
- Play games with anticheat enabled. Windows packages ship the signed Wintun 0.14.1 driver so game anticheat software accepts the virtual network adapter.
- Switch between English and Turkish. vdpi starts in your system language and lets you change it in Settings.

---

## Install

Install the Desktop App if you use a normal computer. It bundles the window and the background engine together so you only download one package.

You can also browse all downloads at [vuln-inc.github.io/vdpi](https://vuln-inc.github.io/vdpi/).

### Desktop App

#### Windows (Windows 10 and 11)

Run one of these commands in PowerShell:

```powershell
# Installer script (verifies the file hash and adds a Start Menu shortcut)
irm https://vuln-inc.github.io/vdpi/install-desktop.ps1 | iex

# Scoop
scoop install https://vuln-inc.github.io/vdpi/vdpi-desktop.json

# WinGet (pending review)
winget install Vuln-Inc.vdpi.Desktop
```

To install manually, download [vdpi-desktop-windows-x86_64-portable.zip](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-windows-x86_64-portable.zip), extract the folder, and open `vdpi-desktop.exe`.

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

vdpi offers two desktop modes. You can switch between them in the app header or from the terminal.

### Proxy Mode (Default)

Proxy mode routes web browsers and chat apps like Discord through a local proxy on your computer.

- Runs with a regular user account so Windows or macOS never interrupts you for a password.
- Leaves your network adapter untouched, and browsers reconnect directly if you close vdpi.

### TUN Mode (Games and All Apps)

Many games ignore the system proxy setting. TUN mode creates a virtual network adapter on your computer so every app and game passes through vdpi.

- Use TUN mode when playing games like Roblox or Valorant, or when Discord voice chat stays blocked in Proxy mode.
- Asks for administrator permission once because your operating system requires it to create a virtual network adapter.

Click Proxy or TUN in the Desktop App header to switch modes. In the terminal, run `vdpi engine tun` or `vdpi engine proxy`.

---

## Commands

These terminal commands cover daily use:

```bash
vdpi              # Open the interactive terminal menu
vdpi start        # Run vdpi in the current terminal window
vdpi install      # Start vdpi automatically when your computer boots
vdpi pause        # Pause protection (run vdpi resume to turn it back on)
vdpi dns          # View or change your encrypted DNS server
vdpi split        # Pick which apps use vdpi
vdpi doctor       # Test if blocked sites and DNS work
vdpi update       # Download and install the latest release safely
vdpi uninstall    # Remove vdpi and restore default network settings
```

---

## Documentation

Read the docs folder for technical details:

- [Engine Modes (TUN and Proxy)](docs/engines.md)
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
