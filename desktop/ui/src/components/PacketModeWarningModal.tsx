import {
  useEffect,
  useId,
  useRef,
  useState,
  type MouseEvent,
} from "react";
import { createPortal } from "react-dom";
import {
  createTranslator,
  useLang,
  type ResolvedLanguage,
} from "../i18n/context";
import { tShell } from "../i18n/shell";
import { acquireModalLock } from "../lib/modalLock";
import type { PacketDriverProgress, PacketDriverStatus } from "../types";
import { IconAlert, IconCheck, IconClose } from "./Icons";

export interface PacketModeWarningModalProps {
  open: boolean;
  platform?: "windows" | "macos" | "linux";
  driverStatus?: PacketDriverStatus | null;
  progress?: PacketDriverProgress | null;
  errorMessage?: string | null;
  busy?: boolean;
  confirmLabel?: string;
  cancelLabel?: string;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
  onModalOpenChange?: (open: boolean) => void;
  className?: string;
}

const DEFAULT_WINDIVERT_VERSION = "2.2.2-A";
const STYLE_ID = "vdpi-packet-warning-modal-styles";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

const tPacketModal = createTranslator({
  en: {
    title: "Enable Packet Mode - Last-Resort Option",
    badge: "Last resort",
    closeAria: "Close Packet Mode warning",
    itemLastResortTitle: "Use only when TUN and Proxy fail",
    itemLastResortBody:
      "Use only when TUN and Proxy fail on your ISP. Standard TUN mode avoids kernel filter drivers and works for most networks.",
    itemAnticheatTitle: "Anti-cheat conflict (Windows)",
    itemAnticheatBody:
      "Riot Vanguard, FACEIT AC, and occasionally EAC / BattlEye block or kick games while WinDivert is active. Switch back to TUN or pause before gaming.",
    itemAntivirusTitle: "Antivirus notice (Windows)",
    itemAntivirusBody:
      "WinDivert is not bundled by default; it downloads separately over HTTPS with SHA-256 verification, though some scanners flag it as a packet-filter / PUA tool.",
    itemCleanUnloadTitle: "Clean unload",
    itemCleanUnloadBody:
      "Pausing, stopping, or switching back to TUN automatically stops and unloads the WinDivert driver, and you can delete the driver files anytime.",
    itemLinuxNfqueueTitle: "Kernel NFQUEUE (Linux)",
    itemLinuxNfqueueBody:
      "Intercepts outbound handshakes through native kernel NFQUEUE rules instead of a virtual TUN adapter. Requires root or CAP_NET_ADMIN privileges.",
    itemLinuxTeardownTitle: "Clean teardown",
    itemLinuxTeardownBody:
      "Pausing, stopping, or switching back to TUN automatically removes all temporary nft / iptables NFQUEUE rules.",
    statusLabel: "Driver status",
    statusWindowsPending:
      "Driver not downloaded yet - will download & verify WinDivert {version} (405 KB)",
    statusWindowsReady: "WinDivert {version} verified and ready",
    statusLinuxReady: "Native kernel NFQUEUE - no external driver download",
    statusUnsupported:
      "Packet Mode is not supported on this platform. Use TUN or Proxy mode instead.",
    ackWindows:
      "I understand the anti-cheat and antivirus notices and want to enable Packet Mode.",
    ackLinux:
      "I understand Packet Mode is a last-resort option and want to enable NFQUEUE.",
    confirmDownloadEnable: "Download & Enable Packet Mode",
    confirmEnable: "Enable Packet Mode",
    confirmBusyDownloading: "Downloading driver...",
    confirmBusyEnabling: "Enabling Packet Mode...",
  },
  tr: {
    title: "Paket Modunu Etkinleştir - Son Çare Seçeneği",
    badge: "Son çare",
    closeAria: "Paket Modu uyarısını kapat",
    itemLastResortTitle: "Yalnızca TUN ve Proxy başarısız olduğunda",
    itemLastResortBody:
      "Yalnızca TUN ve Proxy modları ISS'nizde başarısız olduğunda kullanın. Standart TUN modu çekirdek filtre sürücüsü gerektirmez ve çoğu ağda çalışır.",
    itemAnticheatTitle: "Hile koruması çakışması (Windows)",
    itemAnticheatBody:
      "WinDivert etkinken Riot Vanguard, FACEIT AC ve zaman zaman EAC / BattlEye oyunları engelleyebilir veya oyundan atabilir. Oyun oynamadan önce TUN moduna dönün veya korumayı duraklatın.",
    itemAntivirusTitle: "Antivirüs uyarısı (Windows)",
    itemAntivirusBody:
      "WinDivert varsayılan olarak pakete dahil değildir; HTTPS üzerinden SHA-256 doğrulaması ile ayrı indirilir, ancak bazı tarayıcılar bunu paket filtresi / PUA aracı olarak işaretleyebilir.",
    itemCleanUnloadTitle: "Temiz kaldırma",
    itemCleanUnloadBody:
      "Duraklatma, durdurma veya TUN moduna geri dönme WinDivert sürücüsünü otomatik olarak durdurup bellekten kaldırır; sürücü dosyalarını istediğiniz zaman silebilirsiniz.",
    itemLinuxNfqueueTitle: "Çekirdek NFQUEUE (Linux)",
    itemLinuxNfqueueBody:
      "Sanal TUN bağdaştırıcısı yerine yerel çekirdek NFQUEUE kuralları üzerinden giden el sıkışmaları işler. Root veya CAP_NET_ADMIN yetkisi gerektirir.",
    itemLinuxTeardownTitle: "Temiz kaldırma",
    itemLinuxTeardownBody:
      "Duraklatma, durdurma veya TUN moduna geri dönme tüm geçici nft / iptables NFQUEUE kurallarını otomatik olarak temizler.",
    statusLabel: "Sürücü durumu",
    statusWindowsPending:
      "Sürücü henüz indirilmedi - WinDivert {version} (405 KB) indirilip doğrulanacak",
    statusWindowsReady: "WinDivert {version} doğrulandı ve hazır",
    statusLinuxReady: "Yerel çekirdek NFQUEUE - harici sürücü indirmesi gerekmez",
    statusUnsupported:
      "Paket Modu bu platformda desteklenmiyor. Bunun yerine TUN veya Proxy modunu kullanın.",
    ackWindows:
      "Hile koruması ve antivirüs uyarılarını anladım, Paket Modunu etkinleştirmek istiyorum.",
    ackLinux:
      "Paket Modunun son çare seçeneği olduğunu anladım ve NFQUEUE modunu etkinleştirmek istiyorum.",
    confirmDownloadEnable: "İndir ve Paket Modunu Etkinleştir",
    confirmEnable: "Paket Modunu Etkinleştir",
    confirmBusyDownloading: "Sürücü indiriliyor...",
    confirmBusyEnabling: "Paket Modu etkinleştiriliyor...",
  },
});

const FALLBACK_STYLES = `
@keyframes vdpi-packet-warn-in {
  from {
    opacity: 0;
    transform: translateY(4px) scale(0.992);
  }
  to {
    opacity: 1;
    transform: translateY(0) scale(1);
  }
}

@keyframes vdpi-packet-warn-spin {
  to {
    transform: rotate(360deg);
  }
}

:where(.packet-warn-backdrop) {
  position: fixed;
  inset: 0;
  z-index: var(--z-modal, 1000);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  background: var(--bg-overlay, rgba(5, 6, 8, 0.72));
  backdrop-filter: blur(4px);
  -webkit-backdrop-filter: blur(4px);
  box-sizing: border-box;
}

:where(.packet-warn-dialog) {
  width: min(560px, calc(100vw - 24px));
  max-width: 100%;
  max-height: calc(100vh - 24px);
  display: flex;
  flex-direction: column;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-default, rgba(255, 255, 255, 0.14));
  background: var(--bg-surface-elevated, #1B1E24);
  color: var(--ink-primary, #F3F4F6);
  box-shadow: var(--shadow-lg, 0 12px 28px rgba(0, 0, 0, 0.55));
  overflow: hidden;
  box-sizing: border-box;
  outline: none;
  animation: vdpi-packet-warn-in var(--duration-slow, 180ms) var(--ease-standard, cubic-bezier(0.2, 0, 0, 1)) backwards;
}

:where(.packet-warn-dialog:focus-visible),
:where(.packet-warn-dialog[aria-busy="true"]:focus) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

:where(.packet-warn-header) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 18px;
  border-bottom: 1px solid var(--status-warning-border, rgba(255, 159, 10, 0.28));
  background: var(--bg-surface, #131518);
  flex-shrink: 0;
  min-width: 0;
  user-select: none;
  -webkit-user-select: none;
}

:where(.packet-warn-header-main) {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex: 1 1 auto;
}

:where(.packet-warn-icon-box) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: var(--radius-sm, 6px);
  border: 1px solid var(--status-warning-border, rgba(255, 159, 10, 0.28));
  background: var(--status-warning-bg, rgba(255, 159, 10, 0.12));
  color: var(--status-warning-fg, #FF9F0A);
  flex-shrink: 0;
}

:where(.packet-warn-title-group) {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  min-width: 0;
}

:where(.packet-warn-title) {
  margin: 0;
  font-size: var(--text-lg, 16px);
  font-weight: var(--weight-semibold, 600);
  line-height: 21px;
  letter-spacing: -0.015em;
  color: var(--ink-primary, #F3F4F6);
}

:where(.packet-warn-badge) {
  display: inline-flex;
  align-items: center;
  height: 20px;
  padding: 0 7px;
  border-radius: var(--radius-pill, 9999px);
  border: 1px solid var(--status-warning-border, rgba(255, 159, 10, 0.28));
  background: var(--status-warning-bg, rgba(255, 159, 10, 0.12));
  color: var(--status-warning-fg, #FF9F0A);
  font-size: var(--text-xs, 11px);
  font-weight: var(--weight-medium, 500);
  line-height: 1;
  white-space: nowrap;
  flex-shrink: 0;
}

:where(.packet-warn-close-btn) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: var(--radius-sm, 6px);
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-secondary, #A1A6B0);
  cursor: default;
  flex-shrink: 0;
  transition: var(--transition-interactive);
}

:where(.packet-warn-close-btn:hover:not(:disabled)) {
  background: var(--bg-surface-hover, #21252D);
  color: var(--ink-primary, #F3F4F6);
}

:where(.packet-warn-close-btn:disabled) {
  opacity: 0.45;
}

:where(.packet-warn-close-btn:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

:where(.packet-warn-body) {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 14px 18px;
  display: flex;
  flex-direction: column;
  gap: 11px;
  box-sizing: border-box;
}

:where(.packet-warn-list) {
  margin: 0;
  padding: 0;
  list-style: none;
  border-radius: var(--radius-md, 8px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface, #131518);
  overflow: hidden;
}

:where(.packet-warn-item) {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 9px 12px;
  min-width: 0;
}

:where(.packet-warn-item + .packet-warn-item) {
  border-top: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
}

:where(.packet-warn-item-marker) {
  width: 6px;
  height: 6px;
  margin-top: 6px;
  border-radius: 1.5px;
  background: var(--status-warning, #FF9F0A);
  flex-shrink: 0;
}

:where(.packet-warn-item--neutral .packet-warn-item-marker) {
  border-radius: var(--radius-pill, 9999px);
  background: var(--status-success, #30D158);
}

:where(.packet-warn-item-copy) {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1 1 auto;
}

:where(.packet-warn-item-title) {
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-semibold, 600);
  line-height: 18px;
  color: var(--ink-primary, #F3F4F6);
}

:where(.packet-warn-item-body) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-regular, 400);
  line-height: 17px;
  color: var(--ink-secondary, #A1A6B0);
}

:where(.packet-warn-status) {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding: 9px 12px;
  border-radius: var(--radius-md, 8px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface-subtle, #171A1F);
  min-width: 0;
}

:where(.packet-warn-status[data-tone="warning"]) {
  border-color: var(--status-warning-border, rgba(255, 159, 10, 0.28));
  background: var(--status-warning-bg, rgba(255, 159, 10, 0.12));
}

:where(.packet-warn-status[data-tone="ready"]) {
  border-color: var(--status-success-border, rgba(48, 209, 88, 0.28));
  background: var(--status-success-bg, rgba(48, 209, 88, 0.12));
}

:where(.packet-warn-status[data-tone="danger"]) {
  border-color: var(--status-danger-border, rgba(255, 69, 58, 0.28));
  background: var(--status-danger-bg, rgba(255, 69, 58, 0.12));
}

:where(.packet-warn-status-row) {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  min-width: 0;
}

:where(.packet-warn-status-pip) {
  width: 7px;
  height: 7px;
  margin-top: 5px;
  flex-shrink: 0;
  background: var(--status-neutral, #949BA8);
  border-radius: var(--radius-pill, 9999px);
}

:where(.packet-warn-status[data-tone="warning"] .packet-warn-status-pip) {
  width: 9px;
  height: 5px;
  margin-top: 6px;
  border-radius: var(--radius-pill, 9999px);
  background: var(--status-warning, #FF9F0A);
}

:where(.packet-warn-status[data-tone="ready"] .packet-warn-status-pip) {
  border-radius: var(--radius-pill, 9999px);
  background: var(--status-success, #30D158);
}

:where(.packet-warn-status[data-tone="danger"] .packet-warn-status-pip) {
  width: 6.5px;
  height: 6.5px;
  margin-top: 5.5px;
  border-radius: 1px;
  transform: rotate(45deg);
  background: var(--status-danger, #FF453A);
}

:where(.packet-warn-status-text) {
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-medium, 500);
  line-height: 17px;
  color: var(--ink-primary, #F3F4F6);
  font-variant-numeric: tabular-nums;
  font-feature-settings: "tnum" 1;
  user-select: text;
  -webkit-user-select: text;
  min-width: 0;
  flex: 1 1 auto;
}

:where(.packet-warn-status[data-tone="warning"] .packet-warn-status-text) {
  color: var(--status-warning-fg, #FF9F0A);
}

:where(.packet-warn-status[data-tone="ready"] .packet-warn-status-text) {
  color: var(--status-success-fg, #30D158);
}

:where(.packet-warn-status[data-tone="danger"] .packet-warn-status-text) {
  color: var(--status-danger-fg, #FF6961);
}

:where(.packet-warn-progress) {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
}

:where(.packet-warn-progress-meta) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: var(--text-xs, 11px);
  line-height: 16px;
  color: var(--ink-secondary, #A1A6B0);
  font-variant-numeric: tabular-nums;
  font-feature-settings: "tnum" 1;
}

:where(.packet-warn-progress-pct) {
  font-family: var(--font-mono, ui-monospace, SFMono-Regular, Consolas, monospace);
  white-space: nowrap;
  flex-shrink: 0;
}

:where(.packet-warn-progress-track) {
  height: 4px;
  width: 100%;
  border-radius: var(--radius-pill, 9999px);
  background: var(--border-default, rgba(255, 255, 255, 0.14));
  overflow: hidden;
}

:where(.packet-warn-progress-fill) {
  height: 100%;
  border-radius: var(--radius-pill, 9999px);
  background: var(--accent, #2563EB);
  transition: width 140ms var(--ease-standard, cubic-bezier(0.2, 0, 0, 1));
}

:where(.packet-warn-error) {
  padding: 8px 11px;
  border-radius: var(--radius-md, 8px);
  border: 1px solid var(--status-danger-border, rgba(255, 69, 58, 0.28));
  border-left: 3px solid var(--status-danger, #FF453A);
  background: var(--status-danger-bg, rgba(255, 69, 58, 0.12));
  color: var(--status-danger-fg, #FF6961);
  font-size: var(--text-sm, 12px);
  line-height: 17px;
  user-select: text;
  -webkit-user-select: text;
}

:where(.packet-warn-ack) {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--radius-md, 8px);
  border: 1px solid var(--border-default, rgba(255, 255, 255, 0.14));
  background: var(--bg-surface, #131518);
  cursor: default;
  user-select: none;
  -webkit-user-select: none;
  transition: var(--transition-colors);
}

:where(.packet-warn-ack:hover:not([data-disabled="true"])) {
  background: var(--bg-surface-hover, #21252D);
  border-color: var(--border-strong, rgba(255, 255, 255, 0.22));
}

:where(.packet-warn-ack[data-checked="true"]) {
  border-color: var(--accent-border, rgba(59, 130, 246, 0.32));
  background: var(--accent-subtle, rgba(59, 130, 246, 0.14));
}

:where(.packet-warn-ack[data-disabled="true"]) {
  opacity: 0.55;
}

:where(.packet-warn-checkbox-wrap) {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  margin-top: 1px;
  flex-shrink: 0;
}

:where(.packet-warn-checkbox) {
  appearance: none;
  -webkit-appearance: none;
  margin: 0;
  width: 16px;
  height: 16px;
  border-radius: 4px;
  border: 1.5px solid var(--border-control, #6C778C);
  background: var(--bg-input, #0E1013);
  cursor: default;
  transition: var(--transition-colors);
}

:where(.packet-warn-checkbox:checked) {
  border-color: var(--accent, #2563EB);
  background: var(--accent, #2563EB);
}

:where(.packet-warn-checkbox:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

:where(.packet-warn-checkbox-tick) {
  position: absolute;
  inset: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--ink-on-accent, #FFFFFF);
  pointer-events: none;
}

:where(.packet-warn-ack-text) {
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-medium, 500);
  line-height: 18px;
  color: var(--ink-primary, #F3F4F6);
  min-width: 0;
  flex: 1 1 auto;
}

:where(.packet-warn-footer) {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding: 12px 18px;
  border-top: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  background: var(--bg-surface, #131518);
  flex-shrink: 0;
  user-select: none;
  -webkit-user-select: none;
}

:where(.packet-warn-btn) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  height: 32px;
  padding: 0 14px;
  border-radius: var(--radius-md, 8px);
  border: 1px solid transparent;
  font-family: inherit;
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-medium, 500);
  line-height: 1;
  white-space: nowrap;
  cursor: default;
  transition: var(--transition-interactive);
}

:where(.packet-warn-btn:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

:where(.packet-warn-btn:disabled) {
  opacity: 0.48;
}

:where(.packet-warn-btn-cancel) {
  background: var(--bg-surface-elevated, #1B1E24);
  border-color: var(--border-default, rgba(255, 255, 255, 0.14));
  color: var(--ink-primary, #F3F4F6);
}

:where(.packet-warn-btn-cancel:hover:not(:disabled)) {
  background: var(--bg-surface-hover, #21252D);
  border-color: var(--border-strong, rgba(255, 255, 255, 0.22));
}

:where(.packet-warn-btn-confirm) {
  background: var(--accent, #2563EB);
  border-color: var(--accent, #2563EB);
  color: var(--ink-on-accent, #FFFFFF);
}

:where(.packet-warn-btn-confirm:hover:not(:disabled)) {
  background: var(--accent-hover, #1D4ED8);
  border-color: var(--accent-hover, #1D4ED8);
}

:where(.packet-warn-btn-confirm:active:not(:disabled)) {
  background: var(--accent-active, #1E40AF);
  border-color: var(--accent-active, #1E40AF);
}

:where(.packet-warn-spinner) {
  width: 13px;
  height: 13px;
  border-radius: 50%;
  border: 1.75px solid currentColor;
  border-right-color: transparent;
  animation: vdpi-packet-warn-spin 0.7s linear infinite;
  flex-shrink: 0;
}

:where([data-theme="light"] .packet-warn-list),
:where([data-theme="light"] .packet-warn-ack),
:where([data-theme="light"] .packet-warn-btn-cancel) {
  box-shadow: var(--shadow-sm);
}

@media (prefers-color-scheme: light) {
  :where(:root:not([data-theme="dark"]) .packet-warn-list),
  :where(:root:not([data-theme="dark"]) .packet-warn-ack),
  :where(:root:not([data-theme="dark"]) .packet-warn-btn-cancel) {
    box-shadow: var(--shadow-sm);
  }
}

@media (max-height: 580px), (max-width: 800px) {
  :where(.packet-warn-backdrop) {
    padding: 10px;
  }

  :where(.packet-warn-dialog) {
    max-height: calc(100vh - 20px);
  }

  :where(.packet-warn-header) {
    padding: 10px 14px;
  }

  :where(.packet-warn-title) {
    font-size: 14.5px;
    line-height: 19px;
  }

  :where(.packet-warn-body) {
    padding: 10px 14px;
    gap: 8px;
  }

  :where(.packet-warn-item) {
    padding: 7px 10px;
    gap: 8px;
  }

  :where(.packet-warn-item-body) {
    line-height: 16px;
  }

  :where(.packet-warn-status) {
    padding: 7px 10px;
    gap: 5px;
  }

  :where(.packet-warn-ack) {
    padding: 8px 10px;
    gap: 8px;
  }

  :where(.packet-warn-footer) {
    padding: 9px 14px;
  }
}

@media (prefers-reduced-motion: reduce) {
  :where(.packet-warn-dialog),
  :where(.packet-warn-spinner) {
    animation: none;
  }

  :where(.packet-warn-close-btn),
  :where(.packet-warn-ack),
  :where(.packet-warn-checkbox),
  :where(.packet-warn-btn),
  :where(.packet-warn-progress-fill) {
    transition: none;
  }
}

@media (forced-colors: active) {
  :where(.packet-warn-checkbox) {
    appearance: auto;
    -webkit-appearance: auto;
  }

  :where(.packet-warn-checkbox-tick) {
    display: none;
  }

  :where(.packet-warn-btn-confirm) {
    border-color: ButtonText;
  }
}
`;

function ensureStyles(): void {
  if (typeof document === "undefined") return;
  if (document.getElementById(STYLE_ID)) return;
  const style = document.createElement("style");
  style.id = STYLE_ID;
  style.textContent = FALLBACK_STYLES;
  document.head.appendChild(style);
}

function resolvePlatform(
  platform: PacketModeWarningModalProps["platform"],
  driverStatus: PacketDriverStatus | null | undefined,
): "windows" | "macos" | "linux" {
  if (platform) return platform;
  if (driverStatus?.backend === "nfqueue") return "linux";
  if (driverStatus?.backend === "unsupported") return "macos";
  return "windows";
}

function computeProgressPercent(
  progress: PacketDriverProgress | null | undefined,
): number | null {
  if (!progress) return null;
  if (
    typeof progress.percent === "number" &&
    Number.isFinite(progress.percent)
  ) {
    return Math.max(0, Math.min(100, Math.round(progress.percent)));
  }
  if (
    typeof progress.totalBytes === "number" &&
    progress.totalBytes > 0 &&
    Number.isFinite(progress.downloadedBytes)
  ) {
    return Math.max(
      0,
      Math.min(100, Math.round((progress.downloadedBytes / progress.totalBytes) * 100)),
    );
  }
  return null;
}

interface WarningItemCopy {
  key: string;
  title: string;
  body: string;
  tone: "warning" | "neutral";
}

function buildWarningItems(
  lang: ResolvedLanguage,
  isLinux: boolean,
): WarningItemCopy[] {
  if (isLinux) {
    return [
      {
        key: "last-resort",
        title: tPacketModal(lang, "itemLastResortTitle"),
        body: tPacketModal(lang, "itemLastResortBody"),
        tone: "warning",
      },
      {
        key: "linux-nfqueue",
        title: tPacketModal(lang, "itemLinuxNfqueueTitle"),
        body: tPacketModal(lang, "itemLinuxNfqueueBody"),
        tone: "warning",
      },
      {
        key: "linux-teardown",
        title: tPacketModal(lang, "itemLinuxTeardownTitle"),
        body: tPacketModal(lang, "itemLinuxTeardownBody"),
        tone: "neutral",
      },
    ];
  }

  return [
    {
      key: "last-resort",
      title: tPacketModal(lang, "itemLastResortTitle"),
      body: tPacketModal(lang, "itemLastResortBody"),
      tone: "warning",
    },
    {
      key: "anticheat",
      title: tPacketModal(lang, "itemAnticheatTitle"),
      body: tPacketModal(lang, "itemAnticheatBody"),
      tone: "warning",
    },
    {
      key: "antivirus",
      title: tPacketModal(lang, "itemAntivirusTitle"),
      body: tPacketModal(lang, "itemAntivirusBody"),
      tone: "warning",
    },
    {
      key: "clean-unload",
      title: tPacketModal(lang, "itemCleanUnloadTitle"),
      body: tPacketModal(lang, "itemCleanUnloadBody"),
      tone: "neutral",
    },
  ];
}

export function PacketModeWarningModal({
  open,
  platform,
  driverStatus = null,
  progress = null,
  errorMessage = null,
  busy = false,
  confirmLabel,
  cancelLabel,
  onConfirm,
  onCancel,
  onModalOpenChange,
  className,
}: PacketModeWarningModalProps) {
  const { lang } = useLang();
  const titleId = useId();
  const descriptionId = useId();
  const ackId = useId();

  const [acknowledged, setAcknowledged] = useState(false);

  const dialogRef = useRef<HTMLDivElement>(null);
  const cancelBtnRef = useRef<HTMLButtonElement>(null);
  const onCancelRef = useRef(onCancel);
  const busyRef = useRef(busy);
  const wasOpenRef = useRef(false);

  onCancelRef.current = onCancel;
  busyRef.current = busy;

  useEffect(() => {
    if (!open) return;
    ensureStyles();
    setAcknowledged(false);
  }, [open]);

  useEffect(() => {
    if (open) {
      wasOpenRef.current = true;
      onModalOpenChange?.(true);
      return;
    }
    if (wasOpenRef.current) {
      wasOpenRef.current = false;
      onModalOpenChange?.(false);
    }
  }, [open, onModalOpenChange]);

  useEffect(() => {
    return () => {
      if (wasOpenRef.current) {
        wasOpenRef.current = false;
        onModalOpenChange?.(false);
      }
    };
  }, [onModalOpenChange]);

  useEffect(() => {
    if (!open || typeof document === "undefined") return;

    const previouslyFocused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    const releaseModalLock = acquireModalLock();

    if (cancelBtnRef.current && !cancelBtnRef.current.disabled) {
      cancelBtnRef.current.focus();
    } else {
      dialogRef.current?.focus();
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing || event.keyCode === 229) {
        return;
      }

      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        if (!busyRef.current) {
          onCancelRef.current();
        }
        return;
      }

      if (event.key === "Tab" && dialogRef.current) {
        const focusables: HTMLElement[] = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
        );
        if (focusables.length === 0) {
          event.preventDefault();
          dialogRef.current.focus();
          return;
        }
        const first: HTMLElement = focusables[0];
        const last: HTMLElement = focusables[focusables.length - 1];
        const active = document.activeElement;

        if (event.shiftKey) {
          if (
            active === dialogRef.current ||
            active === first ||
            !dialogRef.current.contains(active)
          ) {
            event.preventDefault();
            last.focus();
          }
        } else if (active === last || !dialogRef.current.contains(active)) {
          event.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener("keydown", handleKeyDown);

    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      releaseModalLock();
      if (previouslyFocused && previouslyFocused.isConnected) {
        previouslyFocused.focus();
      }
    };
  }, [open]);

  useEffect(() => {
    if (!open || !busy || typeof document === "undefined") return;
    const dialogEl = dialogRef.current;
    if (!dialogEl) return;
    const active = document.activeElement;
    if (
      !active ||
      active === document.body ||
      !dialogEl.contains(active) ||
      (active instanceof HTMLButtonElement && active.disabled) ||
      (active instanceof HTMLInputElement && active.disabled)
    ) {
      dialogEl.focus();
    }
  }, [open, busy]);

  if (!open) {
    return null;
  }

  const resolvedPlatform = resolvePlatform(platform, driverStatus);
  const isLinux =
    resolvedPlatform === "linux" || driverStatus?.backend === "nfqueue";
  const isUnsupported =
    resolvedPlatform === "macos" || driverStatus?.supported === false;
  const driverVersion = driverStatus?.version || DEFAULT_WINDIVERT_VERSION;
  const driverReady = isLinux
    ? !isUnsupported
    : Boolean(driverStatus?.installed && driverStatus?.verified);
  const needsDriverDownload =
    !isUnsupported &&
    !isLinux &&
    (driverStatus?.requiresDriverDownload ?? true) &&
    !driverReady;

  const statusTone: "warning" | "ready" | "danger" = isUnsupported
    ? "danger"
    : driverReady
      ? "ready"
      : "warning";

  const statusText = isUnsupported
    ? (driverStatus?.message ?? tPacketModal(lang, "statusUnsupported"))
    : isLinux
      ? tPacketModal(lang, "statusLinuxReady")
      : driverReady
        ? tPacketModal(lang, "statusWindowsReady", { version: driverVersion })
        : tPacketModal(lang, "statusWindowsPending", {
            version: driverVersion,
          });

  const warningItems = buildWarningItems(lang, isLinux);
  const progressPercent = computeProgressPercent(progress);
  const effectiveCancelLabel = cancelLabel ?? tShell(lang, "cancel");
  const effectiveConfirmLabel = busy
    ? needsDriverDownload || progress?.stage === "downloading"
      ? tPacketModal(lang, "confirmBusyDownloading")
      : tPacketModal(lang, "confirmBusyEnabling")
    : (confirmLabel ??
      (needsDriverDownload
        ? tPacketModal(lang, "confirmDownloadEnable")
        : tPacketModal(lang, "confirmEnable")));

  const confirmDisabled = busy || isUnsupported || !acknowledged;

  const handleBackdropClick = (event: MouseEvent<HTMLDivElement>) => {
    if (event.target === event.currentTarget && !busy) {
      onCancel();
    }
  };

  const handleConfirmClick = () => {
    if (confirmDisabled) return;
    void onConfirm();
  };

  const dialogClasses = ["packet-warn-dialog", className]
    .filter(Boolean)
    .join(" ");

  const modal = (
    <div
      className="packet-warn-backdrop"
      data-testid="packet-warning-backdrop"
      onClick={handleBackdropClick}
    >
      <div
        ref={dialogRef}
        className={dialogClasses}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        aria-busy={busy || undefined}
        data-testid="packet-warning-modal"
        tabIndex={-1}
      >
        <header className="packet-warn-header">
          <div className="packet-warn-header-main">
            <span className="packet-warn-icon-box" aria-hidden="true">
              <IconAlert size={15} />
            </span>
            <div className="packet-warn-title-group">
              <h2 id={titleId} className="packet-warn-title">
                {tPacketModal(lang, "title")}
              </h2>
              <span className="packet-warn-badge">
                {tPacketModal(lang, "badge")}
              </span>
            </div>
          </div>
          <button
            type="button"
            className="packet-warn-close-btn"
            aria-label={tPacketModal(lang, "closeAria")}
            disabled={busy}
            onClick={onCancel}
          >
            <IconClose size={15} />
          </button>
        </header>

        <div id={descriptionId} className="packet-warn-body">
          <ul className="packet-warn-list">
            {warningItems.map((item) => (
              <li
                key={item.key}
                className={
                  item.tone === "neutral"
                    ? "packet-warn-item packet-warn-item--neutral"
                    : "packet-warn-item"
                }
              >
                <span className="packet-warn-item-marker" aria-hidden="true" />
                <div className="packet-warn-item-copy">
                  <span className="packet-warn-item-title">{item.title}</span>
                  <p className="packet-warn-item-body">{item.body}</p>
                </div>
              </li>
            ))}
          </ul>

          <div
            className="packet-warn-status"
            data-tone={statusTone}
            data-testid="packet-warning-driver-status"
            aria-label={tPacketModal(lang, "statusLabel")}
          >
            <div className="packet-warn-status-row">
              <span className="packet-warn-status-pip" aria-hidden="true" />
              <span className="packet-warn-status-text">{statusText}</span>
            </div>

            {progress ? (
              <div
                className="packet-warn-progress"
                data-testid="packet-warning-progress"
              >
                <div className="packet-warn-progress-meta">
                  <span>{progress.message}</span>
                  {progressPercent !== null ? (
                    <span className="packet-warn-progress-pct">
                      {progressPercent}%
                    </span>
                  ) : null}
                </div>
                <div
                  className="packet-warn-progress-track"
                  role="progressbar"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={progressPercent ?? undefined}
                >
                  <div
                    className="packet-warn-progress-fill"
                    style={{ width: `${progressPercent ?? 25}%` }}
                  />
                </div>
              </div>
            ) : null}
          </div>

          {errorMessage ? (
            <div
              className="packet-warn-error"
              role="alert"
              data-testid="packet-warning-error"
            >
              {errorMessage}
            </div>
          ) : null}

          <label
            htmlFor={ackId}
            className="packet-warn-ack"
            data-checked={acknowledged ? "true" : "false"}
            data-disabled={busy || isUnsupported ? "true" : "false"}
          >
            <span className="packet-warn-checkbox-wrap">
              <input
                id={ackId}
                type="checkbox"
                className="packet-warn-checkbox"
                data-testid="packet-warning-checkbox"
                checked={acknowledged}
                disabled={busy || isUnsupported}
                onChange={(event) => setAcknowledged(event.target.checked)}
              />
              {acknowledged ? (
                <span className="packet-warn-checkbox-tick" aria-hidden="true">
                  <IconCheck size={11} />
                </span>
              ) : null}
            </span>
            <span className="packet-warn-ack-text">
              {isLinux
                ? tPacketModal(lang, "ackLinux")
                : tPacketModal(lang, "ackWindows")}
            </span>
          </label>
        </div>

        <footer className="packet-warn-footer">
          <button
            ref={cancelBtnRef}
            type="button"
            className="packet-warn-btn packet-warn-btn-cancel"
            data-testid="packet-warning-cancel"
            disabled={busy}
            onClick={onCancel}
          >
            {effectiveCancelLabel}
          </button>
          <button
            type="button"
            className="packet-warn-btn packet-warn-btn-confirm"
            data-testid="packet-warning-confirm"
            disabled={confirmDisabled}
            onClick={handleConfirmClick}
          >
            {busy ? (
              <span className="packet-warn-spinner" aria-hidden="true" />
            ) : null}
            <span>{effectiveConfirmLabel}</span>
          </button>
        </footer>
      </div>
    </div>
  );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(modal, document.body);
  }

  return modal;
}

export default PacketModeWarningModal;
