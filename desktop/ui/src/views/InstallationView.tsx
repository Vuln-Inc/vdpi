import {
  memo,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import { ConfirmDialog } from "../components/ConfirmDialog";
import {
  IconAlert,
  IconCheck,
  IconChevron,
  IconClose,
  IconDiagnostics,
  IconExternal,
  IconFolder,
  IconRefresh,
  IconShield,
  IconTrash,
} from "../components/Icons";
import { InlineBanner } from "../components/InlineBanner";
import {
  SegmentedControl,
  type SegmentedOption,
} from "../components/SegmentedControl";
import { useLang } from "../i18n/context";
import { tInstallation } from "../i18n/installation";
import { localizeActionMessage } from "../i18n/shell";
import { compareSemver, formatBytes, scrubUrlsInText } from "../lib/format";
import type {
  ActionResult,
  AppUpdateProgress,
  CliVersionRelation,
  DesktopSettingsPayload,
  DesktopStatusSnapshot,
  EngineMode,
  NavTab,
  PacketDriverProgress,
  ServiceState,
  UpdateCheckPayload,
} from "../types";

export interface InstallationViewProps {
  status: DesktopStatusSnapshot | null;
  settings: DesktopSettingsPayload | null;
  updateInfo: UpdateCheckPayload | null;
  checkingUpdates: boolean;
  appUpdateProgress?: AppUpdateProgress | null;
  packetDriverProgress?: PacketDriverProgress | null;
  busyAction: string | null;
  installError: {
    message: string;
    kind: "cancelled" | "wintun" | "antivirus" | "generic";
    attemptedEngine?: EngineMode;
    operation?: "install" | "upgrade" | "repair";
  } | null;
  onInstallService: (engine: EngineMode) => void | Promise<void>;
  onSwitchEngine?: (engine: EngineMode) => void | Promise<void>;
  offerWinDivertRemovalOnSwitch?: boolean;
  winDivertRemovalAvailable?: boolean;
  onUpgradeService: () => void | Promise<void>;
  onRepairService: (engine?: EngineMode) => void | Promise<void>;
  onUninstallService: () => void | Promise<void>;
  onProvisionWintun?: () => Promise<ActionResult>;
  onInstallPacketDriver?: () => void | Promise<void>;
  onRemovePacketDriver?: () => void | Promise<void>;
  onResetNetwork?: () => void | Promise<void>;
  onCheckUpdates: (manual?: boolean) => void | Promise<void>;
  onInstallAppUpdate?: () => void | Promise<void>;
  onOpenReleaseUrl: (url: string) => void | Promise<void>;
  onOpenAppFolder: (target: "config" | "logs" | "app") => void | Promise<void>;
  onRefreshStatus: () => void | Promise<void>;
  onClearInstallError: () => void;
  onNavigate: (tab: NavTab) => void;
  onModalOpenChange?: (open: boolean) => void;
}

type WintunRecheckFeedbackKind =
  | "still_missing"
  | "still_invalid"
  | "ready"
  | "error";

const STYLE_ID = "vdpi-installation-view-styles";

const WINTUN_HASH_PATTERN =
  /(?:sha-?256|\bhash\b|\bmismatch\b|\bcorrupt(?:ed)?\b|\binvalid\b|\bintegrity\b|\btamper(?:ed)?\b|wintun_invalid)/i;

const SCOPED_STYLES = `
@keyframes vdpi-install-indeterminate {
  0% {
    transform: translateX(-100%);
  }
  100% {
    transform: translateX(260%);
  }
}

:where(.view-installation) {
  display: flex;
  flex-direction: column;
  gap: var(--space-4, 16px);
  width: 100%;
  min-width: 0;
  box-sizing: border-box;
}

:where(.install-card) {
  display: flex;
  flex-direction: column;
  background: var(--bg-surface, #131518);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.1));
  border-radius: var(--radius-lg, 10px);
  overflow: hidden;
  min-width: 0;
  box-sizing: border-box;
}

:where([data-theme="light"] .install-card) {
  box-shadow: var(--shadow-sm, 0 1px 2px rgba(11, 12, 14, 0.05));
}

@media (prefers-color-scheme: light) {
  :where(:root:not([data-theme="dark"]) .install-card) {
    box-shadow: var(--shadow-sm, 0 1px 2px rgba(11, 12, 14, 0.05));
  }
}

:where(.install-card__header) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-3, 12px);
  padding: 13px 16px;
  border-bottom: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  min-width: 0;
  flex-wrap: wrap;
}

:where(.install-card__heading) {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

:where(.install-card__icon) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--ink-secondary, #A1A6B0);
  flex-shrink: 0;
}

:where(.install-card__title) {
  margin: 0;
  font-size: var(--text-md, 14px);
  font-weight: var(--weight-semibold, 600);
  line-height: var(--leading-md, 20px);
  letter-spacing: -0.01em;
  color: var(--ink-primary, #F3F4F6);
}

:where(.install-card__title:focus:not(:focus-visible)) {
  outline: none;
}

:where(.install-card__body) {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 14px 16px;
  min-width: 0;
}

:where(.install-card__subtitle) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  line-height: var(--leading-sm, 18px);
  color: var(--ink-secondary, #A1A6B0);
}

:where(.install-card__footer) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  column-gap: 16px;
  row-gap: 8px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border-top: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  background: var(--bg-surface-subtle, rgba(255, 255, 255, 0.02));
}

:where(.install-footer-danger) {
  margin-left: auto;
}

@media (max-width: 840px) {
  :where(.install-card__footer) {
    padding: 10px 12px;
    column-gap: 12px;
  }

  :where(.install-card__footer .btn) {
    padding: 0 10px;
  }
}

:where(.install-actions-group) {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  min-width: 0;
}

:where(.install-setup-cta) {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

/* Release update card internals */
:where(.install-release-version) {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-medium, 500);
  color: var(--ink-primary, #F3F4F6);
  font-variant-numeric: tabular-nums;
}

:where(.install-release-notes) {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: var(--text-sm, 12px);
  line-height: var(--leading-sm, 18px);
  color: var(--ink-secondary, #A1A6B0);
}

/* Engine mode 2-column / 3-column radiogroup */
:where(.install-mode-grid) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  width: 100%;
  min-width: 0;
}

:where(.install-mode-grid--three) {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

@media (max-width: 959px) {
  :where(.install-mode-grid--three) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  :where(.install-mode-grid--three > .install-mode-card:last-child:nth-child(3)) {
    grid-column: 1 / -1;
  }
}

@media (max-width: 720px) {
  :where(.install-mode-grid),
  :where(.install-mode-grid--three) {
    grid-template-columns: 1fr;
  }

  :where(.install-mode-grid--three > .install-mode-card:last-child:nth-child(3)) {
    grid-column: auto;
  }
}

:where(.install-packet-warn) {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin: 4px 0 0;
  font-size: var(--text-xs, 11px);
  line-height: 1.45;
  color: var(--status-warning-fg, #FF9F0A);
}

:where(.install-packet-warn svg) {
  margin-top: 1.5px;
  flex-shrink: 0;
}

:where(.install-packet-driver-row) {
  align-items: flex-start;
  flex-wrap: wrap;
}

:where(.install-packet-driver-actions) {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  flex-shrink: 0;
}

:where(.install-mode-card) {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  padding: 12px;
  border-radius: var(--radius-md, 8px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.1));
  background: var(--bg-surface, #131518);
  color: var(--ink-primary, #F3F4F6);
  text-align: left;
  cursor: pointer;
  min-width: 0;
  box-sizing: border-box;
  font: inherit;
  transition: var(--transition-colors, color 120ms ease, background-color 120ms ease, border-color 120ms ease);
}

:where(.install-mode-card:hover:not(:disabled)) {
  background: var(--bg-surface-hover, #21252D);
  border-color: var(--border-strong, rgba(255, 255, 255, 0.22));
}

:where(.install-mode-card[aria-checked="true"]) {
  background: var(--accent-subtle, rgba(59, 130, 246, 0.14));
  border-color: var(--accent-border, rgba(59, 130, 246, 0.32));
}

:where(.install-mode-card[aria-checked="true"]:hover:not(:disabled)) {
  background: var(--accent-subtle-hover, rgba(59, 130, 246, 0.2));
  border-color: var(--accent-border, rgba(59, 130, 246, 0.32));
}

:where(.install-mode-card:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: var(--focus-ring-offset, 2px);
}

:where(.install-mode-card:disabled) {
  opacity: 0.55;
  cursor: not-allowed;
}

:where(.install-mode-card__top) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 6px;
  width: 100%;
  min-width: 0;
}

:where(.install-mode-card__title-wrap) {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

:where(.install-mode-card__radio) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  border-radius: 9999px;
  border: 1.5px solid var(--border-control, #5E687B);
  flex-shrink: 0;
  box-sizing: border-box;
  transition: border-color 120ms ease;
}

:where(.install-mode-card[aria-checked="true"] .install-mode-card__radio) {
  border-color: var(--accent-fg, #60A5FA);
}

:where(.install-mode-card[aria-checked="true"] .install-mode-card__radio)::after {
  content: "";
  width: 8px;
  height: 8px;
  border-radius: 9999px;
  background: var(--accent-fg, #60A5FA);
}

:where(.install-mode-card__title) {
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-semibold, 600);
  line-height: 1.3;
  color: var(--ink-primary, #F3F4F6);
  white-space: nowrap;
}

:where(.install-mode-card__desc) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  line-height: 1.45;
  color: var(--ink-secondary, #A1A6B0);
}

:where(.install-elevation-note) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  line-height: 1.45;
  color: var(--ink-tertiary, #949BA8);
}

/* Wintun missing strip */
:where(.install-callout) {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 11px 13px;
  border-radius: var(--radius-md, 8px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.1));
  background: var(--bg-surface-subtle, #171A1F);
  min-width: 0;
  box-sizing: border-box;
}

:where(.install-callout--accent) {
  border-color: var(--accent-border, rgba(59, 130, 246, 0.32));
  background: var(--accent-subtle, rgba(59, 130, 246, 0.14));
}

:where(.install-callout--warn) {
  border-color: var(--status-warning-border, rgba(255, 159, 10, 0.28));
  border-left: 3px solid var(--status-amber, #FF9F0A);
  background: var(--status-warning-bg, rgba(255, 159, 10, 0.12));
}

:where(.install-callout--success) {
  border-color: var(--status-success-border, rgba(48, 209, 88, 0.28));
  border-left: 3px solid var(--status-green, #30D158);
  background: var(--status-success-bg, rgba(48, 209, 88, 0.12));
}

:where(.install-callout--info) {
  border-color: var(--border-default, rgba(255, 255, 255, 0.14));
  border-left: 3px solid var(--accent, #2563EB);
  background: var(--bg-surface-subtle, #171A1F);
}

:where(.install-callout__head) {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

:where(.install-callout__copy) {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  flex: 1 1 220px;
}

:where(.install-callout__title) {
  margin: 0;
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-semibold, 600);
  line-height: 1.35;
  color: var(--ink-primary, #F3F4F6);
}

:where(.install-callout__desc) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  line-height: 1.45;
  color: var(--ink-secondary, #A1A6B0);
}

:where(.install-callout__feedback) {
  margin: 2px 0 0;
  font-size: var(--text-xs, 11px);
  font-weight: var(--weight-medium, 500);
  line-height: 1.4;
  color: var(--status-warning-fg, #FF9F0A);
}

:where(.install-callout__feedback--error) {
  color: var(--status-danger-fg, #FF6961);
}

:where(.install-callout__feedback--success) {
  color: var(--status-success-fg, #30D158);
}

/* Indeterminate progress track */
:where(.install-progress) {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

:where(.install-progress__track) {
  position: relative;
  width: 100%;
  height: 3px;
  border-radius: 9999px;
  background: var(--border-subtle, rgba(255, 255, 255, 0.1));
  overflow: hidden;
}

:where(.install-progress__bar) {
  position: absolute;
  top: 0;
  left: 0;
  width: 38%;
  height: 100%;
  border-radius: 9999px;
  background: var(--accent, #2563EB);
  animation: vdpi-install-indeterminate 1.25s cubic-bezier(0.4, 0, 0.2, 1) infinite;
}

:where(.install-progress__label) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  line-height: 1.4;
  color: var(--ink-secondary, #A1A6B0);
}

/* Inline error recovery banner */
:where(.install-error) {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--radius-md, 8px);
  border: 1px solid var(--status-danger-border, rgba(255, 69, 58, 0.28));
  border-left: 3px solid var(--status-crimson, #FF453A);
  background: var(--status-danger-bg, rgba(255, 69, 58, 0.12));
  color: var(--ink-primary, #F3F4F6);
  min-width: 0;
  box-sizing: border-box;
}

:where(.install-error--cancelled) {
  border-color: var(--status-warning-border, rgba(255, 159, 10, 0.28));
  border-left: 3px solid var(--status-amber, #FF9F0A);
  background: var(--status-warning-bg, rgba(255, 159, 10, 0.12));
}

:where(.install-error__top) {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

:where(.install-error__head) {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  min-width: 0;
  flex: 1 1 auto;
}

:where(.install-error__icon) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--status-danger-fg, #FF6961);
  margin-top: 2px;
  flex-shrink: 0;
}

:where(.install-error--cancelled .install-error__icon) {
  color: var(--status-warning-fg, #FF9F0A);
}

:where(.install-error__copy) {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}

:where(.install-error__title) {
  margin: 0;
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-semibold, 600);
  line-height: 1.35;
  color: var(--ink-primary, #F3F4F6);
}

:where(.install-error__msg) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  line-height: 1.45;
  color: var(--ink-secondary, #A1A6B0);
  word-break: break-word;
}

:where(.install-error__dismiss) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border: 0;
  border-radius: var(--radius-sm, 6px);
  background: transparent;
  color: var(--ink-secondary, #A1A6B0);
  cursor: pointer;
  flex-shrink: 0;
}

:where(.install-error__dismiss:hover) {
  background: var(--bg-surface-hover, rgba(255, 255, 255, 0.08));
  color: var(--ink-primary, #F3F4F6);
}

:where(.install-error__dismiss:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 1px;
}

/* Collapsible "What gets installed" details */
:where(.install-details) {
  border-top: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  background: var(--bg-surface-subtle, rgba(255, 255, 255, 0.02));
}

:where(.install-details__trigger) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  padding: 10px 16px;
  border: 0;
  background: transparent;
  color: var(--ink-secondary, #A1A6B0);
  font: inherit;
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-medium, 500);
  cursor: pointer;
  text-align: left;
  transition: var(--transition-colors, color 120ms ease, background-color 120ms ease);
}

:where(.install-details__trigger:hover) {
  color: var(--ink-primary, #F3F4F6);
  background: var(--bg-surface-hover, rgba(255, 255, 255, 0.04));
}

:where(.install-details__trigger:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: -2px;
}

:where(.install-details__list) {
  margin: 0;
  padding: 0 16px 12px 32px;
  display: flex;
  flex-direction: column;
  gap: 5px;
  font-size: var(--text-sm, 12px);
  line-height: 1.45;
  color: var(--ink-secondary, #A1A6B0);
}

/* Installed status key-value grid */
:where(.install-meta-grid) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 14px;
  min-width: 0;
}

:where(.install-meta-item) {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

:where(.install-meta-label) {
  font-size: var(--text-xs, 11px);
  font-weight: var(--weight-medium, 500);
  color: var(--ink-tertiary, #949BA8);
  letter-spacing: 0.02em;
}

:where(.install-meta-value) {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-medium, 500);
  color: var(--ink-primary, #F3F4F6);
  min-width: 0;
}

:where(.install-meta-segmented) {
  align-self: flex-start;
  margin-top: 2px;
}

:where(.install-meta-hint) {
  margin: 4px 0 0;
  font-size: var(--text-xs, 11px);
  line-height: 1.4;
  color: var(--status-warning-fg, #FF9F0A);
}

:where(.install-meta-path) {
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: var(--text-xs, 11px);
  line-height: 1.45;
  color: var(--ink-secondary, #A1A6B0);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  min-width: 0;
}

/* Paths list rows */
:where(.install-path-list) {
  display: flex;
  flex-direction: column;
}

:where(.install-path-row) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 11px 16px;
  border-bottom: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  min-width: 0;
}

:where(.install-path-row:last-child) {
  border-bottom: none;
}

:where(.install-path-row__copy) {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1 1 auto;
}

:where(.install-path-row__label) {
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-medium, 500);
  color: var(--ink-primary, #F3F4F6);
}

:where(.install-loading) {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 18px 16px;
  font-size: var(--text-sm, 12px);
  color: var(--ink-secondary, #A1A6B0);
}

:where([data-theme="light"] .install-mode-card) {
  background: var(--bg-surface, #FFFFFF);
}

:where([data-theme="light"] .install-mode-card[aria-checked="true"]) {
  background: var(--accent-subtle, rgba(0, 102, 204, 0.1));
  border-color: var(--accent-border, rgba(0, 102, 204, 0.28));
}

[data-theme="light"] .install-mode-card[aria-checked="true"] .pill-accent {
  background: var(--bg-surface, #FFFFFF);
}

@media (prefers-color-scheme: light) {
  :where(:root:not([data-theme="dark"]) .install-mode-card) {
    background: var(--bg-surface, #FFFFFF);
  }
  :where(:root:not([data-theme="dark"]) .install-mode-card[aria-checked="true"]) {
    background: var(--accent-subtle, rgba(0, 102, 204, 0.1));
    border-color: var(--accent-border, rgba(0, 102, 204, 0.28));
  }
  :root:not([data-theme="dark"]) .install-mode-card[aria-checked="true"] .pill-accent {
    background: var(--bg-surface, #FFFFFF);
  }
}

@media (prefers-reduced-motion: reduce) {
  :where(.install-progress__bar) {
    animation: none;
    width: 100%;
    opacity: 0.5;
  }
}
`;

function ensureStyles(): void {
  if (typeof document === "undefined") return;
  if (document.getElementById(STYLE_ID)) return;
  const style = document.createElement("style");
  style.id = STYLE_ID;
  style.textContent = SCOPED_STYLES;
  document.head.appendChild(style);
}

function formatVersionLabel(version: string | null | undefined): string | null {
  if (!version) return null;
  const trimmed = version.trim();
  if (!trimmed) return null;
  return /^[vV]/.test(trimmed) ? `v${trimmed.slice(1)}` : `v${trimmed}`;
}

function sanitizeExternalUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function isWintunHashMismatch(message: string | null | undefined): boolean {
  if (!message) return false;
  return WINTUN_HASH_PATTERN.test(message.trim());
}

function resolveCliVersionRelation(
  status: DesktopStatusSnapshot | null,
  installedVersion: string | null,
  bundledVersion: string | null,
  bundledMissing: boolean,
): CliVersionRelation {
  if (status?.cliVersionRelation) {
    return status.cliVersionRelation;
  }
  if (bundledMissing) {
    return "bundled_missing";
  }
  if (!status || status.serviceState === "not_installed") {
    return "not_installed";
  }
  const cmp = compareSemver(installedVersion, bundledVersion);
  if (cmp === null) return "unknown";
  if (cmp < 0) return "upgrade_available";
  if (cmp > 0) return "newer_installed";
  return "up_to_date";
}

function stringArraysEqual(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function areAppUpdateProgressEqual(
  a: AppUpdateProgress | null | undefined,
  b: AppUpdateProgress | null | undefined,
): boolean {
  if (a === b) {
    return true;
  }
  if (!a || !b) {
    return false;
  }
  return (
    a.stage === b.stage &&
    a.downloadedBytes === b.downloadedBytes &&
    a.totalBytes === b.totalBytes &&
    a.percent === b.percent &&
    a.message === b.message
  );
}

function arePacketDriverProgressEqual(
  a: PacketDriverProgress | null | undefined,
  b: PacketDriverProgress | null | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.stage === b.stage &&
    a.downloadedBytes === b.downloadedBytes &&
    a.totalBytes === b.totalBytes &&
    a.percent === b.percent &&
    a.message === b.message
  );
}

function areInstallationPropsEqual(
  prev: Readonly<InstallationViewProps>,
  next: Readonly<InstallationViewProps>,
): boolean {
  if (
    prev.checkingUpdates !== next.checkingUpdates ||
    prev.busyAction !== next.busyAction ||
    !areAppUpdateProgressEqual(
      prev.appUpdateProgress,
      next.appUpdateProgress,
    ) ||
    !arePacketDriverProgressEqual(
      prev.packetDriverProgress,
      next.packetDriverProgress,
    ) ||
    prev.onInstallService !== next.onInstallService ||
    prev.onSwitchEngine !== next.onSwitchEngine ||
    prev.offerWinDivertRemovalOnSwitch !== next.offerWinDivertRemovalOnSwitch ||
    prev.winDivertRemovalAvailable !== next.winDivertRemovalAvailable ||
    prev.onUpgradeService !== next.onUpgradeService ||
    prev.onRepairService !== next.onRepairService ||
    prev.onUninstallService !== next.onUninstallService ||
    prev.onProvisionWintun !== next.onProvisionWintun ||
    prev.onInstallPacketDriver !== next.onInstallPacketDriver ||
    prev.onRemovePacketDriver !== next.onRemovePacketDriver ||
    prev.onResetNetwork !== next.onResetNetwork ||
    prev.onCheckUpdates !== next.onCheckUpdates ||
    prev.onInstallAppUpdate !== next.onInstallAppUpdate ||
    prev.onOpenReleaseUrl !== next.onOpenReleaseUrl ||
    prev.onOpenAppFolder !== next.onOpenAppFolder ||
    prev.onRefreshStatus !== next.onRefreshStatus ||
    prev.onClearInstallError !== next.onClearInstallError ||
    prev.onNavigate !== next.onNavigate ||
    prev.onModalOpenChange !== next.onModalOpenChange
  ) {
    return false;
  }

  if (prev.settings?.engine !== next.settings?.engine) {
    return false;
  }

  const prevErr = prev.installError;
  const nextErr = next.installError;
  if (prevErr !== nextErr) {
    if (
      !prevErr ||
      !nextErr ||
      prevErr.kind !== nextErr.kind ||
      prevErr.message !== nextErr.message ||
      prevErr.attemptedEngine !== nextErr.attemptedEngine ||
      prevErr.operation !== nextErr.operation
    ) {
      return false;
    }
  }

  const prevUpd = prev.updateInfo;
  const nextUpd = next.updateInfo;
  if (prevUpd !== nextUpd) {
    if (
      !prevUpd ||
      !nextUpd ||
      prevUpd.hasUpdate !== nextUpd.hasUpdate ||
      prevUpd.currentVersion !== nextUpd.currentVersion ||
      prevUpd.latestVersion !== nextUpd.latestVersion ||
      prevUpd.releaseUrl !== nextUpd.releaseUrl ||
      prevUpd.selfUpdateSupported !== nextUpd.selfUpdateSupported ||
      prevUpd.selfUpdateReason !== nextUpd.selfUpdateReason ||
      prevUpd.assetName !== nextUpd.assetName ||
      !stringArraysEqual(prevUpd.releaseNotes, nextUpd.releaseNotes)
    ) {
      return false;
    }
  }

  const prevStatus = prev.status;
  const nextStatus = next.status;
  if (prevStatus === nextStatus) {
    return true;
  }
  if (!prevStatus || !nextStatus) {
    return false;
  }

  return (
    prevStatus.platform === nextStatus.platform &&
    prevStatus.serviceState === nextStatus.serviceState &&
    prevStatus.installedVersion === nextStatus.installedVersion &&
    prevStatus.bundledEngineVersion === nextStatus.bundledEngineVersion &&
    prevStatus.configuredEngine === nextStatus.configuredEngine &&
    prevStatus.cliVersionRelation === nextStatus.cliVersionRelation &&
    prevStatus.canInstallFromBundle === nextStatus.canInstallFromBundle &&
    prevStatus.liveVersionStale === nextStatus.liveVersionStale &&
    prevStatus.pendingOperation === nextStatus.pendingOperation &&
    prevStatus.runningFromReadonlyDmg === nextStatus.runningFromReadonlyDmg &&
    prevStatus.configPath === nextStatus.configPath &&
    prevStatus.logsDir === nextStatus.logsDir &&
    prevStatus.live?.running === nextStatus.live?.running &&
    prevStatus.live?.engine === nextStatus.live?.engine &&
    prevStatus.live?.version === nextStatus.live?.version &&
    prevStatus.wintun.required === nextStatus.wintun.required &&
    prevStatus.wintun.ready === nextStatus.wintun.ready &&
    prevStatus.wintun.message === nextStatus.wintun.message &&
    prevStatus.packetDriver?.supported === nextStatus.packetDriver?.supported &&
    prevStatus.packetDriver?.backend === nextStatus.packetDriver?.backend &&
    prevStatus.packetDriver?.requiresDriverDownload ===
      nextStatus.packetDriver?.requiresDriverDownload &&
    prevStatus.packetDriver?.installed === nextStatus.packetDriver?.installed &&
    prevStatus.packetDriver?.verified === nextStatus.packetDriver?.verified &&
    prevStatus.packetDriver?.driverActive ===
      nextStatus.packetDriver?.driverActive &&
    prevStatus.packetDriver?.anticheatWarning ===
      nextStatus.packetDriver?.anticheatWarning &&
    prevStatus.packetDriver?.version === nextStatus.packetDriver?.version &&
    prevStatus.packetDriver?.message === nextStatus.packetDriver?.message
  );
}

function InstallationViewComponent({
  status,
  settings,
  updateInfo,
  checkingUpdates,
  appUpdateProgress,
  packetDriverProgress,
  busyAction,
  installError,
  onInstallService,
  onSwitchEngine,
  offerWinDivertRemovalOnSwitch,
  winDivertRemovalAvailable = true,
  onUpgradeService,
  onRepairService,
  onUninstallService,
  onProvisionWintun,
  onInstallPacketDriver,
  onRemovePacketDriver,
  onResetNetwork,
  onCheckUpdates,
  onInstallAppUpdate,
  onOpenReleaseUrl,
  onOpenAppFolder,
  onRefreshStatus,
  onClearInstallError,
  onNavigate,
  onModalOpenChange,
}: InstallationViewProps) {
  const { lang } = useLang();
  const idPrefix = useId();
  const mountedRef = useRef(true);
  const proxyRadioRef = useRef<HTMLButtonElement>(null);
  const tunRadioRef = useRef<HTMLButtonElement>(null);
  const packetRadioRef = useRef<HTMLButtonElement>(null);
  const primaryInstallBtnRef = useRef<HTMLButtonElement>(null);
  const engineHeadingRef = useRef<HTMLHeadingElement>(null);
  const userSelectedEngineRef = useRef(false);
  const confirmInFlightRef = useRef(false);
  const openingReleaseRef = useRef(false);
  const recheckingWintunRef = useRef(false);
  const provisioningWintunRef = useRef(false);
  const wintunFeedbackTimerRef = useRef<number | null>(null);
  const prevServiceStateRef = useRef<ServiceState | undefined>(
    status?.serviceState,
  );

  const [selectedEngine, setSelectedEngine] = useState<EngineMode>(
    () => status?.configuredEngine ?? settings?.engine ?? "tun",
  );
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [confirmRepairOpen, setConfirmRepairOpen] = useState(false);
  const [confirmUninstallOpen, setConfirmUninstallOpen] = useState(false);
  const [pendingSwitchEngine, setPendingSwitchEngine] =
    useState<EngineMode | null>(null);
  const [recheckingWintun, setRecheckingWintun] = useState(false);
  const [provisioningWintun, setProvisioningWintun] = useState(false);
  const [wintunProvisionError, setWintunProvisionError] = useState<string | null>(null);
  const [wintunRecheckFeedback, setWintunRecheckFeedback] =
    useState<WintunRecheckFeedbackKind | null>(null);
  const [wintunRecheckDoneSeq, setWintunRecheckDoneSeq] = useState(0);
  const [recheckingBundle, setRecheckingBundle] = useState(false);
  const [openingRelease, setOpeningRelease] = useState(false);
  const [showPostInstallCallout, setShowPostInstallCallout] = useState(false);

  useEffect(() => {
    ensureStyles();
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (
        wintunFeedbackTimerRef.current !== null &&
        typeof window !== "undefined"
      ) {
        window.clearTimeout(wintunFeedbackTimerRef.current);
        wintunFeedbackTimerRef.current = null;
      }
    };
  }, []);

  const platform = status?.platform ?? "windows";
  const serviceState = status?.serviceState;
  const isNotInstalled = serviceState === "not_installed";
  const isInstalled = serviceState === "running" || serviceState === "stopped";
  const isProtectionRunning = Boolean(status?.live?.running);
  const isServiceActive = Boolean(
    status?.live?.running || serviceState === "running",
  );

  useEffect(() => {
    const prev = prevServiceStateRef.current;
    if (
      prev === "not_installed" &&
      (serviceState === "running" || serviceState === "stopped")
    ) {
      setShowPostInstallCallout(true);
    } else if (serviceState === "not_installed") {
      setShowPostInstallCallout(false);
      if (prev !== undefined && prev !== "not_installed") {
        userSelectedEngineRef.current = false;
      }
    }
    prevServiceStateRef.current = serviceState;
  }, [serviceState]);

  useEffect(() => {
    if (userSelectedEngineRef.current) return;
    const preferred = status?.configuredEngine ?? settings?.engine;
    if (preferred) {
      setSelectedEngine(preferred);
    }
  }, [isNotInstalled, status?.configuredEngine, settings?.engine]);

  useEffect(() => {
    if (serviceState === "not_installed") {
      setConfirmRepairOpen(false);
      setConfirmUninstallOpen(false);
      setPendingSwitchEngine(null);
    }
  }, [serviceState]);

  const modalOpenRef = useRef(false);
  const hasOpenModal =
    pendingSwitchEngine !== null || confirmRepairOpen || confirmUninstallOpen;
  useEffect(() => {
    if (modalOpenRef.current !== hasOpenModal) {
      modalOpenRef.current = hasOpenModal;
      onModalOpenChange?.(hasOpenModal);
    }
  }, [hasOpenModal, onModalOpenChange]);

  useEffect(() => {
    return () => {
      if (modalOpenRef.current) {
        modalOpenRef.current = false;
        onModalOpenChange?.(false);
      }
    };
  }, [onModalOpenChange]);

  const bundledRaw = status?.bundledEngineVersion?.trim() || null;
  const installedRaw =
    status?.installedVersion?.trim() ||
    (serviceState === "running" ? status?.live?.version?.trim() || null : null);
  const liveRaw = status?.live?.version?.trim() || null;

  const bundledDisplay = formatVersionLabel(bundledRaw);
  const installedDisplay = formatVersionLabel(installedRaw);
  const liveDisplay = formatVersionLabel(liveRaw);

  const bundledMissing =
    status?.canInstallFromBundle === false ||
    status?.cliVersionRelation === "bundled_missing";

  const relation = resolveCliVersionRelation(
    status,
    installedRaw,
    bundledRaw,
    bundledMissing,
  );

  const isUpgradeAvailable =
    isInstalled && relation === "upgrade_available" && !bundledMissing;
  const isNewerInstalled = isInstalled && relation === "newer_installed";
  const isRepairNeeded = isInstalled && relation === "repair_needed";
  const isUnknownRelation = isInstalled && relation === "unknown";
  const liveVersionStale = Boolean(
    isInstalled && status?.liveVersionStale && installedDisplay && liveDisplay,
  );
  const runningFromReadonlyDmg = Boolean(status?.runningFromReadonlyDmg);

  const activeEngine: EngineMode =
    status?.live?.engine ??
    status?.configuredEngine ??
    settings?.engine ??
    "tun";
  const configuredEngine = status?.configuredEngine ?? settings?.engine;
  const engineSwitchValue: EngineMode = configuredEngine ?? activeEngine;
  const isEngineEffective = (engine: EngineMode): boolean =>
    (!status?.live || status.live.engine === engine) &&
    configuredEngine === engine;

  useEffect(() => {
    if (
      pendingSwitchEngine !== null &&
      (((!status?.live || status.live.engine === pendingSwitchEngine) &&
        configuredEngine === pendingSwitchEngine) ||
        !isServiceActive)
    ) {
      setPendingSwitchEngine(null);
    }
  }, [configuredEngine, isServiceActive, pendingSwitchEngine, status?.live]);

  const normalizedBusy = busyAction?.trim().toLowerCase() ?? null;
  const pendingOp = status?.pendingOperation ?? null;
  const effectiveBusy = normalizedBusy ?? pendingOp;

  const isInstalling =
    pendingOp === "installing" ||
    normalizedBusy === "install" ||
    normalizedBusy === "install-service" ||
    normalizedBusy === "installing";
  const isUpgrading =
    pendingOp === "upgrading" ||
    normalizedBusy === "upgrade" ||
    normalizedBusy === "upgrade-service" ||
    normalizedBusy === "upgrading";
  const isRepairing =
    pendingOp === "repairing" ||
    normalizedBusy === "repair" ||
    normalizedBusy === "repair-service" ||
    normalizedBusy === "repairing";
  const isUninstalling =
    pendingOp === "uninstalling" ||
    normalizedBusy === "uninstall" ||
    normalizedBusy === "uninstall-service" ||
    normalizedBusy === "uninstalling";
  const isSwitchingEngine =
    pendingOp === "switching_engine" ||
    (normalizedBusy !== null && normalizedBusy.startsWith("switch-engine"));
  const isResettingNetwork =
    pendingOp === "resetting_network" ||
    effectiveBusy === "reset-network" ||
    effectiveBusy === "resetting_network";
  const isDownloadingPacketDriver =
    pendingOp === "installing_packet_driver" ||
    normalizedBusy === "install-packet-driver" ||
    normalizedBusy === "installing_packet_driver";
  const isRemovingPacketDriver =
    pendingOp === "removing_packet_driver" ||
    normalizedBusy === "remove-packet-driver" ||
    normalizedBusy === "removing_packet_driver";

  const isAnyServiceBusy = Boolean(
    normalizedBusy || pendingOp || isResettingNetwork || provisioningWintun,
  );

  const packetDriver = status?.packetDriver ?? null;
  const packetModeSupported =
    packetDriver?.supported !== false && platform !== "macos";
  const isLinuxPacketBackend =
    platform === "linux" || packetDriver?.backend === "nfqueue";
  const packetDriverVersion = packetDriver?.version?.trim() || "2.2.2-A";
  const packetDriverInstalled = Boolean(packetDriver?.installed);
  const packetDriverVerified = Boolean(packetDriver?.verified);
  const packetDriverActive = Boolean(packetDriver?.driverActive);
  const packetDriverAnticheatWarn = Boolean(
    packetDriver?.anticheatWarning ?? platform === "windows",
  );

  const wintunNotReady = Boolean(
    platform === "windows" && status && !status.wintun.ready,
  );
  const wintunInvalid = Boolean(
    wintunNotReady && isWintunHashMismatch(status?.wintun.message),
  );

  const setupNeedsWintun = Boolean(
    isNotInstalled && selectedEngine === "tun" && wintunNotReady,
  );
  const showSetupWintunWarning =
    setupNeedsWintun || Boolean(isNotInstalled && wintunNotReady && onProvisionWintun);
  const showInstalledWintunWarning = Boolean(
    isInstalled && wintunNotReady && (activeEngine === "tun" || onProvisionWintun),
  );
  const tunSwitchBlocked = Boolean(
    wintunNotReady && activeEngine !== "tun",
  );

  const scheduleClearWintunFeedback = () => {
    if (typeof window === "undefined") return;
    if (wintunFeedbackTimerRef.current !== null) {
      window.clearTimeout(wintunFeedbackTimerRef.current);
    }
    wintunFeedbackTimerRef.current = window.setTimeout(() => {
      if (mountedRef.current) {
        setWintunRecheckFeedback(null);
      }
      wintunFeedbackTimerRef.current = null;
    }, 6000);
  };

  useEffect(() => {
    if (wintunRecheckDoneSeq === 0) return;
    if (status?.wintun.ready) {
      setWintunRecheckFeedback("ready");
    } else if (wintunInvalid) {
      setWintunRecheckFeedback("still_invalid");
    } else {
      setWintunRecheckFeedback("still_missing");
    }
    scheduleClearWintunFeedback();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wintunRecheckDoneSeq]);

  const installDisabled =
    !status || isAnyServiceBusy || bundledMissing || setupNeedsWintun;

  const repairDisabled =
    !status ||
    isAnyServiceBusy ||
    isNewerInstalled ||
    bundledMissing ||
    isUnknownRelation;

  const repairDisabledTitle = isNewerInstalled
    ? tInstallation(lang, "repairDisabledNewerHint")
    : bundledMissing
      ? tInstallation(lang, "repairDisabledBundleHint")
      : isUnknownRelation
        ? tInstallation(lang, "repairDisabledUnknownHint")
        : undefined;

  const retryOperation: "install" | "upgrade" | "repair" = isNotInstalled
    ? "install"
    : installError?.operation === "repair"
      ? "repair"
      : installError?.operation === "upgrade"
        ? "upgrade"
        : isUpgradeAvailable
          ? "upgrade"
          : "repair";

  const retryDisabled =
    retryOperation === "install"
      ? installDisabled
      : retryOperation === "upgrade"
        ? isAnyServiceBusy || bundledMissing
        : repairDisabled;

  const safeReleaseUrl = sanitizeExternalUrl(updateInfo?.releaseUrl);
  const showReleaseCard = Boolean(updateInfo?.hasUpdate);

  const cleanedReleaseNotes = useMemo(
    () =>
      (updateInfo?.releaseNotes ?? [])
        .map((note) =>
          scrubUrlsInText(note.trim().replace(/^[-*•]\s+/, "").trim()),
        )
        .filter((note) => note.length > 0),
    [updateInfo?.releaseNotes],
  );

  const elevationNote =
    platform === "windows"
      ? tInstallation(lang, "elevationWindows")
      : selectedEngine === "proxy"
        ? tInstallation(lang, "elevationUnixProxy")
        : platform === "macos"
          ? tInstallation(lang, "elevationMacTun")
          : tInstallation(lang, "elevationLinuxTun");

  const installingProgressText =
    platform === "windows"
      ? tInstallation(lang, "progressInstallingWindows")
      : selectedEngine === "tun" || selectedEngine === "packet"
        ? platform === "macos"
          ? tInstallation(lang, "progressInstallingMacTun")
          : tInstallation(lang, "progressInstallingLinuxTun")
        : tInstallation(lang, "progressInstalling");

  const activeProgressText = isInstalling
    ? installingProgressText
    : isUpgrading
      ? tInstallation(lang, "progressUpgrading")
      : isRepairing
        ? tInstallation(lang, "progressRepairing")
        : isUninstalling
          ? tInstallation(lang, "progressUninstalling")
          : isSwitchingEngine
            ? tInstallation(lang, "progressSwitchingEngine")
            : null;

  const engineSwitchOptions = useMemo<readonly SegmentedOption<EngineMode>[]>(() => {
    const options: SegmentedOption<EngineMode>[] = [
      {
        value: "tun",
        label: tInstallation(lang, "switchEngineTun"),
        disabled: tunSwitchBlocked,
      },
      {
        value: "proxy",
        label: tInstallation(lang, "switchEngineProxy"),
      },
    ];
    if (packetModeSupported) {
      options.push({
        value: "packet",
        label: tInstallation(lang, "switchEnginePacket"),
      });
    }
    return options;
  }, [lang, packetModeSupported, tunSwitchBlocked]);

  const switchEngineAdminNote =
    platform === "windows"
      ? tInstallation(lang, "switchEngineAdminWindows")
      : platform === "macos"
        ? tInstallation(lang, "switchEngineAdminMac")
        : pendingSwitchEngine === "tun" || pendingSwitchEngine === "packet"
          ? tInstallation(lang, "switchEngineAdminLinux")
          : "";

  const selectEngineChoice = (next: EngineMode) => {
    userSelectedEngineRef.current = true;
    setSelectedEngine(next);
    if (next !== "tun") {
      setWintunRecheckFeedback(null);
    }
  };

  const handleStartInstall = (engineToUse: EngineMode = selectedEngine) => {
    if (isAnyServiceBusy || bundledMissing) return;
    if (
      engineToUse === "tun" &&
      platform === "windows" &&
      status &&
      !status.wintun.ready
    ) {
      return;
    }
    setWintunRecheckFeedback(null);
    onClearInstallError();
    void onInstallService(engineToUse);
  };

  const focusEngineRadio = (mode: EngineMode) => {
    if (mode === "tun") {
      tunRadioRef.current?.focus();
    } else if (mode === "packet") {
      packetRadioRef.current?.focus();
    } else {
      proxyRadioRef.current?.focus();
    }
  };

  const handleRadioKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    current: EngineMode,
  ) => {
    const modes: EngineMode[] = packetModeSupported
      ? ["tun", "proxy", "packet"]
      : ["tun", "proxy"];
    const currentIdx = Math.max(0, modes.indexOf(current));

    if (event.key === "ArrowRight" || event.key === "ArrowDown") {
      event.preventDefault();
      const next = modes[(currentIdx + 1) % modes.length];
      selectEngineChoice(next);
      focusEngineRadio(next);
      return;
    }

    if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
      event.preventDefault();
      const next = modes[(currentIdx - 1 + modes.length) % modes.length];
      selectEngineChoice(next);
      focusEngineRadio(next);
      return;
    }

    if (event.key === "Home") {
      event.preventDefault();
      const first = modes[0];
      selectEngineChoice(first);
      focusEngineRadio(first);
      return;
    }

    if (event.key === "End") {
      event.preventDefault();
      const last = modes[modes.length - 1];
      selectEngineChoice(last);
      focusEngineRadio(last);
      return;
    }

    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      selectEngineChoice(current);
    }
  };

  const handleRequestSwitchEngine = (nextEngine: EngineMode) => {
    if (
      !onSwitchEngine ||
      isAnyServiceBusy ||
      isEngineEffective(nextEngine)
    ) {
      return;
    }
    if (nextEngine === "tun" && wintunNotReady) {
      return;
    }
    if (nextEngine === "packet" || offerWinDivertRemovalOnSwitch) {
      // App owns the confirmations for entering Packet Mode or leaving it with WinDivert installed.
      onClearInstallError();
      void onSwitchEngine(nextEngine);
      return;
    }
    if (isServiceActive) {
      setPendingSwitchEngine(nextEngine);
      return;
    }
    onClearInstallError();
    void onSwitchEngine(nextEngine);
  };

  const handleConfirmSwitchEngine = async () => {
    const target = pendingSwitchEngine;
    if (
      !target ||
      !onSwitchEngine ||
      isAnyServiceBusy ||
      confirmInFlightRef.current
    ) {
      return;
    }
    confirmInFlightRef.current = true;
    setPendingSwitchEngine(null);
    onClearInstallError();
    try {
      await onSwitchEngine(target);
    } finally {
      confirmInFlightRef.current = false;
    }
  };

  const handleRecheckWintun = async () => {
    if (recheckingWintunRef.current || isAnyServiceBusy) return;
    recheckingWintunRef.current = true;
    setRecheckingWintun(true);
    setWintunRecheckFeedback(null);
    try {
      await onRefreshStatus();
      if (mountedRef.current) {
        setWintunRecheckDoneSeq((prev) => prev + 1);
      }
    } catch {
      if (mountedRef.current) {
        setWintunRecheckFeedback("error");
        scheduleClearWintunFeedback();
      }
    } finally {
      recheckingWintunRef.current = false;
      if (mountedRef.current) {
        setRecheckingWintun(false);
      }
    }
  };

  const handleProvisionWintun = async () => {
    if (
      !onProvisionWintun || !wintunNotReady || isAnyServiceBusy ||
      recheckingWintunRef.current || provisioningWintunRef.current
    ) return;
    provisioningWintunRef.current = true;
    setProvisioningWintun(true);
    setWintunProvisionError(null);
    setWintunRecheckFeedback(null);
    const fallback = lang === "tr"
      ? "Wintun hazırlanamadı. Proxy modunu kullanabilir veya tekrar deneyebilirsiniz."
      : "Could not prepare Wintun. You can use Proxy mode or retry.";
    try {
      const result = await onProvisionWintun();
      if (result.ok) {
        await onRefreshStatus();
        if (mountedRef.current) setWintunRecheckDoneSeq((prev) => prev + 1);
      } else if (mountedRef.current) {
        const message = result.message?.trim();
        setWintunProvisionError(message
          ? localizeActionMessage(lang, scrubUrlsInText(message))
          : fallback);
      }
    } catch {
      if (mountedRef.current) setWintunProvisionError(fallback);
    } finally {
      provisioningWintunRef.current = false;
      if (mountedRef.current) setProvisioningWintun(false);
    }
  };

  const handleRecheckBundle = async () => {
    if (recheckingBundle || isAnyServiceBusy) return;
    setRecheckingBundle(true);
    try {
      await onRefreshStatus();
    } catch {
      // Refresh errors surface through AppShell's status banner.
    } finally {
      if (mountedRef.current) {
        setRecheckingBundle(false);
      }
    }
  };

  const handleOpenRelease = async (url: string) => {
    if (openingReleaseRef.current) return;
    openingReleaseRef.current = true;
    setOpeningRelease(true);
    try {
      await onOpenReleaseUrl(url);
    } finally {
      openingReleaseRef.current = false;
      if (mountedRef.current) {
        setOpeningRelease(false);
      }
    }
  };

  const handleConfirmRepair = async () => {
    if (isAnyServiceBusy || confirmInFlightRef.current) return;
    confirmInFlightRef.current = true;
    try {
      await onRepairService();
    } finally {
      confirmInFlightRef.current = false;
      if (mountedRef.current) {
        setConfirmRepairOpen(false);
      }
    }
  };

  const handleConfirmUninstall = async () => {
    if (isAnyServiceBusy || confirmInFlightRef.current) return;
    confirmInFlightRef.current = true;
    try {
      await onUninstallService();
    } finally {
      confirmInFlightRef.current = false;
      if (mountedRef.current) {
        setConfirmUninstallOpen(false);
      }
    }
  };

  const handleRetryFromError = () => {
    if (retryDisabled) return;
    if (retryOperation === "install") {
      handleStartInstall(selectedEngine);
    } else if (retryOperation === "upgrade") {
      onClearInstallError();
      void onUpgradeService();
    } else if (!repairDisabled) {
      onClearInstallError();
      void onRepairService();
    }
  };

  const handleTryProxyInstead = () => {
    if (isAnyServiceBusy || bundledMissing) return;
    selectEngineChoice("proxy");
    onClearInstallError();
    void onInstallService("proxy");
  };

  const handleDismissError = () => {
    onClearInstallError();
    const primaryBtn = primaryInstallBtnRef.current;
    if (isNotInstalled && primaryBtn && !primaryBtn.disabled) {
      primaryBtn.focus();
      return;
    }
    engineHeadingRef.current?.focus();
  };

  const wintunFeedbackText =
    wintunRecheckFeedback === "still_invalid"
      ? tInstallation(lang, "wintunStillInvalid")
      : wintunRecheckFeedback === "still_missing"
        ? tInstallation(lang, "wintunStillMissing")
        : wintunRecheckFeedback === "ready"
          ? tInstallation(lang, "wintunRecheckReady")
          : wintunRecheckFeedback === "error"
            ? tInstallation(lang, "wintunRecheckError")
            : null;

  const renderWintunCallout = (allowSwitchToProxy: boolean) => (
    <div className="install-callout install-callout--warn" role="status">
      <div className="install-callout__head">
        <div className="install-callout__copy">
          <p className="install-callout__title">
            {wintunInvalid
              ? tInstallation(lang, "wintunInvalidTitle")
              : tInstallation(lang, "wintunMissingTitle")}
          </p>
          <p className="install-callout__desc">
            {onProvisionWintun
              ? tInstallation(lang, "wintunProvisionDesc")
              : tInstallation(lang, wintunInvalid ? "wintunInvalidDesc" : "wintunMissingDesc")}
          </p>
          {wintunProvisionError ? (
            <p className="install-callout__feedback install-callout__feedback--error" role="alert">
              {wintunProvisionError}
            </p>
          ) : null}
          {wintunFeedbackText ? (
            <p
              className={
                wintunRecheckFeedback === "error"
                  ? "install-callout__feedback install-callout__feedback--error"
                  : wintunRecheckFeedback === "ready"
                    ? "install-callout__feedback install-callout__feedback--success"
                    : "install-callout__feedback"
              }
              aria-live="polite"
            >
              {wintunFeedbackText}
            </p>
          ) : null}
        </div>
      </div>
      <div className="install-actions-group">
        {onProvisionWintun ? (
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={isAnyServiceBusy || recheckingWintun}
            aria-busy={provisioningWintun || pendingOp === "provisioning_wintun"}
            onClick={() => void handleProvisionWintun()}
          >
            {provisioningWintun ? <span className="spinner" aria-hidden="true" /> : null}
            <span>{provisioningWintun
              ? lang === "tr" ? "Wintun hazırlanıyor…" : "Preparing Wintun…"
              : lang === "tr" ? "Doğrulanmış Wintun'u indir" : "Download verified Wintun"}</span>
          </button>
        ) : null}
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={() => {
            void onOpenAppFolder("app");
          }}
        >
          <IconFolder size={13} />
          <span>{tInstallation(lang, "btnOpenAppFolder")}</span>
        </button>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={recheckingWintun || isAnyServiceBusy}
          aria-busy={recheckingWintun}
          onClick={() => {
            void handleRecheckWintun();
          }}
        >
          {recheckingWintun ? (
            <span className="spinner" aria-hidden="true" />
          ) : (
            <IconRefresh size={13} />
          )}
          <span>
            {recheckingWintun
              ? tInstallation(lang, "btnRechecking")
              : tInstallation(lang, "btnRecheckWintun")}
          </span>
        </button>
        {allowSwitchToProxy && onSwitchEngine ? (
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={isAnyServiceBusy}
            onClick={() => handleRequestSwitchEngine("proxy")}
          >
            <span>{tInstallation(lang, "btnSwitchToProxy")}</span>
          </button>
        ) : null}
      </div>
    </div>
  );

  const renderErrorBanner = () => {
    if (!installError) return null;

    const isCancelled = installError.kind === "cancelled";
    const isWintunHashErr =
      installError.kind === "wintun" &&
      (wintunInvalid || isWintunHashMismatch(installError.message));

    const errorTitle = isCancelled
      ? installError.operation === "upgrade"
        ? tInstallation(lang, "errorTitleCancelledUpgrade")
        : installError.operation === "repair"
          ? tInstallation(lang, "errorTitleCancelledRepair")
          : tInstallation(lang, "errorTitleCancelled")
      : installError.kind === "wintun"
        ? tInstallation(lang, "errorTitleWintun")
        : installError.kind === "antivirus"
          ? tInstallation(lang, "errorTitleAntivirus")
          : tInstallation(lang, "errorTitleGeneric");

    const errorHint = isCancelled
      ? installError.operation === "upgrade"
        ? tInstallation(lang, "errorHintCancelledUpgrade")
        : installError.operation === "repair"
          ? tInstallation(lang, "errorHintCancelledRepair")
          : tInstallation(lang, "errorHintCancelled")
      : installError.kind === "wintun"
        ? isWintunHashErr
          ? tInstallation(lang, "errorHintWintunInvalid")
          : tInstallation(lang, "errorHintWintun")
        : installError.kind === "antivirus"
          ? tInstallation(lang, "errorHintAntivirus")
          : null;

    const scrubbedMessage = scrubUrlsInText(installError.message.trim());
    const showTryProxy =
      isNotInstalled &&
      !bundledMissing &&
      (installError.attemptedEngine === "tun" ||
        installError.kind === "wintun" ||
        selectedEngine === "tun");

    return (
      <div
        className={
          isCancelled ? "install-error install-error--cancelled" : "install-error"
        }
        role={isCancelled ? "status" : "alert"}
      >
        <div className="install-error__top">
          <div className="install-error__head">
            <span className="install-error__icon" aria-hidden="true">
              <IconAlert size={16} />
            </span>
            <div className="install-error__copy">
              <p className="install-error__title">{errorTitle}</p>
              {scrubbedMessage ? (
                <p className="install-error__msg">{scrubbedMessage}</p>
              ) : null}
              {errorHint ? (
                <p className="install-error__msg">{errorHint}</p>
              ) : null}
            </div>
          </div>

          <button
            type="button"
            className="install-error__dismiss"
            aria-label={tInstallation(lang, "btnDismissError")}
            onClick={handleDismissError}
          >
            <IconClose size={14} />
          </button>
        </div>

        <div className="install-actions-group">
          {showTryProxy ? (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={isAnyServiceBusy}
              onClick={handleTryProxyInstead}
            >
              <span>{tInstallation(lang, "btnTryProxyInstead")}</span>
            </button>
          ) : null}

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={retryDisabled}
            onClick={handleRetryFromError}
          >
            <IconRefresh size={13} />
            <span>{tInstallation(lang, "btnRetry")}</span>
          </button>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => {
              void onOpenAppFolder("app");
            }}
          >
            <IconFolder size={13} />
            <span>{tInstallation(lang, "btnOpenAppFolder")}</span>
          </button>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => onNavigate("diagnostics")}
          >
            <IconDiagnostics size={13} />
            <span>{tInstallation(lang, "btnOpenDiagnostics")}</span>
          </button>

          {onResetNetwork &&
          (installError.kind === "antivirus" ||
            installError.kind === "generic") ? (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={isAnyServiceBusy}
              aria-busy={isResettingNetwork}
              onClick={() => {
                void onResetNetwork();
              }}
            >
              {isResettingNetwork ? (
                <span className="spinner" aria-hidden="true" />
              ) : (
                <IconRefresh size={13} />
              )}
              <span>
                {isResettingNetwork
                  ? tInstallation(lang, "btnResettingNetwork")
                  : tInstallation(lang, "btnResetNetwork")}
              </span>
            </button>
          ) : null}
        </div>
      </div>
    );
  };

  const renderProgressTrack = () => {
    if (!activeProgressText) return null;
    return (
      <div className="install-progress" aria-live="polite" role="status">
        <div className="install-progress__track" aria-hidden="true">
          <div className="install-progress__bar" />
        </div>
        <p className="install-progress__label">{activeProgressText}</p>
      </div>
    );
  };

  const installedBadge = isUpgradeAvailable
    ? {
        className: "pill pill-accent",
        label: tInstallation(lang, "badgeUpgradeAvailable"),
        showCheck: false,
      }
    : isRepairNeeded
      ? {
          className: "pill pill-warn",
          label: tInstallation(lang, "badgeRepairNeeded"),
          showCheck: false,
        }
      : bundledMissing
        ? {
            className: "pill pill-warn",
            label: tInstallation(lang, "badgeBundleMissing"),
            showCheck: false,
          }
        : isNewerInstalled
          ? {
              className: "pill pill-neutral",
              label: tInstallation(lang, "badgeNewerInstalled"),
              showCheck: false,
            }
          : relation === "up_to_date"
            ? {
                className: "pill pill-success",
                label: tInstallation(lang, "badgeUpToDate"),
                showCheck: true,
              }
            : {
                className: "pill pill-neutral",
                label: tInstallation(lang, "badgeVersionUnknown"),
                showCheck: false,
              };

  const engineHeadingId = `${idPrefix}-engine-heading`;
  const detailsPanelId = `${idPrefix}-what-gets-installed`;
  const engineGroupLabelId = `${idPrefix}-engine-group-label`;
  const proxyTitleId = `${idPrefix}-mode-proxy-title`;
  const proxyDescId = `${idPrefix}-mode-proxy-desc`;
  const tunTitleId = `${idPrefix}-mode-tun-title`;
  const tunDescId = `${idPrefix}-mode-tun-desc`;
  const packetTitleId = `${idPrefix}-mode-packet-title`;
  const packetDescId = `${idPrefix}-mode-packet-desc`;
  const installedEngineLabelId = `${idPrefix}-installed-engine-mode-label`;
  const installedEngineHintId = `${idPrefix}-installed-engine-mode-hint`;

  const whatGetsInstalledItems = [
    platform === "windows"
      ? tInstallation(lang, "detailsItemBinaryWin")
      : tInstallation(lang, "detailsItemBinaryUnix"),
    platform === "windows"
      ? tInstallation(lang, "detailsItemServiceWin")
      : platform === "macos"
        ? tInstallation(lang, "detailsItemServiceMac")
        : tInstallation(lang, "detailsItemServiceLinux"),
    tInstallation(lang, "detailsItemConfig"),
    tInstallation(lang, "detailsItemUninstall"),
  ];

  return (
    <div className="view-stack view-installation">
      <header className="view-header">
        <div className="view-header-text">
          <h1 className="view-title">{tInstallation(lang, "title")}</h1>
          <p className="view-subtitle">{tInstallation(lang, "subtitle")}</p>
        </div>
      </header>

      {/* 1. App Release Update Card */}
      {showReleaseCard && updateInfo ? (
        <section
          className="install-card"
          aria-labelledby={`${idPrefix}-release-heading`}
        >
          <div className="install-card__header">
            <div className="install-card__heading">
              <span className="install-card__icon" aria-hidden="true">
                <IconRefresh size={16} />
              </span>
              <h2
                id={`${idPrefix}-release-heading`}
                className="install-card__title"
              >
                {tInstallation(lang, "releaseCardTitle")}
              </h2>
            </div>
            <span className="pill pill-accent">
              {tInstallation(lang, "releaseCardBadge")}
            </span>
          </div>

          <div className="install-card__body">
            <div className="install-release-version">
              <span>
                {tInstallation(lang, "releaseVersionSummary", {
                  current:
                    formatVersionLabel(updateInfo.currentVersion) ??
                    updateInfo.currentVersion,
                  latest:
                    formatVersionLabel(updateInfo.latestVersion) ??
                    updateInfo.latestVersion,
                })}
              </span>
            </div>

            {cleanedReleaseNotes.length > 0 ? (
              <ul className="install-release-notes">
                {cleanedReleaseNotes.map((note, idx) => (
                  <li key={`${idx}-${note}`}>{note}</li>
                ))}
              </ul>
            ) : null}

            {appUpdateProgress &&
            (busyAction === "install-app-update" ||
              busyAction === "updating_app" ||
              appUpdateProgress.stage === "restarting") ? (
              <div
                className="app-update-progress"
                role="status"
                aria-live="polite"
                data-testid="installation-app-update-progress"
              >
                <div className="app-update-progress__meta">
                  <span className="app-update-progress__stage">
                    {appUpdateProgress.stage === "checking"
                      ? tInstallation(lang, "appUpdateStageChecking")
                      : appUpdateProgress.stage === "downloading"
                        ? tInstallation(lang, "appUpdateStageDownloading")
                        : appUpdateProgress.stage === "verifying"
                          ? tInstallation(lang, "appUpdateStageVerifying")
                          : appUpdateProgress.stage === "extracting"
                            ? tInstallation(lang, "appUpdateStageExtracting")
                            : appUpdateProgress.stage === "installing"
                              ? tInstallation(lang, "appUpdateStageInstalling")
                              : appUpdateProgress.stage === "restarting"
                                ? tInstallation(
                                    lang,
                                    "appUpdateStageRestarting",
                                  )
                                : tInstallation(lang, "appUpdateStageFailed")}
                  </span>
                  {appUpdateProgress.stage === "downloading" &&
                  appUpdateProgress.totalBytes !== null &&
                  appUpdateProgress.totalBytes > 0 ? (
                    <span className="app-update-progress__stats">
                      {`${
                        appUpdateProgress.percent !== null
                          ? Math.max(0, Math.min(100, appUpdateProgress.percent))
                          : Math.min(
                              100,
                              Math.floor(
                                (appUpdateProgress.downloadedBytes * 100) /
                                  appUpdateProgress.totalBytes,
                              ),
                            )
                      }% · ${formatBytes(appUpdateProgress.downloadedBytes)} / ${formatBytes(appUpdateProgress.totalBytes)}`}
                    </span>
                  ) : appUpdateProgress.stage === "downloading" &&
                    appUpdateProgress.downloadedBytes > 0 ? (
                    <span className="app-update-progress__stats">
                      {formatBytes(appUpdateProgress.downloadedBytes)}
                    </span>
                  ) : null}
                </div>
                <div
                  className="app-update-progress__track"
                  role="progressbar"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={
                    appUpdateProgress.stage === "downloading" &&
                    appUpdateProgress.percent !== null
                      ? appUpdateProgress.percent
                      : undefined
                  }
                >
                  <div
                    className={
                      appUpdateProgress.stage === "downloading" &&
                      appUpdateProgress.percent !== null
                        ? "app-update-progress__fill"
                        : "app-update-progress__fill app-update-progress__fill--indeterminate"
                    }
                    style={
                      appUpdateProgress.stage === "downloading" &&
                      appUpdateProgress.percent !== null
                        ? {
                            width: `${Math.max(0, Math.min(100, appUpdateProgress.percent))}%`,
                          }
                        : undefined
                    }
                  />
                </div>
              </div>
            ) : updateInfo.selfUpdateSupported &&
              !runningFromReadonlyDmg &&
              onInstallAppUpdate ? (
              <p className="update-prompt-fallback-hint">
                {tInstallation(lang, "appUpdateVerifiedHint")}
              </p>
            ) : updateInfo.selfUpdateReason?.trim() &&
              !runningFromReadonlyDmg ? (
              <p className="update-prompt-fallback-hint">
                {localizeActionMessage(
                  lang,
                  scrubUrlsInText(updateInfo.selfUpdateReason.trim()),
                )}
              </p>
            ) : null}
          </div>

          <div className="install-card__footer">
            <div className="install-actions-group">
              {updateInfo.selfUpdateSupported &&
              !runningFromReadonlyDmg &&
              onInstallAppUpdate ? (
                <>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busyAction !== null}
                    aria-busy={
                      busyAction === "install-app-update" ||
                      busyAction === "updating_app"
                    }
                    onClick={() => {
                      void onInstallAppUpdate();
                    }}
                  >
                    {busyAction === "install-app-update" ||
                    busyAction === "updating_app" ? (
                      <span className="spinner" aria-hidden="true" />
                    ) : null}
                    <span>
                      {busyAction === "install-app-update" ||
                      busyAction === "updating_app"
                        ? tInstallation(lang, "btnUpdatingApp")
                        : tInstallation(lang, "btnUpdateAppNow")}
                    </span>
                  </button>

                  {safeReleaseUrl ? (
                    <button
                      type="button"
                      className="btn btn-secondary"
                      disabled={
                        openingRelease ||
                        busyAction === "install-app-update" ||
                        busyAction === "updating_app"
                      }
                      aria-busy={openingRelease}
                      onClick={() => {
                        void handleOpenRelease(safeReleaseUrl);
                      }}
                    >
                      {openingRelease ? (
                        <span className="spinner" aria-hidden="true" />
                      ) : null}
                      <span>{tInstallation(lang, "btnReleasePage")}</span>
                      {!openingRelease ? <IconExternal size={13} /> : null}
                    </button>
                  ) : null}
                </>
              ) : safeReleaseUrl ? (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={openingRelease}
                  aria-busy={openingRelease}
                  onClick={() => {
                    void handleOpenRelease(safeReleaseUrl);
                  }}
                >
                  {openingRelease ? (
                    <span className="spinner" aria-hidden="true" />
                  ) : null}
                  <span>{tInstallation(lang, "btnDownloadRelease")}</span>
                  {!openingRelease ? <IconExternal size={13} /> : null}
                </button>
              ) : null}

              <button
                type="button"
                className="btn btn-secondary"
                disabled={
                  checkingUpdates ||
                  busyAction === "install-app-update" ||
                  busyAction === "updating_app"
                }
                aria-busy={checkingUpdates}
                onClick={() => {
                  void onCheckUpdates(true);
                }}
              >
                {checkingUpdates ? (
                  <span className="spinner" aria-hidden="true" />
                ) : (
                  <IconRefresh size={14} />
                )}
                <span>
                  {checkingUpdates
                    ? tInstallation(lang, "btnChecking")
                    : tInstallation(lang, "btnCheckAgain")}
                </span>
              </button>
            </div>
          </div>
        </section>
      ) : null}

      {/* 2. macOS Read-only DMG Notice */}
      {runningFromReadonlyDmg ? (
        <InlineBanner
          tone="info"
          title={tInstallation(lang, "dmgNoticeTitle")}
          description={tInstallation(lang, "dmgNoticeDesc")}
        />
      ) : null}

      {/* 3. Missing Bundled Engine Warning */}
      {bundledMissing ? (
        <InlineBanner
          tone="warn"
          title={tInstallation(lang, "bundledMissingTitle")}
          description={tInstallation(lang, "bundledMissingDesc")}
          action={
            <>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => {
                  void onOpenAppFolder("app");
                }}
              >
                <IconFolder size={13} />
                <span>{tInstallation(lang, "btnOpenAppFolder")}</span>
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={recheckingBundle || isAnyServiceBusy}
                aria-busy={recheckingBundle}
                onClick={() => {
                  void handleRecheckBundle();
                }}
              >
                {recheckingBundle ? (
                  <span className="spinner" aria-hidden="true" />
                ) : (
                  <IconRefresh size={13} />
                )}
                <span>
                  {recheckingBundle
                    ? tInstallation(lang, "btnRechecking")
                    : tInstallation(lang, "btnRecheckWintun")}
                </span>
              </button>
              {onResetNetwork ? (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={isAnyServiceBusy}
                  aria-busy={isResettingNetwork}
                  onClick={() => {
                    void onResetNetwork();
                  }}
                >
                  {isResettingNetwork ? (
                    <span className="spinner" aria-hidden="true" />
                  ) : (
                    <IconRefresh size={13} />
                  )}
                  <span>
                    {isResettingNetwork
                      ? tInstallation(lang, "btnResettingNetwork")
                      : tInstallation(lang, "btnResetNetwork")}
                  </span>
                </button>
              ) : null}
            </>
          }
        />
      ) : null}

      {/* 4. Engine Installation & Management Card */}
      <section
        className="install-card"
        aria-labelledby={status !== null ? engineHeadingId : undefined}
      >
        {status === null ? (
          <div className="install-loading" role="status" aria-live="polite">
            <span className="spinner" aria-hidden="true" />
            <span>{tInstallation(lang, "loadingStatus")}</span>
          </div>
        ) : isNotInstalled ? (
          <>
            <div className="install-card__header">
              <div className="install-card__heading">
                <span className="install-card__icon" aria-hidden="true">
                  <IconShield size={16} />
                </span>
                <h2
                  ref={engineHeadingRef}
                  id={engineHeadingId}
                  tabIndex={-1}
                  className="install-card__title"
                >
                  {tInstallation(lang, "setupCardTitle")}
                </h2>
              </div>
              <span className="pill pill-neutral">
                {tInstallation(lang, "statusNotInstalled")}
              </span>
            </div>

            <div className="install-card__body">
              <p className="install-card__subtitle" id={engineGroupLabelId}>
                {tInstallation(lang, "setupCardSubtitle")}
              </p>

              <div
                className={
                  packetModeSupported
                    ? "install-mode-grid install-mode-grid--three"
                    : "install-mode-grid"
                }
                role="radiogroup"
                aria-label={tInstallation(lang, "engineGroupAria")}
                aria-describedby={engineGroupLabelId}
              >
                <button
                  ref={tunRadioRef}
                  type="button"
                  role="radio"
                  aria-checked={selectedEngine === "tun"}
                  aria-labelledby={tunTitleId}
                  aria-describedby={tunDescId}
                  tabIndex={selectedEngine === "tun" ? 0 : -1}
                  className="install-mode-card"
                  disabled={isAnyServiceBusy}
                  onClick={() => selectEngineChoice("tun")}
                  onKeyDown={(e) => handleRadioKeyDown(e, "tun")}
                >
                  <div className="install-mode-card__top">
                    <span className="install-mode-card__title-wrap">
                      <span
                        className="install-mode-card__radio"
                        aria-hidden="true"
                      />
                      <span
                        id={tunTitleId}
                        className="install-mode-card__title"
                      >
                        {tInstallation(lang, "engineTunTitle")}
                      </span>
                    </span>
                    <span className="pill pill-accent">
                      {tInstallation(lang, "engineTunBadge")}
                    </span>
                  </div>
                  <p id={tunDescId} className="install-mode-card__desc">
                    {tInstallation(lang, "engineTunDesc")}
                  </p>
                </button>

                <button
                  ref={proxyRadioRef}
                  type="button"
                  role="radio"
                  aria-checked={selectedEngine === "proxy"}
                  aria-labelledby={proxyTitleId}
                  aria-describedby={proxyDescId}
                  tabIndex={selectedEngine === "proxy" ? 0 : -1}
                  className="install-mode-card"
                  disabled={isAnyServiceBusy}
                  onClick={() => selectEngineChoice("proxy")}
                  onKeyDown={(e) => handleRadioKeyDown(e, "proxy")}
                >
                  <div className="install-mode-card__top">
                    <span className="install-mode-card__title-wrap">
                      <span
                        className="install-mode-card__radio"
                        aria-hidden="true"
                      />
                      <span
                        id={proxyTitleId}
                        className="install-mode-card__title"
                      >
                        {tInstallation(lang, "engineProxyTitle")}
                      </span>
                    </span>
                    <span className="pill pill-neutral">
                      {tInstallation(lang, "engineProxyBadge")}
                    </span>
                  </div>
                  <p id={proxyDescId} className="install-mode-card__desc">
                    {tInstallation(lang, "engineProxyDesc")}
                  </p>
                </button>

                {packetModeSupported ? (
                  <button
                    ref={packetRadioRef}
                    type="button"
                    role="radio"
                    aria-checked={selectedEngine === "packet"}
                    aria-labelledby={packetTitleId}
                    aria-describedby={packetDescId}
                    tabIndex={selectedEngine === "packet" ? 0 : -1}
                    className="install-mode-card"
                    data-testid="install-mode-packet"
                    disabled={isAnyServiceBusy}
                    onClick={() => selectEngineChoice("packet")}
                    onKeyDown={(e) => handleRadioKeyDown(e, "packet")}
                  >
                    <div className="install-mode-card__top">
                      <span className="install-mode-card__title-wrap">
                        <span
                          className="install-mode-card__radio"
                          aria-hidden="true"
                        />
                        <span
                          id={packetTitleId}
                          className="install-mode-card__title"
                        >
                          {tInstallation(lang, "enginePacketTitle")}
                        </span>
                      </span>
                      <span className="pill pill-warn">
                        {tInstallation(lang, "enginePacketBadge")}
                      </span>
                    </div>
                    <p id={packetDescId} className="install-mode-card__desc">
                      {tInstallation(lang, "enginePacketDesc")}
                    </p>
                  </button>
                ) : null}
              </div>

              {showSetupWintunWarning ? (
                renderWintunCallout(false)
              ) : wintunRecheckFeedback === "ready" && wintunFeedbackText ? (
                <div
                  className="install-callout install-callout--success"
                  role="status"
                  aria-live="polite"
                >
                  <p className="install-callout__desc">{wintunFeedbackText}</p>
                </div>
              ) : null}

              <div className="install-setup-cta">
                <p className="install-elevation-note">{elevationNote}</p>

                <div className="install-actions-group">
                  <button
                    ref={primaryInstallBtnRef}
                    type="button"
                    className="btn btn-primary"
                    disabled={installDisabled}
                    aria-busy={isInstalling}
                    onClick={() => handleStartInstall(selectedEngine)}
                  >
                    {isInstalling ? (
                      <span className="spinner" aria-hidden="true" />
                    ) : (
                      <IconShield size={14} />
                    )}
                    <span>
                      {isInstalling
                        ? tInstallation(lang, "btnInstalling")
                        : tInstallation(lang, "btnInstallAndProtect")}
                    </span>
                  </button>
                </div>
              </div>

              {renderProgressTrack()}
              {renderErrorBanner()}
            </div>

            <div className="install-details">
              <button
                type="button"
                className="install-details__trigger"
                aria-expanded={detailsOpen}
                aria-controls={detailsOpen ? detailsPanelId : undefined}
                onClick={() => setDetailsOpen((prev) => !prev)}
              >
                <span>{tInstallation(lang, "detailsToggleLabel")}</span>
                <IconChevron
                  size={14}
                  direction={detailsOpen ? "down" : "right"}
                />
              </button>
              {detailsOpen ? (
                <ul id={detailsPanelId} className="install-details__list">
                  {whatGetsInstalledItems.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          </>
        ) : (
          <>
            <div className="install-card__header">
              <div className="install-card__heading">
                <span className="install-card__icon" aria-hidden="true">
                  <IconShield size={16} />
                </span>
                <h2
                  ref={engineHeadingRef}
                  id={engineHeadingId}
                  tabIndex={-1}
                  className="install-card__title"
                >
                  {tInstallation(lang, "engineCardTitle")}
                </h2>
              </div>
              <span className={installedBadge.className}>
                {installedBadge.showCheck ? <IconCheck size={11} /> : null}
                <span>{installedBadge.label}</span>
              </span>
            </div>

            <div className="install-card__body">
              {/* Post-install success callout */}
              {showPostInstallCallout ? (
                <div
                  className="install-callout install-callout--success"
                  role="status"
                  aria-live="polite"
                >
                  <div className="install-callout__head">
                    <div className="install-callout__copy">
                      <p className="install-callout__title">
                        {serviceState === "running" || isProtectionRunning
                          ? tInstallation(lang, "postInstallActiveTitle")
                          : tInstallation(lang, "postInstallReadyTitle")}
                      </p>
                      <p className="install-callout__desc">
                        {serviceState === "running" || isProtectionRunning
                          ? tInstallation(lang, "postInstallActiveDesc")
                          : tInstallation(lang, "postInstallReadyDesc")}
                      </p>
                    </div>
                    <button
                      type="button"
                      className="install-error__dismiss"
                      aria-label={tInstallation(lang, "btnDismissNotice")}
                      onClick={() => {
                        setShowPostInstallCallout(false);
                        engineHeadingRef.current?.focus();
                      }}
                    >
                      <IconClose size={14} />
                    </button>
                  </div>
                  <div className="install-actions-group">
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => onNavigate("overview")}
                    >
                      <span>{tInstallation(lang, "btnGoToOverview")}</span>
                    </button>
                  </div>
                </div>
              ) : null}

              {/* Installed TUN mode Wintun warning */}
              {showInstalledWintunWarning ? (
                renderWintunCallout(activeEngine === "tun")
              ) : wintunRecheckFeedback === "ready" && wintunFeedbackText ? (
                <div
                  className="install-callout install-callout--success"
                  role="status"
                  aria-live="polite"
                >
                  <p className="install-callout__desc">{wintunFeedbackText}</p>
                </div>
              ) : null}
              {/* Bundled Engine Upgrade Callout */}
              {isUpgradeAvailable && bundledDisplay ? (
                <div className="install-callout install-callout--accent">
                  <div className="install-callout__head">
                    <div className="install-callout__copy">
                      <p className="install-callout__title">
                        {tInstallation(lang, "upgradeBannerTitle", {
                          version: bundledDisplay,
                        })}
                      </p>
                      <p className="install-callout__desc">
                        {tInstallation(lang, "upgradeBannerDesc", {
                          installed:
                            installedDisplay ??
                            tInstallation(lang, "valueUnknown"),
                          bundled: bundledDisplay,
                        })}
                      </p>
                    </div>
                  </div>
                  <div className="install-actions-group">
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={isAnyServiceBusy}
                      aria-busy={isUpgrading}
                      onClick={() => {
                        onClearInstallError();
                        void onUpgradeService();
                      }}
                    >
                      {isUpgrading ? (
                        <span className="spinner" aria-hidden="true" />
                      ) : (
                        <IconRefresh size={14} />
                      )}
                      <span>
                        {isUpgrading
                          ? tInstallation(lang, "btnUpdatingEngine")
                          : tInstallation(lang, "btnUpdateEngine", {
                              version: bundledDisplay,
                            })}
                      </span>
                    </button>
                  </div>
                </div>
              ) : null}

              {/* Repair Needed Callout */}
              {isRepairNeeded && !bundledMissing ? (
                <div
                  className="install-callout install-callout--warn"
                  role="status"
                >
                  <div className="install-callout__copy">
                    <p className="install-callout__title">
                      {tInstallation(lang, "repairNeededTitle")}
                    </p>
                    <p className="install-callout__desc">
                      {tInstallation(lang, "repairNeededDesc")}
                    </p>
                  </div>
                  <div className="install-actions-group">
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={repairDisabled}
                      aria-busy={isRepairing}
                      onClick={() => setConfirmRepairOpen(true)}
                    >
                      {isRepairing ? (
                        <span className="spinner" aria-hidden="true" />
                      ) : (
                        <IconRefresh size={13} />
                      )}
                      <span>
                        {isRepairing
                          ? tInstallation(lang, "btnRepairing")
                          : tInstallation(lang, "btnRepairReinstall")}
                      </span>
                    </button>
                  </div>
                </div>
              ) : null}

              {/* Live Version Stale Notice */}
              {liveVersionStale && installedDisplay && liveDisplay ? (
                <div
                  className="install-callout install-callout--warn"
                  role="status"
                >
                  <div className="install-callout__copy">
                    <p className="install-callout__title">
                      {tInstallation(lang, "liveStaleTitle")}
                    </p>
                    <p className="install-callout__desc">
                      {tInstallation(lang, "liveStaleDesc", {
                        installed: installedDisplay,
                        live: liveDisplay,
                      })}
                    </p>
                  </div>
                </div>
              ) : null}

              {/* Newer Installed Downgrade Protection Notice */}
              {isNewerInstalled ? (
                <div
                  className="install-callout install-callout--info"
                  role="status"
                >
                  <div className="install-callout__copy">
                    <p className="install-callout__title">
                      {tInstallation(lang, "newerInstalledTitle")}
                    </p>
                    <p className="install-callout__desc">
                      {tInstallation(lang, "newerInstalledDesc", {
                        installed:
                          installedDisplay ??
                          tInstallation(lang, "valueUnknown"),
                        bundled:
                          bundledDisplay ??
                          tInstallation(lang, "valueUnavailable"),
                      })}
                    </p>
                  </div>
                </div>
              ) : null}

              {renderProgressTrack()}
              {renderErrorBanner()}

              {/* Installed Status Grid */}
              <div className="install-meta-grid">
                <div className="install-meta-item">
                  <span className="install-meta-label">
                    {tInstallation(lang, "metaInstalledEngine")}
                  </span>
                  <span className="install-meta-value mono tabular-nums">
                    {installedDisplay ?? tInstallation(lang, "valueUnknown")}
                  </span>
                </div>

                <div className="install-meta-item">
                  <span className="install-meta-label">
                    {tInstallation(lang, "metaBundledEngine")}
                  </span>
                  <span className="install-meta-value mono tabular-nums">
                    {bundledDisplay ?? tInstallation(lang, "valueUnavailable")}
                  </span>
                </div>

                <div className="install-meta-item">
                  <span
                    id={installedEngineLabelId}
                    className="install-meta-label"
                  >
                    {tInstallation(lang, "metaEngineMode")}
                  </span>
                  {onSwitchEngine ? (
                    <>
                      <SegmentedControl<EngineMode>
                        size="sm"
                        className="install-meta-segmented"
                        options={engineSwitchOptions}
                        value={engineSwitchValue}
                        disabled={isAnyServiceBusy}
                        ariaLabelledBy={installedEngineLabelId}
                        ariaDescribedBy={
                          tunSwitchBlocked ? installedEngineHintId : undefined
                        }
                        onChange={handleRequestSwitchEngine}
                      />
                      {tunSwitchBlocked ? (
                        <p
                          id={installedEngineHintId}
                          className="install-meta-hint"
                        >
                          {wintunInvalid
                            ? tInstallation(lang, "switchEngineWintunInvalid")
                            : tInstallation(lang, "switchEngineWintunMissing")}
                        </p>
                      ) : null}
                    </>
                  ) : (
                    <span className="install-meta-value">
                      {activeEngine === "tun"
                        ? tInstallation(lang, "engineLabelTun")
                        : activeEngine === "packet"
                          ? tInstallation(lang, "engineLabelPacket")
                          : tInstallation(lang, "engineLabelProxy")}
                    </span>
                  )}
                </div>

                <div className="install-meta-item">
                  <span className="install-meta-label">
                    {tInstallation(lang, "metaServiceState")}
                  </span>
                  <span className="install-meta-value">
                    <span
                      className={`status-dot status-dot-sm ${
                        serviceState === "running"
                          ? "status-dot-active"
                          : "status-dot-idle"
                      }`}
                      aria-hidden="true"
                    />
                    <span>
                      {serviceState === "running"
                        ? tInstallation(lang, "serviceLabelRunning")
                        : tInstallation(lang, "serviceLabelStopped")}
                    </span>
                  </span>
                </div>
              </div>
            </div>

            <div className="install-card__footer">
              <div className="install-actions-group">
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={repairDisabled}
                  aria-busy={isRepairing}
                  title={repairDisabledTitle}
                  onClick={() => setConfirmRepairOpen(true)}
                >
                  {isRepairing ? (
                    <span className="spinner" aria-hidden="true" />
                  ) : (
                    <IconRefresh size={14} />
                  )}
                  <span>
                    {isRepairing
                      ? tInstallation(lang, "btnRepairing")
                      : tInstallation(lang, "btnRepairReinstall")}
                  </span>
                </button>

                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={checkingUpdates || isAnyServiceBusy}
                  aria-busy={checkingUpdates}
                  onClick={() => {
                    void onCheckUpdates(true);
                  }}
                >
                  {checkingUpdates ? (
                    <span className="spinner" aria-hidden="true" />
                  ) : (
                    <IconRefresh size={14} />
                  )}
                  <span>
                    {checkingUpdates
                      ? tInstallation(lang, "btnChecking")
                      : tInstallation(lang, "btnCheckUpdates")}
                  </span>
                </button>
              </div>

              <button
                type="button"
                className="btn btn-danger install-footer-danger"
                disabled={isAnyServiceBusy}
                aria-busy={isUninstalling}
                onClick={() => setConfirmUninstallOpen(true)}
              >
                {isUninstalling ? (
                  <span className="spinner" aria-hidden="true" />
                ) : (
                  <IconTrash size={14} />
                )}
                <span>
                  {isUninstalling
                    ? tInstallation(lang, "btnUninstalling")
                    : tInstallation(lang, "btnUninstallService")}
                </span>
              </button>
            </div>
          </>
        )}
      </section>

      {/* 4b. Packet Driver Management Card (Windows / Linux only) */}
      {status !== null && packetModeSupported ? (
        <section
          className="install-card"
          aria-labelledby={`${idPrefix}-packet-driver-heading`}
          data-testid="packet-driver-card"
        >
          <div className="install-card__header">
            <div className="install-card__heading">
              <span className="install-card__icon" aria-hidden="true">
                <IconShield size={16} />
              </span>
              <h2
                id={`${idPrefix}-packet-driver-heading`}
                className="install-card__title"
              >
                {tInstallation(lang, "packetDriverSectionTitle")}
              </h2>
            </div>
            <span
              className={
                isLinuxPacketBackend
                  ? "pill pill-success"
                  : packetDriverActive
                    ? "pill pill-warn"
                    : packetDriverInstalled && packetDriverVerified
                      ? "pill pill-success"
                      : packetDriverInstalled
                        ? "pill pill-danger"
                        : "pill pill-neutral"
              }
            >
              {isLinuxPacketBackend
                ? tInstallation(lang, "packetDriverStatusNativeNfqueue")
                : packetDriverActive
                  ? tInstallation(lang, "packetDriverStatusActive")
                  : packetDriverInstalled && packetDriverVerified
                    ? tInstallation(lang, "packetDriverStatusVerified")
                    : packetDriverInstalled
                      ? tInstallation(lang, "packetDriverStatusInvalid")
                      : tInstallation(lang, "packetDriverStatusNotDownloaded")}
            </span>
          </div>

          <div className="install-path-list">
            <div className="install-path-row install-packet-driver-row">
              <div className="install-path-row__copy">
                <span className="install-path-row__label">
                  {isLinuxPacketBackend
                    ? tInstallation(lang, "packetDriverBackendLinux")
                    : tInstallation(lang, "packetDriverBackendWin", {
                        version: packetDriverVersion,
                      })}
                </span>
                <p className="install-card__subtitle">
                  {isLinuxPacketBackend
                    ? tInstallation(lang, "packetDriverStatusNativeNfqueue")
                    : packetDriverActive
                      ? tInstallation(lang, "packetDriverHintActive")
                      : packetDriverInstalled && packetDriverVerified
                        ? tInstallation(lang, "packetDriverHintVerified")
                        : tInstallation(lang, "packetDriverHintNotDownloaded")}
                </p>
                {!isLinuxPacketBackend && packetDriverAnticheatWarn ? (
                  <p className="install-packet-warn">
                    <IconAlert size={12} />
                    <span>{tInstallation(lang, "packetModalBullet2Desc")}</span>
                  </p>
                ) : null}
                {isDownloadingPacketDriver && packetDriverProgress ? (
                  <div
                    className="app-update-progress"
                    role="status"
                    aria-live="polite"
                    data-testid="packet-driver-progress"
                    style={{ marginTop: "6px" }}
                  >
                    <div className="app-update-progress__meta">
                      <span className="app-update-progress__stage">
                        {packetDriverProgress.message ||
                          tInstallation(lang, "packetDriverProgressDownloading")}
                      </span>
                      {typeof packetDriverProgress.percent === "number" ? (
                        <span className="app-update-progress__stats tabular-nums">
                          {Math.max(
                            0,
                            Math.min(100, Math.round(packetDriverProgress.percent)),
                          )}
                          %
                        </span>
                      ) : null}
                    </div>
                    <div
                      className="app-update-progress__track"
                      role="progressbar"
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={
                        typeof packetDriverProgress.percent === "number"
                          ? Math.round(packetDriverProgress.percent)
                          : undefined
                      }
                    >
                      <div
                        className={
                          typeof packetDriverProgress.percent === "number"
                            ? "app-update-progress__fill"
                            : "app-update-progress__fill app-update-progress__fill--indeterminate"
                        }
                        style={
                          typeof packetDriverProgress.percent === "number"
                            ? {
                                width: `${Math.max(0, Math.min(100, packetDriverProgress.percent))}%`,
                              }
                            : undefined
                        }
                      />
                    </div>
                  </div>
                ) : null}
              </div>

              {!isLinuxPacketBackend &&
              (onInstallPacketDriver || onRemovePacketDriver) ? (
                <div className="install-packet-driver-actions">
                  {onInstallPacketDriver &&
                  (!packetDriverInstalled || !packetDriverVerified) ? (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={isAnyServiceBusy}
                      aria-busy={isDownloadingPacketDriver}
                      data-testid="btn-download-packet-driver"
                      onClick={() => {
                        void onInstallPacketDriver();
                      }}
                    >
                      {isDownloadingPacketDriver ? (
                        <span className="spinner" aria-hidden="true" />
                      ) : null}
                      <span>
                        {isDownloadingPacketDriver
                          ? tInstallation(lang, "btnDownloadingPacketDriver")
                          : tInstallation(lang, "btnDownloadPacketDriver")}
                      </span>
                    </button>
                  ) : null}
                  {onRemovePacketDriver && packetDriverInstalled ? (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={isAnyServiceBusy || !winDivertRemovalAvailable}
                      aria-busy={isRemovingPacketDriver}
                      title={!winDivertRemovalAvailable ? tInstallation(lang, "packetDriverRemovalBlocked") : undefined}
                      data-testid="btn-remove-packet-driver"
                      onClick={() => {
                        void onRemovePacketDriver();
                      }}
                    >
                      {isRemovingPacketDriver ? (
                        <span className="spinner" aria-hidden="true" />
                      ) : (
                        <IconTrash size={13} />
                      )}
                      <span>
                        {isRemovingPacketDriver
                          ? tInstallation(lang, "btnRemovingPacketDriver")
                          : tInstallation(lang, "btnRemovePacketDriver")}
                      </span>
                    </button>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>
        </section>
      ) : null}

      {/* 5. Paths & Local Data Card */}
      <section
        className="install-card"
        aria-labelledby={`${idPrefix}-paths-heading`}
      >
        <div className="install-card__header">
          <div className="install-card__heading">
            <span className="install-card__icon" aria-hidden="true">
              <IconFolder size={16} />
            </span>
            <h2
              id={`${idPrefix}-paths-heading`}
              className="install-card__title"
            >
              {tInstallation(lang, "pathsCardTitle")}
            </h2>
          </div>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => {
              void onOpenAppFolder("app");
            }}
          >
            <IconFolder size={13} />
            <span>{tInstallation(lang, "btnAppFolder")}</span>
          </button>
        </div>

        <div className="install-path-list">
          <div className="install-path-row">
            <div className="install-path-row__copy">
              <span className="install-path-row__label">
                {tInstallation(lang, "pathConfigLabel")}
              </span>
              <span
                className="install-meta-path"
                title={status?.configPath ?? undefined}
              >
                {status?.configPath ?? "-"}
              </span>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              aria-label={tInstallation(lang, "btnOpenConfigFolderAria")}
              onClick={() => {
                void onOpenAppFolder("config");
              }}
            >
              <IconFolder size={13} />
              <span>{tInstallation(lang, "btnOpenFolder")}</span>
            </button>
          </div>

          <div className="install-path-row">
            <div className="install-path-row__copy">
              <span className="install-path-row__label">
                {tInstallation(lang, "pathLogsLabel")}
              </span>
              <span
                className="install-meta-path"
                title={status?.logsDir ?? undefined}
              >
                {status?.logsDir ?? "-"}
              </span>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              aria-label={tInstallation(lang, "btnOpenLogsFolderAria")}
              onClick={() => {
                void onOpenAppFolder("logs");
              }}
            >
              <IconFolder size={13} />
              <span>{tInstallation(lang, "btnOpenFolder")}</span>
            </button>
          </div>

          {onResetNetwork ? (
            <div className="install-path-row">
              <div className="install-path-row__copy">
                <span className="install-path-row__label">
                  {tInstallation(lang, "networkRecoveryLabel")}
                </span>
                <p className="install-card__subtitle">
                  {tInstallation(lang, "networkRecoveryDesc")}
                </p>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={isAnyServiceBusy}
                aria-busy={isResettingNetwork}
                onClick={() => {
                  void onResetNetwork();
                }}
              >
                {isResettingNetwork ? (
                  <span className="spinner" aria-hidden="true" />
                ) : (
                  <IconRefresh size={13} />
                )}
                <span>
                  {isResettingNetwork
                    ? tInstallation(lang, "btnResettingNetwork")
                    : tInstallation(lang, "btnResetNetwork")}
                </span>
              </button>
            </div>
          ) : null}
        </div>
      </section>

      {/* Engine Switch Confirm Dialog (active protection) */}
      <ConfirmDialog
        open={pendingSwitchEngine !== null}
        title={
          pendingSwitchEngine === "proxy"
            ? tInstallation(lang, "switchEngineProxyTitle")
            : pendingSwitchEngine === "packet"
              ? tInstallation(lang, "switchEnginePacketTitle")
              : tInstallation(lang, "switchEngineTunTitle")
        }
        description={
          pendingSwitchEngine === "proxy"
            ? tInstallation(lang, "switchEngineProxyDesc", {
                adminNote: switchEngineAdminNote,
              })
            : pendingSwitchEngine === "packet"
              ? tInstallation(lang, "switchEnginePacketDesc", {
                  adminNote: switchEngineAdminNote,
                })
              : tInstallation(lang, "switchEngineTunDesc", {
                  adminNote: switchEngineAdminNote,
                })
        }
        confirmLabel={
          pendingSwitchEngine === "proxy"
            ? tInstallation(lang, "switchEngineProxyConfirm")
            : pendingSwitchEngine === "packet"
              ? tInstallation(lang, "switchEnginePacketConfirm")
              : tInstallation(lang, "switchEngineTunConfirm")
        }
        cancelLabel={tInstallation(lang, "cancel")}
        onConfirm={() => {
          void handleConfirmSwitchEngine();
        }}
        onCancel={() => setPendingSwitchEngine(null)}
      />

      {/* Repair / Reinstall Confirm Dialog */}
      <ConfirmDialog
        open={confirmRepairOpen}
        title={tInstallation(lang, "repairDialogTitle")}
        description={
          bundledDisplay
            ? tInstallation(lang, "repairDialogDesc", {
                version: bundledDisplay,
              })
            : tInstallation(lang, "repairDialogDescNoVersion")
        }
        confirmLabel={
          isRepairing
            ? tInstallation(lang, "btnRepairing")
            : tInstallation(lang, "repairDialogConfirm")
        }
        cancelLabel={tInstallation(lang, "cancel")}
        busy={isRepairing}
        onConfirm={() => {
          void handleConfirmRepair();
        }}
        onCancel={() => {
          if (!isRepairing) {
            setConfirmRepairOpen(false);
          }
        }}
      />

      {/* Uninstall Service Confirm Dialog */}
      <ConfirmDialog
        open={confirmUninstallOpen}
        title={tInstallation(lang, "uninstallDialogTitle")}
        description={tInstallation(lang, "uninstallDialogDesc")}
        confirmLabel={
          isUninstalling
            ? tInstallation(lang, "btnUninstalling")
            : tInstallation(lang, "uninstallDialogConfirm")
        }
        cancelLabel={tInstallation(lang, "cancel")}
        danger
        busy={isUninstalling}
        onConfirm={() => {
          void handleConfirmUninstall();
        }}
        onCancel={() => {
          if (!isUninstalling) {
            setConfirmUninstallOpen(false);
          }
        }}
      />
    </div>
  );
}

export const InstallationView = memo(
  InstallationViewComponent,
  areInstallationPropsEqual,
);
InstallationView.displayName = "InstallationView";

export default InstallationView;
