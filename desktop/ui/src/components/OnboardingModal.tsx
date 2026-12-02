import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent,
} from "react";
import { createPortal } from "react-dom";
import {
  detectSystemLanguage,
  resolveLanguage,
  useLang,
  type ResolvedLanguage,
} from "../i18n/context";
import { tOnboarding, type OnboardingStringKey } from "../i18n/onboarding";
import { localizeActionMessage, tShell } from "../i18n/shell";
import { scrubUrlsInText } from "../lib/format";
import { acquireModalLock } from "../lib/modalLock";
import type {
  ActionResult,
  DesktopStatusSnapshot,
  EngineMode,
  LanguagePreference,
} from "../types";
import {
  BrandMark,
  IconAlert,
  IconCheck,
  IconClose,
  IconDiagnostics,
  IconDns,
  IconSplitTunnel,
  IconTray,
} from "./Icons";
import { InlineBanner } from "./InlineBanner";
import { SegmentedControl, type SegmentedOption } from "./SegmentedControl";
import { Switch } from "./Switch";

export interface OnboardingModalProps {
  open: boolean;
  status: DesktopStatusSnapshot | null;
  languagePreference: LanguagePreference;
  busyAction: string | null;
  isReplay?: boolean;
  onSelectLanguage: (lang: LanguagePreference) => void | Promise<void>;
  onRunTemporary: (engine: EngineMode) => Promise<ActionResult | void>;
  onInstallService: (engine: EngineMode) => Promise<ActionResult | void>;
  onFinish: () => void | Promise<void>;
}

type StepIndex = 0 | 1 | 2 | 3;
type LaunchMode = "run" | "install";

interface ActionErrorBannerState {
  message: string;
  attemptedEngine: EngineMode;
}

const TOTAL_STEPS = 4;

const STEP_META: ReadonlyArray<{
  index: StepIndex;
  labelKey: OnboardingStringKey;
}> = [
  { index: 0, labelKey: "stepLanguage" },
  { index: 1, labelKey: "stepHowItWorks" },
  { index: 2, labelKey: "stepControls" },
  { index: 3, labelKey: "stepStart" },
];

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

const STYLE_ID = "vdpi-onboarding-modal-styles";

const FALLBACK_STYLES = `
@keyframes vdpi-onboarding-in {
  from {
    opacity: 0;
    transform: translateY(4px) scale(0.992);
  }
  to {
    opacity: 1;
    transform: translateY(0) scale(1);
  }
}

:where(.onboarding-backdrop) {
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

:where(.onboarding-dialog) {
  width: min(680px, calc(100vw - 24px));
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
  animation: vdpi-onboarding-in var(--duration-slow, 180ms) var(--ease-standard, cubic-bezier(0.2, 0, 0, 1));
}

:where(.onboarding-dialog:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

/* Header & clickable step bar */
:where(.onboarding-header) {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px 20px 12px;
  border-bottom: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  background: var(--bg-surface, #131518);
  flex-shrink: 0;
  user-select: none;
  -webkit-user-select: none;
}

:where(.onboarding-header-top) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-width: 0;
}

:where(.onboarding-brand) {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

:where(.onboarding-brand-mark) {
  color: var(--ink-primary, #F3F4F6);
  flex-shrink: 0;
}

:where(.onboarding-wordmark) {
  font-size: var(--text-md, 14px);
  font-weight: var(--weight-semibold, 600);
  letter-spacing: var(--tracking-tight, -0.02em);
  line-height: 1;
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-header-sep) {
  width: 1px;
  height: 12px;
  background: var(--border-default, rgba(255, 255, 255, 0.14));
  flex-shrink: 0;
}

:where(.onboarding-step-counter) {
  font-family: var(--font-mono, ui-monospace, SFMono-Regular, Consolas, monospace);
  font-size: var(--text-xs, 11px);
  font-weight: var(--weight-medium, 500);
  line-height: 1;
  color: var(--ink-tertiary, #949BA8);
  font-variant-numeric: tabular-nums;
  font-feature-settings: "tnum" 1;
  white-space: nowrap;
}

:where(.onboarding-close-btn) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: var(--radius-sm, 6px);
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-secondary, #A1A6B0);
  cursor: pointer;
  flex-shrink: 0;
  transition: var(--transition-interactive);
}

:where(.onboarding-close-btn:hover:not(:disabled)) {
  background: var(--bg-surface-hover, #21252D);
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-close-btn:disabled) {
  opacity: 0.45;
  cursor: not-allowed;
}

:where(.onboarding-close-btn:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

:where(.onboarding-step-bar) {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 6px;
  width: 100%;
  min-width: 0;
}

:where(.onboarding-step-btn) {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  height: 30px;
  padding: 0 9px;
  border-radius: var(--radius-sm, 6px);
  border: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  background: var(--bg-surface-subtle, #171A1F);
  color: var(--ink-secondary, #A1A6B0);
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-medium, 500);
  line-height: 1;
  text-align: left;
  cursor: pointer;
  transition: var(--transition-interactive);
}

:where(.onboarding-step-btn:hover:not(:disabled)) {
  background: var(--bg-surface-hover, #21252D);
  border-color: var(--border-default, rgba(255, 255, 255, 0.14));
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-step-btn[data-state="active"]) {
  background: var(--bg-surface-elevated, #1B1E24);
  border-color: var(--accent-border, rgba(59, 130, 246, 0.32));
  color: var(--ink-primary, #F3F4F6);
  font-weight: var(--weight-semibold, 600);
}

:where(.onboarding-step-btn[data-state="completed"]) {
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-step-btn:disabled) {
  opacity: 0.5;
  cursor: not-allowed;
}

:where(.onboarding-step-btn:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

:where(.onboarding-step-num) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 17px;
  height: 17px;
  border-radius: var(--radius-pill, 9999px);
  border: 1px solid var(--border-default, rgba(255, 255, 255, 0.14));
  background: transparent;
  color: var(--ink-tertiary, #949BA8);
  font-family: var(--font-mono, ui-monospace, SFMono-Regular, Consolas, monospace);
  font-size: 10px;
  font-weight: var(--weight-medium, 500);
  line-height: 1;
  flex-shrink: 0;
  font-variant-numeric: tabular-nums;
  font-feature-settings: "tnum" 1;
}

:where(.onboarding-step-btn[data-state="active"] .onboarding-step-num) {
  border-color: var(--accent, #2563EB);
  background: var(--accent, #2563EB);
  color: var(--ink-on-accent, #FFFFFF);
}

:where(.onboarding-step-btn[data-state="completed"] .onboarding-step-num) {
  border-color: var(--border-strong, rgba(255, 255, 255, 0.22));
  background: var(--bg-surface-active, #282D37);
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-step-label) {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Body */
:where(.onboarding-body) {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 14px;
  box-sizing: border-box;
}

:where(.onboarding-heading-group) {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

:where(.onboarding-step-title) {
  margin: 0;
  font-size: 17px;
  font-weight: var(--weight-semibold, 600);
  line-height: 23px;
  letter-spacing: var(--tracking-tight, -0.02em);
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-step-subtitle) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-regular, 400);
  line-height: 18px;
  color: var(--ink-secondary, #A1A6B0);
}

/* Shared radio dot (WCAG 1.4.11 >= 3:1 control border when unchecked) */
:where(.onboarding-radio-dot) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 15px;
  height: 15px;
  border-radius: var(--radius-pill, 9999px);
  border: 1.5px solid var(--border-control, #6C778C);
  background: transparent;
  flex-shrink: 0;
  box-sizing: border-box;
  transition: var(--transition-colors);
}

:where([aria-checked="true"] > .onboarding-radio-dot),
:where([aria-checked="true"] .onboarding-radio-dot) {
  border-color: var(--accent, #2563EB);
}

:where([aria-checked="true"] .onboarding-radio-dot)::after {
  content: "";
  width: 7px;
  height: 7px;
  border-radius: var(--radius-pill, 9999px);
  background: var(--accent, #2563EB);
}

/* Step 1: Language cards + OS language toggle */
:where(.onboarding-lang-grid) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  width: 100%;
  min-width: 0;
}

:where(.onboarding-lang-card) {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  min-height: 112px;
  padding: 16px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface, #131518);
  color: var(--ink-primary, #F3F4F6);
  text-align: left;
  cursor: pointer;
  min-width: 0;
  box-sizing: border-box;
  transition: var(--transition-interactive);
}

:where(.onboarding-lang-card:hover:not(:disabled)) {
  background: var(--bg-surface-hover, #21252D);
  border-color: var(--border-strong, rgba(255, 255, 255, 0.22));
}

:where(.onboarding-lang-card[aria-checked="true"]) {
  background: var(--accent-subtle, rgba(59, 130, 246, 0.14));
  border-color: var(--accent-border, rgba(59, 130, 246, 0.32));
}

:where(.onboarding-lang-card:disabled) {
  opacity: 0.5;
  cursor: not-allowed;
}

:where(.onboarding-lang-card:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

:where(.onboarding-lang-card-top) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  min-height: 20px;
}

:where(.onboarding-lang-copy) {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  width: 100%;
}

:where(.onboarding-lang-name) {
  font-size: var(--text-lg, 16px);
  font-weight: var(--weight-semibold, 600);
  line-height: 22px;
  letter-spacing: -0.015em;
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-lang-sub) {
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-regular, 400);
  line-height: 17px;
  color: var(--ink-secondary, #A1A6B0);
}

:where(.onboarding-system-lang-row) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 12px 14px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface, #131518);
  min-width: 0;
}

:where(.onboarding-system-lang-copy) {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1 1 auto;
}

:where(.onboarding-system-lang-label) {
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-medium, 500);
  line-height: 18px;
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-system-lang-hint) {
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-regular, 400);
  line-height: 17px;
  color: var(--ink-tertiary, #949BA8);
}

/* Step 2: Packet-flow SVG diagram & TUN vs Proxy cards */
:where(.onboarding-diagram-frame) {
  padding: 10px 12px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface-subtle, #171A1F);
  min-width: 0;
}

:where(.onboarding-diagram-svg) {
  display: block;
  width: 100%;
  height: auto;
  max-height: 86px;
  user-select: none;
  -webkit-user-select: none;
}

:where(.onboarding-diagram-node) {
  fill: var(--bg-surface, #131518);
  stroke: var(--border-default, rgba(255, 255, 255, 0.14));
  stroke-width: 1;
}

:where(.onboarding-diagram-node-engine) {
  fill: var(--bg-surface, #131518);
  stroke: var(--border-strong, rgba(255, 255, 255, 0.22));
  stroke-width: 1;
}

:where(.onboarding-diagram-enclosure) {
  fill: none;
  stroke: var(--border-default, rgba(255, 255, 255, 0.14));
  stroke-width: 1;
  stroke-dasharray: 3 3;
}

:where(.onboarding-diagram-pill) {
  fill: var(--bg-surface-subtle, #171A1F);
  stroke: var(--border-subtle, rgba(255, 255, 255, 0.10));
  stroke-width: 1;
}

:where(.onboarding-diagram-wire) {
  stroke: var(--border-strong, rgba(255, 255, 255, 0.22));
  stroke-width: 1.25;
  fill: none;
}

:where(.onboarding-diagram-packet) {
  fill: var(--ink-secondary, #A1A6B0);
}

:where(.onboarding-diagram-glyph) {
  stroke: var(--ink-secondary, #A1A6B0);
  fill: none;
  stroke-width: 1.4;
  stroke-linecap: round;
  stroke-linejoin: round;
}

:where(.onboarding-diagram-brand) {
  fill: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-diagram-label) {
  fill: var(--ink-primary, #F3F4F6);
  font-family: var(--font-sans, "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
  font-size: 11.5px;
  font-weight: 500;
}

:where(.onboarding-diagram-label-strong) {
  fill: var(--ink-primary, #F3F4F6);
  font-family: var(--font-sans, "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
  font-size: 12px;
  font-weight: 600;
}

:where(.onboarding-diagram-pill-text) {
  fill: var(--ink-secondary, #A1A6B0);
  font-family: var(--font-sans, "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
  font-size: 10px;
  font-weight: 500;
}

:where(.onboarding-compare-grid) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  width: 100%;
  min-width: 0;
}

:where(.onboarding-compare-card) {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface, #131518);
  min-width: 0;
  box-sizing: border-box;
}

:where(.onboarding-packet-callout) {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 10px 12px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  border-left: 3px solid var(--status-warning, #FF9F0A);
  background: var(--bg-surface, #131518);
  min-width: 0;
  box-sizing: border-box;
}

:where(.onboarding-packet-desc) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-regular, 400);
  line-height: 17px;
  color: var(--ink-secondary, #A1A6B0);
}

:where(.onboarding-packet-warn) {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin: 0;
  font-size: 11.5px;
  line-height: 16px;
  color: var(--status-warning-fg, #FF9F0A);
}

:where(.onboarding-packet-warn svg) {
  margin-top: 1.5px;
  flex-shrink: 0;
}

:where(.onboarding-packet-note) {
  margin: 0;
  font-size: 11.5px;
  line-height: 16px;
  color: var(--ink-tertiary, #949BA8);
}

:where(.onboarding-compare-header) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

:where(.onboarding-card-title) {
  margin: 0;
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-semibold, 600);
  line-height: 18px;
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-bullet-list) {
  margin: 0;
  padding: 0;
  list-style: none;
  display: flex;
  flex-direction: column;
  gap: 5px;
}

:where(.onboarding-bullet-item) {
  display: flex;
  align-items: flex-start;
  gap: 7px;
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-regular, 400);
  line-height: 17px;
  color: var(--ink-secondary, #A1A6B0);
  min-width: 0;
}

:where(.onboarding-bullet-mark) {
  width: 4px;
  height: 4px;
  border-radius: var(--radius-pill, 9999px);
  background: var(--ink-tertiary, #949BA8);
  margin-top: 6.5px;
  flex-shrink: 0;
}

/* Step 3: 2x2 built-in controls grid */
:where(.onboarding-controls-grid) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  width: 100%;
  min-width: 0;
}

:where(.onboarding-control-card) {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 13px 14px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface, #131518);
  min-width: 0;
  box-sizing: border-box;
}

:where(.onboarding-control-head) {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

:where(.onboarding-control-icon) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: var(--radius-sm, 6px);
  border: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  background: var(--bg-surface-subtle, #171A1F);
  color: var(--ink-primary, #F3F4F6);
  flex-shrink: 0;
}

:where(.onboarding-control-desc) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-regular, 400);
  line-height: 17px;
  color: var(--ink-secondary, #A1A6B0);
}

/* Step 4: Engine selector, Run vs Install radio cards, Installed calm state */
:where(.onboarding-engine-bar) {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding: 10px 14px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface, #131518);
  min-width: 0;
}

:where(.onboarding-engine-bar-top) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  min-width: 0;
}

:where(.onboarding-engine-label) {
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-semibold, 600);
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-engine-hint) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  line-height: 17px;
  color: var(--ink-tertiary, #949BA8);
}

:where(.onboarding-engine-warn) {
  display: flex;
  align-items: flex-start;
  gap: 7px;
  margin: 0;
  font-size: var(--text-sm, 12px);
  line-height: 17px;
  color: var(--status-warning-fg, #FF9F0A);
}

:where(.onboarding-engine-warn svg) {
  margin-top: 2px;
  flex-shrink: 0;
}

:where(.onboarding-mode-grid) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  width: 100%;
  min-width: 0;
}

:where(.onboarding-mode-card) {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
  padding: 13px 14px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface, #131518);
  color: var(--ink-primary, #F3F4F6);
  text-align: left;
  cursor: pointer;
  min-width: 0;
  box-sizing: border-box;
  transition: var(--transition-interactive);
}

:where(.onboarding-mode-card:hover:not(:disabled)) {
  background: var(--bg-surface-hover, #21252D);
  border-color: var(--border-strong, rgba(255, 255, 255, 0.22));
}

:where(.onboarding-mode-card[aria-checked="true"]) {
  background: var(--accent-subtle, rgba(59, 130, 246, 0.14));
  border-color: var(--accent-border, rgba(59, 130, 246, 0.32));
}

:where(.onboarding-mode-card:disabled) {
  opacity: 0.5;
  cursor: not-allowed;
}

:where(.onboarding-mode-card:focus-visible) {
  outline: var(--focus-ring-width, 2px) solid var(--focus-ring-color, #60A5FA);
  outline-offset: 2px;
}

:where(.onboarding-mode-card-header) {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  min-width: 0;
}

:where(.onboarding-mode-title) {
  font-size: var(--text-base, 13px);
  font-weight: var(--weight-semibold, 600);
  line-height: 18px;
  color: var(--ink-primary, #F3F4F6);
  min-width: 0;
  flex: 1 1 auto;
}

:where(.onboarding-mode-desc) {
  margin: 0;
  font-size: var(--text-sm, 12px);
  font-weight: var(--weight-regular, 400);
  line-height: 17px;
  color: var(--ink-secondary, #A1A6B0);
}

:where(.onboarding-installed-card) {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 16px;
  border-radius: var(--radius-lg, 10px);
  border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.10));
  background: var(--bg-surface, #131518);
  min-width: 0;
}

:where(.onboarding-installed-head) {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

:where(.onboarding-installed-title) {
  margin: 0;
  font-size: var(--text-md, 14px);
  font-weight: var(--weight-semibold, 600);
  line-height: 20px;
  color: var(--ink-primary, #F3F4F6);
}

:where(.onboarding-installed-desc) {
  margin: 0;
  font-size: var(--text-base, 13px);
  line-height: 19px;
  color: var(--ink-secondary, #A1A6B0);
}

/* Footer */
:where(.onboarding-footer) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 20px;
  border-top: 1px solid var(--border-hairline, rgba(255, 255, 255, 0.07));
  background: var(--bg-surface, #131518);
  flex-shrink: 0;
  min-width: 0;
}

:where(.onboarding-footer-left),
:where(.onboarding-footer-right) {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

:where(.onboarding-footer-right) {
  margin-left: auto;
}

/* Light theme surface lift (strictly achromatic shadows) */
:where([data-theme="light"] .onboarding-lang-card),
:where([data-theme="light"] .onboarding-system-lang-row),
:where([data-theme="light"] .onboarding-compare-card),
:where([data-theme="light"] .onboarding-packet-callout),
:where([data-theme="light"] .onboarding-control-card),
:where([data-theme="light"] .onboarding-engine-bar),
:where([data-theme="light"] .onboarding-mode-card),
:where([data-theme="light"] .onboarding-installed-card) {
  box-shadow: var(--shadow-sm);
}

:where([data-theme="light"] .onboarding-step-btn[data-state="active"]) {
  background: var(--bg-surface, #FFFFFF);
  box-shadow: var(--shadow-sm);
}

@media (prefers-color-scheme: light) {
  :where(:root:not([data-theme="dark"]) .onboarding-lang-card),
  :where(:root:not([data-theme="dark"]) .onboarding-system-lang-row),
  :where(:root:not([data-theme="dark"]) .onboarding-compare-card),
  :where(:root:not([data-theme="dark"]) .onboarding-packet-callout),
  :where(:root:not([data-theme="dark"]) .onboarding-control-card),
  :where(:root:not([data-theme="dark"]) .onboarding-engine-bar),
  :where(:root:not([data-theme="dark"]) .onboarding-mode-card),
  :where(:root:not([data-theme="dark"]) .onboarding-installed-card) {
    box-shadow: var(--shadow-sm);
  }

  :where(:root:not([data-theme="dark"]) .onboarding-step-btn[data-state="active"]) {
    background: var(--bg-surface, #FFFFFF);
    box-shadow: var(--shadow-sm);
  }
}

/* Compact 760x520 viewport refinements */
@media (max-height: 580px), (max-width: 800px) {
  :where(.onboarding-backdrop) {
    padding: 10px;
  }

  :where(.onboarding-dialog) {
    max-height: calc(100vh - 20px);
  }

  :where(.onboarding-header) {
    padding: 11px 16px 10px;
    gap: 8px;
  }

  :where(.onboarding-body) {
    padding: 13px 16px;
    gap: 10px;
  }

  :where(.onboarding-footer) {
    padding: 10px 16px;
  }

  :where(.onboarding-lang-card) {
    min-height: 96px;
    padding: 13px 14px;
    gap: 10px;
  }

  :where(.onboarding-diagram-frame) {
    padding: 8px 10px;
  }

  :where(.onboarding-diagram-svg) {
    max-height: 92px;
  }

  :where(.onboarding-compare-card),
  :where(.onboarding-control-card),
  :where(.onboarding-mode-card) {
    padding: 10px 12px;
    gap: 6px;
  }
}

@media (max-width: 600px) {
  :where(.onboarding-lang-grid),
  :where(.onboarding-compare-grid),
  :where(.onboarding-controls-grid),
  :where(.onboarding-mode-grid) {
    grid-template-columns: minmax(0, 1fr);
  }

  :where(.onboarding-step-bar) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (prefers-reduced-motion: reduce) {
  :where(.onboarding-dialog) {
    animation: none;
  }

  :where(.onboarding-close-btn),
  :where(.onboarding-step-btn),
  :where(.onboarding-lang-card),
  :where(.onboarding-mode-card),
  :where(.onboarding-radio-dot) {
    transition: none;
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

function extractErrorMessage(
  lang: ResolvedLanguage,
  err: unknown,
  fallback: string,
): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return localizeActionMessage(lang, scrubUrlsInText(err.message.trim()));
  }
  if (typeof err === "string" && err.trim().length > 0) {
    return localizeActionMessage(lang, scrubUrlsInText(err.trim()));
  }
  return fallback;
}

function asActionResult(value: unknown): ActionResult | null {
  if (
    typeof value === "object" &&
    value !== null &&
    "ok" in value &&
    typeof (value as { ok?: unknown }).ok === "boolean"
  ) {
    return value as ActionResult;
  }
  return null;
}

function PacketFlowDiagram({ lang }: { lang: ResolvedLanguage }) {
  const appsLabel = tOnboarding(lang, "diagramApps");
  const engineLabel = tOnboarding(lang, "diagramEngine");
  const localLabel = tOnboarding(lang, "diagramLocal");
  const internetLabel = tOnboarding(lang, "diagramInternet");
  const ariaLabel = `${appsLabel} -> ${engineLabel} (${localLabel}) -> ${internetLabel}`;

  return (
    <div className="onboarding-diagram-frame">
      <svg
        className="onboarding-diagram-svg"
        viewBox="0 0 600 106"
        role="img"
        aria-label={ariaLabel}
      >
        {/* Node 1: Your apps */}
        <rect
          x="8"
          y="18"
          width="152"
          height="70"
          rx="8"
          className="onboarding-diagram-node"
        />
        <g transform="translate(74, 30)" className="onboarding-diagram-glyph">
          <rect x="0" y="0" width="20" height="16" rx="2.5" />
          <line x1="0" y1="5.5" x2="20" y2="5.5" />
          <line x1="3.5" y1="2.8" x2="3.6" y2="2.8" />
          <line x1="6.8" y1="2.8" x2="6.9" y2="2.8" />
        </g>
        <text
          x="84"
          y="69"
          textAnchor="middle"
          className="onboarding-diagram-label"
        >
          {appsLabel}
        </text>

        {/* Connector 1: Apps -> vdpi local */}
        <line
          x1="162"
          y1="53"
          x2="204"
          y2="53"
          className="onboarding-diagram-wire"
        />
        <rect
          x="170"
          y="48"
          width="5"
          height="2.2"
          rx="1.1"
          className="onboarding-diagram-packet"
        />
        <rect
          x="179"
          y="48"
          width="5"
          height="2.2"
          rx="1.1"
          className="onboarding-diagram-packet"
        />
        <rect
          x="188"
          y="48"
          width="5"
          height="2.2"
          rx="1.1"
          className="onboarding-diagram-packet"
        />
        <path
          d="M198 48.5 L204 53 L198 57.5"
          className="onboarding-diagram-wire"
        />

        {/* Node 2: vdpi local engine */}
        <rect
          x="208"
          y="6"
          width="184"
          height="94"
          rx="10"
          className="onboarding-diagram-enclosure"
        />
        <rect
          x="216"
          y="14"
          width="168"
          height="78"
          rx="8"
          className="onboarding-diagram-node-engine"
        />
        <g
          transform="translate(291, 21) scale(0.75)"
          className="onboarding-diagram-brand"
        >
          <path
            fillOpacity={0.55}
            d="M13.27 4.8Q13.27 2.7 14.76 4.18L20.06 9.48Q21.53 10.96 20.06 12.43L14.76 17.73Q13.27 19.22 13.27 17.12Z"
          />
          <path
            fillOpacity={1}
            d="M9.24 6.27Q10.73 4.78 10.73 6.88L10.73 19.2Q10.73 21.3 9.24 19.82L3.94 14.52Q2.47 13.04 3.94 11.57Z"
          />
        </g>
        <text
          x="300"
          y="56"
          textAnchor="middle"
          className="onboarding-diagram-label-strong"
        >
          {engineLabel}
        </text>
        <rect
          x="244"
          y="64"
          width="112"
          height="19"
          rx="9.5"
          className="onboarding-diagram-pill"
        />
        <text
          x="300"
          y="77"
          textAnchor="middle"
          className="onboarding-diagram-pill-text"
        >
          {localLabel}
        </text>

        {/* Connector 2: vdpi local -> Direct internet */}
        <line
          x1="396"
          y1="53"
          x2="438"
          y2="53"
          className="onboarding-diagram-wire"
        />
        <rect
          x="404"
          y="48"
          width="5"
          height="2.2"
          rx="1.1"
          className="onboarding-diagram-packet"
        />
        <rect
          x="413"
          y="48"
          width="5"
          height="2.2"
          rx="1.1"
          className="onboarding-diagram-packet"
        />
        <rect
          x="422"
          y="48"
          width="5"
          height="2.2"
          rx="1.1"
          className="onboarding-diagram-packet"
        />
        <path
          d="M432 48.5 L438 53 L432 57.5"
          className="onboarding-diagram-wire"
        />

        {/* Node 3: Direct internet */}
        <rect
          x="440"
          y="18"
          width="152"
          height="70"
          rx="8"
          className="onboarding-diagram-node"
        />
        <g transform="translate(507, 29)" className="onboarding-diagram-glyph">
          <circle cx="9" cy="9" r="8" />
          <ellipse cx="9" cy="9" rx="3.6" ry="8" />
          <line x1="1" y1="9" x2="17" y2="9" />
        </g>
        <text
          x="516"
          y="69"
          textAnchor="middle"
          className="onboarding-diagram-label"
        >
          {internetLabel}
        </text>
      </svg>
    </div>
  );
}

export function OnboardingModal({
  open,
  status,
  languagePreference,
  busyAction,
  isReplay = false,
  onSelectLanguage,
  onRunTemporary,
  onInstallService,
  onFinish,
}: OnboardingModalProps) {
  const idPrefix = useId();
  const { lang: contextLang, preference: contextPref } = useLang();
  const detectedSystemLang: ResolvedLanguage = detectSystemLanguage();
  const lang: ResolvedLanguage =
    languagePreference === "en" || languagePreference === "tr"
      ? languagePreference
      : contextPref !== "system"
        ? contextLang
        : resolveLanguage(languagePreference);

  const tunUnavailable = Boolean(
    status?.platform === "windows" && !status.wintun.ready,
  );
  const alreadyInstalled = Boolean(
    status && status.serviceState !== "not_installed",
  );

  const [step, setStep] = useState<StepIndex>(0);
  const [selectedEngine, setSelectedEngine] = useState<EngineMode>(() =>
    tunUnavailable ? "proxy" : "tun",
  );
  const [launchMode, setLaunchMode] = useState<LaunchMode>("run");
  const [submitting, setSubmitting] = useState<LaunchMode | null>(null);
  const [actionError, setActionError] = useState<ActionErrorBannerState | null>(
    null,
  );

  const effectiveEngine: EngineMode = tunUnavailable ? "proxy" : selectedEngine;

  const normalizedBusy = busyAction?.trim().toLowerCase() ?? null;
  const isStartingSession =
    submitting === "run" ||
    normalizedBusy === "starting_session" ||
    normalizedBusy === "start-session" ||
    normalizedBusy === "run-temporary" ||
    status?.pendingOperation === "starting_session";
  const isInstallingService =
    submitting === "install" ||
    normalizedBusy === "install-service" ||
    normalizedBusy === "installing" ||
    status?.pendingOperation === "installing";
  const isBusy =
    submitting !== null ||
    normalizedBusy !== null ||
    Boolean(status?.pendingOperation);

  const mountedRef = useRef(true);
  const dialogRef = useRef<HTMLDivElement>(null);
  const stepBtnRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const langCardRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const modeCardRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const isBusyRef = useRef(isBusy);
  const stepRef = useRef<StepIndex>(step);
  const alreadyInstalledRef = useRef(alreadyInstalled);
  const onFinishRef = useRef(onFinish);
  const executeStartRef = useRef<() => Promise<void>>(async () => {});

  isBusyRef.current = isBusy;
  stepRef.current = step;
  alreadyInstalledRef.current = alreadyInstalled;
  onFinishRef.current = onFinish;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    ensureStyles();
    setStep(0);
    setSelectedEngine(tunUnavailable ? "proxy" : "tun");
    setLaunchMode("run");
    setActionError(null);
    setSubmitting(null);
    // Reset only when modal opens; tunUnavailable mid-open is handled by effectiveEngine.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const handleFinish = useCallback(async () => {
    if (isBusyRef.current) return;
    await onFinishRef.current();
  }, []);

  const goToStep = useCallback((next: StepIndex) => {
    if (isBusyRef.current) return;
    setActionError(null);
    setStep(next);
  }, []);

  const handleBack = useCallback(() => {
    if (isBusyRef.current) return;
    setActionError(null);
    setStep((prev) => (prev > 0 ? ((prev - 1) as StepIndex) : prev));
  }, []);

  const handleNext = useCallback(() => {
    if (isBusyRef.current) return;
    setActionError(null);
    setStep((prev) => (prev < 3 ? ((prev + 1) as StepIndex) : prev));
  }, []);

  const handleSelectLanguage = useCallback(
    (nextPref: LanguagePreference) => {
      if (isBusyRef.current) return;
      void onSelectLanguage(nextPref);
    },
    [onSelectLanguage],
  );

  const handleExecuteStart = useCallback(async () => {
    if (isBusyRef.current || alreadyInstalledRef.current) return;
    const mode = launchMode;
    const engine = effectiveEngine;
    setActionError(null);
    setSubmitting(mode);

    try {
      const raw =
        mode === "run"
          ? await onRunTemporary(engine)
          : await onInstallService(engine);
      if (!mountedRef.current) return;

      const result = asActionResult(raw);
      if (result && (result.cancelled || !result.ok)) {
        const fallbackKey = result.cancelled
          ? mode === "run"
            ? "sessionStartCancelled"
            : "installCancelled"
          : mode === "run"
            ? "sessionStartFailed"
            : "installFailed";
        const trimmed = result.message?.trim();
        const message = trimmed
          ? localizeActionMessage(lang, scrubUrlsInText(trimmed))
          : tShell(lang, fallbackKey);
        setActionError({ message, attemptedEngine: engine });
        return;
      }

      await onFinishRef.current();
    } catch (err) {
      if (!mountedRef.current) return;
      const fallback = tShell(
        lang,
        mode === "run" ? "sessionStartFailed" : "installFailed",
      );
      setActionError({
        message: extractErrorMessage(lang, err, fallback),
        attemptedEngine: engine,
      });
    } finally {
      if (mountedRef.current) {
        setSubmitting(null);
      }
    }
  }, [effectiveEngine, lang, launchMode, onInstallService, onRunTemporary]);

  executeStartRef.current = handleExecuteStart;

  const handleSwitchToProxyRecovery = useCallback(() => {
    if (isBusyRef.current) return;
    setSelectedEngine("proxy");
    setActionError(null);
  }, []);

  useEffect(() => {
    if (!open || typeof document === "undefined") return;

    const previouslyFocused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    const releaseModalLock = acquireModalLock();
    dialogRef.current?.focus();

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing) return;

      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        if (!isBusyRef.current) {
          void onFinishRef.current();
        }
        return;
      }

      if (event.key === "Tab" && dialogRef.current) {
        const focusables = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
        );
        if (focusables.length === 0) {
          event.preventDefault();
          dialogRef.current.focus();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement;

        if (event.shiftKey) {
          if (active === first || !dialogRef.current.contains(active)) {
            event.preventDefault();
            last.focus();
          }
        } else if (active === last || !dialogRef.current.contains(active)) {
          event.preventDefault();
          first.focus();
        }
        return;
      }

      if (
        isBusyRef.current ||
        event.altKey ||
        event.ctrlKey ||
        event.metaKey ||
        event.shiftKey
      ) {
        return;
      }

      const target = event.target as HTMLElement | null;
      const inRadioGroup = Boolean(
        target?.closest('[role="radiogroup"], [role="radio"]'),
      );
      const inTextInput = Boolean(
        target?.closest('input, textarea, select, [contenteditable="true"]'),
      );
      const inStepBar = Boolean(target?.closest(".onboarding-step-bar"));

      if (
        (event.key === "ArrowRight" || event.key === "ArrowLeft") &&
        !inRadioGroup &&
        !inTextInput &&
        !inStepBar
      ) {
        const current = stepRef.current;
        if (event.key === "ArrowRight" && current < 3) {
          event.preventDefault();
          setActionError(null);
          setStep((current + 1) as StepIndex);
        } else if (event.key === "ArrowLeft" && current > 0) {
          event.preventDefault();
          setActionError(null);
          setStep((current - 1) as StepIndex);
        }
        return;
      }

      if (event.key === "Enter") {
        const isInteractiveTarget = Boolean(
          target?.closest(
            'button, a, input, select, textarea, [role="button"], [role="radio"], [role="switch"]',
          ),
        );
        if (!isInteractiveTarget) {
          event.preventDefault();
          const current = stepRef.current;
          if (current < 3) {
            setActionError(null);
            setStep((current + 1) as StepIndex);
          } else if (alreadyInstalledRef.current) {
            void onFinishRef.current();
          } else {
            void executeStartRef.current();
          }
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
    if (!open || !isBusy || typeof document === "undefined") return;
    const dialogEl = dialogRef.current;
    if (!dialogEl) return;
    const active = document.activeElement;
    if (
      !active ||
      active === document.body ||
      !dialogEl.contains(active) ||
      (active instanceof HTMLButtonElement && active.disabled)
    ) {
      dialogEl.focus();
    }
  }, [open, isBusy]);

  const engineOptions = useMemo<readonly SegmentedOption<EngineMode>[]>(
    () => [
      {
        value: "tun",
        label: tOnboarding(lang, "engineTunOption"),
        disabled: tunUnavailable,
        title: tunUnavailable
          ? tOnboarding(lang, "engineWintunUnavailable")
          : undefined,
      },
      {
        value: "proxy",
        label: tOnboarding(lang, "engineProxyOption"),
      },
    ],
    [lang, tunUnavailable],
  );

  if (!open) {
    return null;
  }

  const handleBackdropClick = (event: MouseEvent<HTMLDivElement>) => {
    if (event.target === event.currentTarget && !isBusy) {
      void handleFinish();
    }
  };

  const handleStepBarKeyDown = (
    event: ReactKeyboardEvent<HTMLButtonElement>,
    index: StepIndex,
  ) => {
    if (isBusy) return;
    let next: StepIndex | null = null;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") {
      next = ((index + 1) % TOTAL_STEPS) as StepIndex;
    } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
      next = ((index - 1 + TOTAL_STEPS) % TOTAL_STEPS) as StepIndex;
    } else if (event.key === "Home") {
      next = 0;
    } else if (event.key === "End") {
      next = 3;
    }
    if (next !== null) {
      event.preventDefault();
      goToStep(next);
      stepBtnRefs.current[next]?.focus();
    }
  };

  const handleLanguageCardKeyDown = (
    event: ReactKeyboardEvent<HTMLButtonElement>,
    currentCard: ResolvedLanguage,
  ) => {
    if (isBusy) return;
    if (
      event.key === "ArrowRight" ||
      event.key === "ArrowLeft" ||
      event.key === "ArrowDown" ||
      event.key === "ArrowUp"
    ) {
      event.preventDefault();
      const nextCard: ResolvedLanguage = currentCard === "en" ? "tr" : "en";
      const nextIdx = nextCard === "en" ? 0 : 1;
      handleSelectLanguage(nextCard);
      langCardRefs.current[nextIdx]?.focus();
    }
  };

  const handleModeCardKeyDown = (
    event: ReactKeyboardEvent<HTMLButtonElement>,
    currentMode: LaunchMode,
  ) => {
    if (isBusy) return;
    if (
      event.key === "ArrowRight" ||
      event.key === "ArrowLeft" ||
      event.key === "ArrowDown" ||
      event.key === "ArrowUp"
    ) {
      event.preventDefault();
      const nextMode: LaunchMode = currentMode === "run" ? "install" : "run";
      const nextIdx = nextMode === "run" ? 0 : 1;
      setLaunchMode(nextMode);
      setActionError(null);
      modeCardRefs.current[nextIdx]?.focus();
    }
  };

  const stepHeadingId = `${idPrefix}-step-heading`;
  const systemLangLabelId = `${idPrefix}-system-lang-label`;
  const systemLangHintId = `${idPrefix}-system-lang-hint`;
  const engineLabelId = `${idPrefix}-engine-label`;

  const detectedLangName =
    detectedSystemLang === "tr"
      ? tOnboarding(lang, "langTurkishName")
      : tOnboarding(lang, "langEnglishName");

  const installedEngineLabel =
    status?.configuredEngine === "proxy"
      ? tOnboarding(lang, "engineProxyOption")
      : status?.configuredEngine === "packet"
        ? tOnboarding(lang, "enginePacketTitle")
        : "TUN";
  const installedStateLabel =
    status?.serviceState === "running"
      ? tOnboarding(lang, "stateRunning")
      : tOnboarding(lang, "stateStopped");

  const startCtaLabel = isStartingSession
    ? tOnboarding(lang, "ctaStartingSession")
    : isInstallingService
      ? tOnboarding(lang, "ctaInstallingService")
      : launchMode === "run"
        ? effectiveEngine === "tun"
          ? tOnboarding(lang, "ctaRunTun")
          : effectiveEngine === "packet"
            ? tOnboarding(lang, "ctaRunPacket")
            : tOnboarding(lang, "ctaRunProxy")
        : effectiveEngine === "tun"
          ? tOnboarding(lang, "ctaInstallTun")
          : effectiveEngine === "packet"
            ? tOnboarding(lang, "ctaInstallPacket")
            : tOnboarding(lang, "ctaInstallProxy");

  const packetModeSupported =
    status?.packetDriver?.supported !== false && status?.platform !== "macos";

  const dismissLabel = isReplay
    ? tOnboarding(lang, "btnClose")
    : tOnboarding(lang, "btnSkip");

  const modal = (
    <div
      className="onboarding-backdrop"
      data-testid="onboarding-backdrop"
      onClick={handleBackdropClick}
    >
      <div
        ref={dialogRef}
        className="onboarding-dialog"
        role="dialog"
        aria-modal="true"
        aria-label={tOnboarding(lang, "dialogAria")}
        aria-busy={isBusy || undefined}
        data-testid="onboarding-modal"
        data-step={step + 1}
        tabIndex={-1}
      >
        <header className="onboarding-header">
          <div className="onboarding-header-top">
            <div className="onboarding-brand">
              <BrandMark size={18} className="onboarding-brand-mark" />
              <span className="onboarding-wordmark">vdpi</span>
              <span className="onboarding-header-sep" aria-hidden="true" />
              <span className="onboarding-step-counter tabular-nums">
                {tOnboarding(lang, "stepLabel", {
                  current: step + 1,
                  total: TOTAL_STEPS,
                })}
              </span>
            </div>

            <button
              type="button"
              className="onboarding-close-btn"
              aria-label={tOnboarding(lang, "closeAria")}
              title={tOnboarding(lang, "closeAria")}
              disabled={isBusy}
              onClick={() => {
                void handleFinish();
              }}
            >
              <IconClose size={15} />
            </button>
          </div>

          <nav
            className="onboarding-step-bar"
            aria-label={tOnboarding(lang, "stepNavAria")}
          >
            {STEP_META.map((item) => {
              const isActive = step === item.index;
              const isCompleted = item.index < step;
              const state = isActive
                ? "active"
                : isCompleted
                  ? "completed"
                  : "upcoming";

              return (
                <button
                  key={item.index}
                  ref={(el) => {
                    stepBtnRefs.current[item.index] = el;
                  }}
                  type="button"
                  className="onboarding-step-btn"
                  aria-current={isActive ? "step" : undefined}
                  data-state={state}
                  disabled={isBusy}
                  onClick={() => goToStep(item.index)}
                  onKeyDown={(event) => handleStepBarKeyDown(event, item.index)}
                >
                  <span className="onboarding-step-num" aria-hidden="true">
                    {isCompleted ? <IconCheck size={10} /> : item.index + 1}
                  </span>
                  <span className="onboarding-step-label">
                    {tOnboarding(lang, item.labelKey)}
                  </span>
                </button>
              );
            })}
          </nav>
        </header>

        <div className="onboarding-body">
          {step === 0 ? (
            <>
              <div className="onboarding-heading-group">
                <h2 id={stepHeadingId} className="onboarding-step-title">
                  {tOnboarding(lang, "langTitle")}
                </h2>
                <p className="onboarding-step-subtitle">
                  {tOnboarding(lang, "langSubtitle")}
                </p>
              </div>

              <div
                className="onboarding-lang-grid"
                role="radiogroup"
                aria-labelledby={stepHeadingId}
              >
                <button
                  ref={(el) => {
                    langCardRefs.current[0] = el;
                  }}
                  type="button"
                  role="radio"
                  lang="en"
                  aria-checked={lang === "en"}
                  tabIndex={lang === "en" ? 0 : -1}
                  disabled={isBusy}
                  className="onboarding-lang-card"
                  data-testid="onboarding-lang-en"
                  onClick={() => handleSelectLanguage("en")}
                  onKeyDown={(event) => handleLanguageCardKeyDown(event, "en")}
                >
                  <div className="onboarding-lang-card-top">
                    <span className="onboarding-radio-dot" aria-hidden="true" />
                    {lang === "en" ? (
                      <span className="badge badge-accent">
                        {tOnboarding(lang, "langActiveBadge")}
                      </span>
                    ) : null}
                  </div>
                  <div className="onboarding-lang-copy">
                    <span className="onboarding-lang-name">
                      {tOnboarding(lang, "langEnglishName")}
                    </span>
                    <span className="onboarding-lang-sub">
                      {tOnboarding(lang, "langEnglishSub")}
                    </span>
                  </div>
                </button>

                <button
                  ref={(el) => {
                    langCardRefs.current[1] = el;
                  }}
                  type="button"
                  role="radio"
                  lang="tr"
                  aria-checked={lang === "tr"}
                  tabIndex={lang === "tr" ? 0 : -1}
                  disabled={isBusy}
                  className="onboarding-lang-card"
                  data-testid="onboarding-lang-tr"
                  onClick={() => handleSelectLanguage("tr")}
                  onKeyDown={(event) => handleLanguageCardKeyDown(event, "tr")}
                >
                  <div className="onboarding-lang-card-top">
                    <span className="onboarding-radio-dot" aria-hidden="true" />
                    {lang === "tr" ? (
                      <span className="badge badge-accent">
                        {tOnboarding(lang, "langActiveBadge")}
                      </span>
                    ) : null}
                  </div>
                  <div className="onboarding-lang-copy">
                    <span className="onboarding-lang-name">
                      {tOnboarding(lang, "langTurkishName")}
                    </span>
                    <span className="onboarding-lang-sub">
                      {tOnboarding(lang, "langTurkishSub")}
                    </span>
                  </div>
                </button>
              </div>

              <div className="onboarding-system-lang-row">
                <div className="onboarding-system-lang-copy">
                  <span
                    id={systemLangLabelId}
                    className="onboarding-system-lang-label"
                  >
                    {tOnboarding(lang, "langSystemLabel")}
                  </span>
                  <span
                    id={systemLangHintId}
                    className="onboarding-system-lang-hint"
                  >
                    {tOnboarding(lang, "langSystemHint", {
                      detected: detectedLangName,
                    })}
                  </span>
                </div>
                <Switch
                  id={`${idPrefix}-system-lang-switch`}
                  checked={languagePreference === "system"}
                  disabled={isBusy}
                  ariaLabelledBy={systemLangLabelId}
                  ariaDescribedBy={systemLangHintId}
                  onChange={(checked) => {
                    handleSelectLanguage(
                      checked ? "system" : detectedSystemLang,
                    );
                  }}
                />
              </div>
            </>
          ) : null}

          {step === 1 ? (
            <>
              <div className="onboarding-heading-group">
                <h2 id={stepHeadingId} className="onboarding-step-title">
                  {tOnboarding(lang, "howTitle")}
                </h2>
                <p className="onboarding-step-subtitle">
                  {tOnboarding(lang, "howSubtitle")}
                </p>
              </div>

              <PacketFlowDiagram lang={lang} />

              <div className="onboarding-compare-grid">
                <section className="onboarding-compare-card">
                  <div className="onboarding-compare-header">
                    <h3 className="onboarding-card-title">
                      {tOnboarding(lang, "engineTunTitle")}
                    </h3>
                    <span className="badge badge-accent">
                      {tOnboarding(lang, "engineTunBadge")}
                    </span>
                  </div>
                  <ul className="onboarding-bullet-list">
                    <li className="onboarding-bullet-item">
                      <span
                        className="onboarding-bullet-mark"
                        aria-hidden="true"
                      />
                      <span>{tOnboarding(lang, "engineTunPoint1")}</span>
                    </li>
                    <li className="onboarding-bullet-item">
                      <span
                        className="onboarding-bullet-mark"
                        aria-hidden="true"
                      />
                      <span>{tOnboarding(lang, "engineTunPoint2")}</span>
                    </li>
                    <li className="onboarding-bullet-item">
                      <span
                        className="onboarding-bullet-mark"
                        aria-hidden="true"
                      />
                      <span>{tOnboarding(lang, "engineTunPoint3")}</span>
                    </li>
                  </ul>
                </section>

                <section className="onboarding-compare-card">
                  <div className="onboarding-compare-header">
                    <h3 className="onboarding-card-title">
                      {tOnboarding(lang, "engineProxyTitle")}
                    </h3>
                    <span className="badge badge-neutral">
                      {tOnboarding(lang, "engineProxyBadge")}
                    </span>
                  </div>
                  <ul className="onboarding-bullet-list">
                    <li className="onboarding-bullet-item">
                      <span
                        className="onboarding-bullet-mark"
                        aria-hidden="true"
                      />
                      <span>{tOnboarding(lang, "engineProxyPoint1")}</span>
                    </li>
                    <li className="onboarding-bullet-item">
                      <span
                        className="onboarding-bullet-mark"
                        aria-hidden="true"
                      />
                      <span>{tOnboarding(lang, "engineProxyPoint2")}</span>
                    </li>
                    <li className="onboarding-bullet-item">
                      <span
                        className="onboarding-bullet-mark"
                        aria-hidden="true"
                      />
                      <span>{tOnboarding(lang, "engineProxyPoint3")}</span>
                    </li>
                  </ul>
                </section>
              </div>

              <section
                className="onboarding-packet-callout"
                data-testid="onboarding-packet-callout"
              >
                <div className="onboarding-compare-header">
                  <h3 className="onboarding-card-title">
                    {tOnboarding(lang, "enginePacketTitle")}
                  </h3>
                  <span className="badge badge-warn">
                    {tOnboarding(lang, "enginePacketBadge")}
                  </span>
                </div>
                {packetModeSupported ? (
                  <>
                    <p className="onboarding-packet-desc">
                      {tOnboarding(lang, "enginePacketPoint1")}
                    </p>
                    <p className="onboarding-packet-warn">
                      <IconAlert size={13} />
                      <span>{tOnboarding(lang, "enginePacketWarning")}</span>
                    </p>
                  </>
                ) : (
                  <p className="onboarding-packet-desc">
                    {tOnboarding(lang, "enginePacketUnsupportedHint")}
                  </p>
                )}
              </section>
            </>
          ) : null}

          {step === 2 ? (
            <>
              <div className="onboarding-heading-group">
                <h2 id={stepHeadingId} className="onboarding-step-title">
                  {tOnboarding(lang, "controlsTitle")}
                </h2>
                <p className="onboarding-step-subtitle">
                  {tOnboarding(lang, "controlsSubtitle")}
                </p>
              </div>

              <div className="onboarding-controls-grid">
                <section className="onboarding-control-card">
                  <div className="onboarding-control-head">
                    <span className="onboarding-control-icon" aria-hidden="true">
                      <IconSplitTunnel size={15} />
                    </span>
                    <h3 className="onboarding-card-title">
                      {tOnboarding(lang, "ctrlSplitTitle")}
                    </h3>
                  </div>
                  <p className="onboarding-control-desc">
                    {tOnboarding(lang, "ctrlSplitDesc")}
                  </p>
                </section>

                <section className="onboarding-control-card">
                  <div className="onboarding-control-head">
                    <span className="onboarding-control-icon" aria-hidden="true">
                      <IconDns size={15} />
                    </span>
                    <h3 className="onboarding-card-title">
                      {tOnboarding(lang, "ctrlDnsTitle")}
                    </h3>
                  </div>
                  <p className="onboarding-control-desc">
                    {tOnboarding(lang, "ctrlDnsDesc")}
                  </p>
                </section>

                <section className="onboarding-control-card">
                  <div className="onboarding-control-head">
                    <span className="onboarding-control-icon" aria-hidden="true">
                      <IconDiagnostics size={15} />
                    </span>
                    <h3 className="onboarding-card-title">
                      {tOnboarding(lang, "ctrlDiagTitle")}
                    </h3>
                  </div>
                  <p className="onboarding-control-desc">
                    {tOnboarding(lang, "ctrlDiagDesc")}
                  </p>
                </section>

                <section className="onboarding-control-card">
                  <div className="onboarding-control-head">
                    <span className="onboarding-control-icon" aria-hidden="true">
                      <IconTray size={15} />
                    </span>
                    <h3 className="onboarding-card-title">
                      {tOnboarding(lang, "ctrlTrayTitle")}
                    </h3>
                  </div>
                  <p className="onboarding-control-desc">
                    {tOnboarding(lang, "ctrlTrayDesc")}
                  </p>
                </section>
              </div>
            </>
          ) : null}

          {step === 3 ? (
            <>
              <div className="onboarding-heading-group">
                <h2 id={stepHeadingId} className="onboarding-step-title">
                  {tOnboarding(lang, "startTitle")}
                </h2>
                <p className="onboarding-step-subtitle">
                  {tOnboarding(lang, "startSubtitle")}
                </p>
              </div>

              {alreadyInstalled ? (
                <section
                  className="onboarding-installed-card"
                  data-testid="onboarding-already-installed"
                >
                  <div className="onboarding-installed-head">
                    <span
                      className={
                        status?.serviceState === "running"
                          ? "status-dot status-dot-active"
                          : "status-dot status-dot-idle"
                      }
                      aria-hidden="true"
                    />
                    <h3 className="onboarding-installed-title">
                      {tOnboarding(lang, "alreadyInstalledTitle")}
                    </h3>
                  </div>
                  <p className="onboarding-installed-desc">
                    {tOnboarding(lang, "alreadyInstalledDesc", {
                      engine: installedEngineLabel,
                      state: installedStateLabel,
                    })}
                  </p>
                </section>
              ) : (
                <>
                  <div className="onboarding-engine-bar">
                    <div className="onboarding-engine-bar-top">
                      <span
                        id={engineLabelId}
                        className="onboarding-engine-label"
                      >
                        {tOnboarding(lang, "engineSelectorLabel")}
                      </span>
                      <SegmentedControl<EngineMode>
                        id={`${idPrefix}-engine-control`}
                        options={engineOptions}
                        value={effectiveEngine}
                        size="sm"
                        disabled={isBusy}
                        ariaLabelledBy={engineLabelId}
                        onChange={(nextEngine) => {
                          setSelectedEngine(nextEngine);
                          setActionError(null);
                        }}
                      />
                    </div>
                    {tunUnavailable ? (
                      <p className="onboarding-engine-warn" role="status">
                        <IconAlert size={13} />
                        <span>
                          {tOnboarding(lang, "engineWintunUnavailable")}
                        </span>
                      </p>
                    ) : (
                      <p className="onboarding-engine-hint">
                        {effectiveEngine === "tun"
                          ? tOnboarding(lang, "engineTunHint")
                          : tOnboarding(lang, "engineProxyHint")}
                      </p>
                    )}
                    {packetModeSupported ? (
                      <p
                        className="onboarding-packet-note"
                        data-testid="onboarding-packet-note"
                      >
                        {tOnboarding(lang, "startModesSummary")}
                      </p>
                    ) : null}
                  </div>

                  <div
                    className="onboarding-mode-grid"
                    role="radiogroup"
                    aria-labelledby={stepHeadingId}
                  >
                    <button
                      ref={(el) => {
                        modeCardRefs.current[0] = el;
                      }}
                      type="button"
                      role="radio"
                      aria-checked={launchMode === "run"}
                      tabIndex={launchMode === "run" ? 0 : -1}
                      disabled={isBusy}
                      className="onboarding-mode-card"
                      data-testid="onboarding-mode-run"
                      onClick={() => {
                        setLaunchMode("run");
                        setActionError(null);
                      }}
                      onKeyDown={(event) => handleModeCardKeyDown(event, "run")}
                    >
                      <div className="onboarding-mode-card-header">
                        <span
                          className="onboarding-radio-dot"
                          aria-hidden="true"
                        />
                        <span className="onboarding-mode-title">
                          {tOnboarding(lang, "modeRunTitle")}
                        </span>
                        <span className="badge badge-neutral">
                          {tOnboarding(lang, "modeRunBadge")}
                        </span>
                      </div>
                      <p className="onboarding-mode-desc">
                        {tOnboarding(lang, "modeRunDesc")}
                      </p>
                      <ul className="onboarding-bullet-list">
                        <li className="onboarding-bullet-item">
                          <span
                            className="onboarding-bullet-mark"
                            aria-hidden="true"
                          />
                          <span>{tOnboarding(lang, "modeRunBullet1")}</span>
                        </li>
                        <li className="onboarding-bullet-item">
                          <span
                            className="onboarding-bullet-mark"
                            aria-hidden="true"
                          />
                          <span>{tOnboarding(lang, "modeRunBullet2")}</span>
                        </li>
                      </ul>
                    </button>

                    <button
                      ref={(el) => {
                        modeCardRefs.current[1] = el;
                      }}
                      type="button"
                      role="radio"
                      aria-checked={launchMode === "install"}
                      tabIndex={launchMode === "install" ? 0 : -1}
                      disabled={isBusy}
                      className="onboarding-mode-card"
                      data-testid="onboarding-mode-install"
                      onClick={() => {
                        setLaunchMode("install");
                        setActionError(null);
                      }}
                      onKeyDown={(event) =>
                        handleModeCardKeyDown(event, "install")
                      }
                    >
                      <div className="onboarding-mode-card-header">
                        <span
                          className="onboarding-radio-dot"
                          aria-hidden="true"
                        />
                        <span className="onboarding-mode-title">
                          {tOnboarding(lang, "modeInstallTitle")}
                        </span>
                        <span className="badge badge-neutral">
                          {tOnboarding(lang, "modeInstallBadge")}
                        </span>
                      </div>
                      <p className="onboarding-mode-desc">
                        {tOnboarding(lang, "modeInstallDesc")}
                      </p>
                      <ul className="onboarding-bullet-list">
                        <li className="onboarding-bullet-item">
                          <span
                            className="onboarding-bullet-mark"
                            aria-hidden="true"
                          />
                          <span>{tOnboarding(lang, "modeInstallBullet1")}</span>
                        </li>
                        <li className="onboarding-bullet-item">
                          <span
                            className="onboarding-bullet-mark"
                            aria-hidden="true"
                          />
                          <span>{tOnboarding(lang, "modeInstallBullet2")}</span>
                        </li>
                      </ul>
                    </button>
                  </div>

                  {actionError ? (
                    <InlineBanner
                      tone="error"
                      title={actionError.message}
                      actionLabel={
                        actionError.attemptedEngine === "tun"
                          ? tOnboarding(lang, "errorSwitchToProxy")
                          : undefined
                      }
                      onAction={
                        actionError.attemptedEngine === "tun"
                          ? handleSwitchToProxyRecovery
                          : undefined
                      }
                    />
                  ) : null}
                </>
              )}
            </>
          ) : null}
        </div>

        <footer className="onboarding-footer">
          <div className="onboarding-footer-left">
            {step > 0 ? (
              <button
                type="button"
                className="btn btn-secondary"
                disabled={isBusy}
                onClick={handleBack}
              >
                {tOnboarding(lang, "btnBack")}
              </button>
            ) : null}
          </div>

          <div className="onboarding-footer-right">
            {!(step === 3 && alreadyInstalled) ? (
              <button
                type="button"
                className="btn btn-ghost"
                disabled={isBusy}
                onClick={() => {
                  void handleFinish();
                }}
              >
                {dismissLabel}
              </button>
            ) : null}

            {step < 3 ? (
              <button
                type="button"
                className="btn btn-primary"
                disabled={isBusy}
                onClick={handleNext}
              >
                {tOnboarding(lang, "btnNext")}
              </button>
            ) : alreadyInstalled ? (
              <button
                type="button"
                className="btn btn-primary"
                disabled={isBusy}
                onClick={() => {
                  void handleFinish();
                }}
              >
                {tOnboarding(lang, "btnDone")}
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                disabled={isBusy}
                aria-busy={isBusy || undefined}
                data-testid="onboarding-start-cta"
                onClick={() => {
                  void handleExecuteStart();
                }}
              >
                {isBusy ? (
                  <span className="spinner" aria-hidden="true" />
                ) : null}
                <span>{startCtaLabel}</span>
              </button>
            )}
          </div>
        </footer>
      </div>
    </div>
  );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(modal, document.body);
  }

  return modal;
}

export default OnboardingModal;
