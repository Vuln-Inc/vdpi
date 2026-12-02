import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { OnboardingModal } from "../components/OnboardingModal";
import { ONBOARDING_STRINGS, tOnboarding } from "../i18n/onboarding";
import { resetMockIpcState, saveGuiPreferences } from "../lib/ipc";
import type { DesktopStatusSnapshot, LanguagePreference } from "../types";

function makeNotInstalledStatus(
  overrides: Partial<DesktopStatusSnapshot> = {},
): DesktopStatusSnapshot {
  return {
    appVersion: "0.6.4",
    platform: "windows",
    serviceState: "not_installed",
    installedVersion: null,
    configuredEngine: "tun",
    live: null,
    vpnConflict: null,
    wintun: {
      required: true,
      ready: true,
      message: null,
    },
    splitTunnelMode: "all",
    splitTunnelCount: 0,
    configPath: "C:\\Users\\demo\\AppData\\Roaming\\vdpi\\config.toml",
    logsDir: "C:\\Users\\demo\\AppData\\Roaming\\vdpi\\logs",
    traySupported: true,
    bundledEngineVersion: "0.6.4",
    cliVersionRelation: "not_installed",
    canInstallFromBundle: true,
    temporarySession: false,
    ...overrides,
  };
}

function setupFirstRunMockState(): void {
  window.history.replaceState({}, "", "/?onboarding=1");
  resetMockIpcState();
  window.history.replaceState({}, "", "/");
}

function getNavButton(name: RegExp | string) {
  const nav = screen.getByRole("navigation", { name: "Primary" });
  return within(nav).getByRole("button", { name });
}

function advanceToStep4(dialog: HTMLElement, lang: "en" | "tr" = "en"): void {
  const nextName = tOnboarding(lang, "btnNext");
  fireEvent.click(within(dialog).getByRole("button", { name: nextName }));
  fireEvent.click(within(dialog).getByRole("button", { name: nextName }));
  fireEvent.click(within(dialog).getByRole("button", { name: nextName }));
}

describe("OnboardingModal", () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.body.style.overflow = "";
    window.history.replaceState({}, "", "/");
    resetMockIpcState();
  });

  afterEach(() => {
    window.localStorage.clear();
    document.body.style.overflow = "";
    window.history.replaceState({}, "", "/");
    resetMockIpcState();
  });

  it("walks through all 4 steps with live EN/TR switch and TUN pre-selected on Step 4", () => {
    let currentLang: LanguagePreference = "en";
    const onSelectLanguage = vi.fn((next: LanguagePreference) => {
      currentLang = next;
    });
    const onRunTemporary = vi.fn(async () => ({ ok: true, message: "Started" }));
    const onInstallService = vi.fn(async () => ({
      ok: true,
      message: "Installed",
    }));
    const onFinish = vi.fn();
    const status = makeNotInstalledStatus();

    const { rerender } = render(
      <OnboardingModal
        open
        status={status}
        languagePreference={currentLang}
        busyAction={null}
        onSelectLanguage={onSelectLanguage}
        onRunTemporary={onRunTemporary}
        onInstallService={onInstallService}
        onFinish={onFinish}
      />,
    );

    const dialog = screen.getByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.en.langTitle }),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(tOnboarding("en", "stepLabel", { current: 1, total: 4 })),
    ).toBeInTheDocument();

    // Switch to Turkish live on Step 1
    fireEvent.click(within(dialog).getByTestId("onboarding-lang-tr"));
    expect(onSelectLanguage).toHaveBeenCalledWith("tr");

    rerender(
      <OnboardingModal
        open
        status={status}
        languagePreference="tr"
        busyAction={null}
        onSelectLanguage={onSelectLanguage}
        onRunTemporary={onRunTemporary}
        onInstallService={onInstallService}
        onFinish={onFinish}
      />,
    );

    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.tr.langTitle }),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(tOnboarding("tr", "stepLabel", { current: 1, total: 4 })),
    ).toBeInTheDocument();
    expect(within(dialog).getByTestId("onboarding-lang-tr")).toHaveAttribute(
      "aria-checked",
      "true",
    );

    // Switch back to English
    fireEvent.click(within(dialog).getByTestId("onboarding-lang-en"));
    expect(onSelectLanguage).toHaveBeenCalledWith("en");

    rerender(
      <OnboardingModal
        open
        status={status}
        languagePreference="en"
        busyAction={null}
        onSelectLanguage={onSelectLanguage}
        onRunTemporary={onRunTemporary}
        onInstallService={onInstallService}
        onFinish={onFinish}
      />,
    );

    // Step 2: How it works
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.en.howTitle }),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.engineTunTitle),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.engineTunBadge),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.engineProxyTitle),
    ).toBeInTheDocument();

    // Step 3: Everyday controls
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    expect(
      within(dialog).getByRole("heading", {
        name: ONBOARDING_STRINGS.en.controlsTitle,
      }),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.ctrlSplitTitle),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.ctrlDnsTitle),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.ctrlDiagTitle),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.ctrlTrayTitle),
    ).toBeInTheDocument();

    // Back button returns to Step 2, then forward to Step 4
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnBack }),
    );
    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.en.howTitle }),
    ).toBeInTheDocument();
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );

    // Step 4: TUN pre-selected as default, Run for now pre-selected
    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.en.startTitle }),
    ).toBeInTheDocument();
    const engineGroup = within(dialog).getByRole("radiogroup", {
      name: ONBOARDING_STRINGS.en.engineSelectorLabel,
    });
    expect(
      within(engineGroup).getByRole("radio", {
        name: ONBOARDING_STRINGS.en.engineTunOption,
      }),
    ).toHaveAttribute("aria-checked", "true");
    expect(
      within(engineGroup).getByRole("radio", {
        name: ONBOARDING_STRINGS.en.engineProxyOption,
      }),
    ).toHaveAttribute("aria-checked", "false");
    expect(within(dialog).getByTestId("onboarding-mode-run")).toHaveAttribute(
      "aria-checked",
      "true",
    );
    expect(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.ctaRunTun }),
    ).toBeEnabled();

    // Switching mode to Install updates CTA to Install TUN service
    fireEvent.click(within(dialog).getByTestId("onboarding-mode-install"));
    expect(within(dialog).getByTestId("onboarding-mode-install")).toHaveAttribute(
      "aria-checked",
      "true",
    );
    expect(
      within(dialog).getByRole("button", {
        name: ONBOARDING_STRINGS.en.ctaInstallTun,
      }),
    ).toBeEnabled();

    // Switching engine to Proxy updates hint and CTA
    fireEvent.click(
      within(engineGroup).getByRole("radio", {
        name: ONBOARDING_STRINGS.en.engineProxyOption,
      }),
    );
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.engineProxyHint),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByRole("button", {
        name: ONBOARDING_STRINGS.en.ctaInstallProxy,
      }),
    ).toBeEnabled();
  });

  it("falls back to Proxy on Windows when wintun.dll is unavailable and offers Proxy recovery on TUN failure", async () => {
    const onRunTemporary = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        message: "TUN elevation failed.",
      })
      .mockResolvedValueOnce({
        ok: true,
        message: "Temporary Proxy session started.",
      });
    const onInstallService = vi.fn(async () => ({ ok: true, message: "OK" }));
    const onFinish = vi.fn();

    const { rerender } = render(
      <OnboardingModal
        open
        status={makeNotInstalledStatus({
          wintun: { required: true, ready: false, message: "wintun.dll missing" },
        })}
        languagePreference="en"
        busyAction={null}
        onSelectLanguage={vi.fn()}
        onRunTemporary={onRunTemporary}
        onInstallService={onInstallService}
        onFinish={onFinish}
      />,
    );

    const dialog = screen.getByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });
    advanceToStep4(dialog, "en");

    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.engineWintunUnavailable),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByRole("button", {
        name: ONBOARDING_STRINGS.en.ctaRunProxy,
      }),
    ).toBeEnabled();

    // Re-open with wintun ready, fail TUN once, then recover via "Try Proxy mode instead"
    rerender(
      <OnboardingModal
        open={false}
        status={makeNotInstalledStatus()}
        languagePreference="en"
        busyAction={null}
        onSelectLanguage={vi.fn()}
        onRunTemporary={onRunTemporary}
        onInstallService={onInstallService}
        onFinish={onFinish}
      />,
    );
    rerender(
      <OnboardingModal
        open
        status={makeNotInstalledStatus()}
        languagePreference="en"
        busyAction={null}
        onSelectLanguage={vi.fn()}
        onRunTemporary={onRunTemporary}
        onInstallService={onInstallService}
        onFinish={onFinish}
      />,
    );

    const reopened = screen.getByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });
    advanceToStep4(reopened, "en");
    fireEvent.click(
      within(reopened).getByRole("button", {
        name: ONBOARDING_STRINGS.en.ctaRunTun,
      }),
    );

    const recoverBtn = await within(reopened).findByRole("button", {
      name: ONBOARDING_STRINGS.en.errorSwitchToProxy,
    });
    expect(onRunTemporary).toHaveBeenCalledWith("tun");
    expect(onFinish).not.toHaveBeenCalled();

    fireEvent.click(recoverBtn);
    fireEvent.click(
      within(reopened).getByRole("button", {
        name: ONBOARDING_STRINGS.en.ctaRunProxy,
      }),
    );

    await waitFor(() => {
      expect(onRunTemporary).toHaveBeenCalledWith("proxy");
      expect(onFinish).toHaveBeenCalledTimes(1);
    });
  });

  it("mentions Packet Mode and anti-cheat warning on Step 2 and Step 4 in EN and TR while keeping TUN default", () => {
    const status = makeNotInstalledStatus({
      packetDriver: {
        supported: true,
        backend: "windivert",
        requiresDriverDownload: true,
        installed: false,
        verified: false,
        driverActive: false,
        anticheatWarning: true,
        version: "2.2.2-A",
        installDir: "C:\\ProgramData\\vdpi\\runtime\\packet",
        message: null,
      },
    });

    const { rerender } = render(
      <OnboardingModal
        open
        status={status}
        languagePreference="en"
        busyAction={null}
        onSelectLanguage={vi.fn()}
        onRunTemporary={vi.fn(async () => ({ ok: true, message: "Started" }))}
        onInstallService={vi.fn(async () => ({ ok: true, message: "Installed" }))}
        onFinish={vi.fn()}
      />,
    );

    const dialogEn = screen.getByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });

    // Step 2 (EN): How it works mentions Packet Mode + Vanguard/FACEIT anti-cheat notice
    fireEvent.click(
      within(dialogEn).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    const packetCalloutEn = within(dialogEn).getByTestId(
      "onboarding-packet-callout",
    );
    expect(
      within(packetCalloutEn).getByText(ONBOARDING_STRINGS.en.enginePacketTitle),
    ).toBeInTheDocument();
    expect(
      within(packetCalloutEn).getByText(ONBOARDING_STRINGS.en.enginePacketBadge),
    ).toBeInTheDocument();
    expect(packetCalloutEn).toHaveTextContent(/Vanguard/i);
    expect(packetCalloutEn).toHaveTextContent(/FACEIT/i);
    expect(packetCalloutEn).toHaveTextContent(/anti-cheat/i);

    // Step 4 (EN): TUN stays default recommended option while Packet Mode note is shown
    fireEvent.click(
      within(dialogEn).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    fireEvent.click(
      within(dialogEn).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    const engineGroupEn = within(dialogEn).getByRole("radiogroup", {
      name: ONBOARDING_STRINGS.en.engineSelectorLabel,
    });
    expect(
      within(engineGroupEn).getByRole("radio", {
        name: ONBOARDING_STRINGS.en.engineTunOption,
      }),
    ).toHaveAttribute("aria-checked", "true");
    expect(
      within(engineGroupEn).queryByRole("radio", { name: /Packet/i }),
    ).not.toBeInTheDocument();
    const packetNoteEn = within(dialogEn).getByTestId("onboarding-packet-note");
    expect(packetNoteEn).toHaveTextContent(ONBOARDING_STRINGS.en.startModesSummary);
    expect(packetNoteEn).toHaveTextContent(/Packet Mode/i);
    expect(packetNoteEn).toHaveTextContent(/anti-cheat/i);

    // Switch to TR and verify Step 4 and Step 2 in Turkish
    rerender(
      <OnboardingModal
        open
        status={status}
        languagePreference="tr"
        busyAction={null}
        onSelectLanguage={vi.fn()}
        onRunTemporary={vi.fn(async () => ({ ok: true, message: "Başlatıldı" }))}
        onInstallService={vi.fn(async () => ({ ok: true, message: "Kuruldu" }))}
        onFinish={vi.fn()}
      />,
    );

    const dialogTr = screen.getByRole("dialog", {
      name: ONBOARDING_STRINGS.tr.dialogAria,
    });

    // Step 4 (TR): TUN remains pre-selected default + Turkish Packet Mode summary
    const engineGroupTr = within(dialogTr).getByRole("radiogroup", {
      name: ONBOARDING_STRINGS.tr.engineSelectorLabel,
    });
    expect(
      within(engineGroupTr).getByRole("radio", {
        name: ONBOARDING_STRINGS.tr.engineTunOption,
      }),
    ).toHaveAttribute("aria-checked", "true");
    const packetNoteTr = within(dialogTr).getByTestId("onboarding-packet-note");
    expect(packetNoteTr).toHaveTextContent(ONBOARDING_STRINGS.tr.startModesSummary);
    expect(packetNoteTr).toHaveTextContent(/Paket Modu/i);
    expect(packetNoteTr).toHaveTextContent(/anti-cheat/i);

    // Navigate back to Step 2 (TR) and verify Packet Mode + anti-cheat warning
    fireEvent.click(
      within(dialogTr).getByRole("button", { name: ONBOARDING_STRINGS.tr.btnBack }),
    );
    fireEvent.click(
      within(dialogTr).getByRole("button", { name: ONBOARDING_STRINGS.tr.btnBack }),
    );
    const packetCalloutTr = within(dialogTr).getByTestId(
      "onboarding-packet-callout",
    );
    expect(
      within(packetCalloutTr).getByText(ONBOARDING_STRINGS.tr.enginePacketTitle),
    ).toBeInTheDocument();
    expect(
      within(packetCalloutTr).getByText(ONBOARDING_STRINGS.tr.enginePacketBadge),
    ).toBeInTheDocument();
    expect(packetCalloutTr).toHaveTextContent(/Vanguard/i);
    expect(packetCalloutTr).toHaveTextContent(/FACEIT/i);
    expect(packetCalloutTr).toHaveTextContent(/anti-cheat/i);
  });
});

describe("App onboarding and tutorial flow", () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.body.style.overflow = "";
    window.history.replaceState({}, "", "/");
    resetMockIpcState();
  });

  afterEach(() => {
    window.localStorage.clear();
    document.body.style.overflow = "";
    window.history.replaceState({}, "", "/");
    resetMockIpcState();
  });

  it("opens on first run, live-switches EN/TR on Step 1, and navigates Steps 2-4 with TUN default", async () => {
    setupFirstRunMockState();
    render(<App />);

    const dialog = await screen.findByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });
    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.en.langTitle }),
    ).toBeInTheDocument();

    // Live switch to Turkish updates modal & app navigation immediately
    fireEvent.click(within(dialog).getByTestId("onboarding-lang-tr"));

    await waitFor(() => {
      expect(
        within(dialog).getByRole("heading", {
          name: ONBOARDING_STRINGS.tr.langTitle,
        }),
      ).toBeInTheDocument();
    });
    expect(document.documentElement.lang).toBe("tr");
    expect(
      screen.getByRole("navigation", { name: "Ana gezinme" }),
    ).toBeInTheDocument();

    // Live switch back to English
    fireEvent.click(within(dialog).getByTestId("onboarding-lang-en"));

    await waitFor(() => {
      expect(
        within(dialog).getByRole("heading", {
          name: ONBOARDING_STRINGS.en.langTitle,
        }),
      ).toBeInTheDocument();
    });
    expect(document.documentElement.lang).toBe("en");

    // Step 2: How it works
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.en.howTitle }),
    ).toBeInTheDocument();

    // Step 3: Everyday controls
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    expect(
      within(dialog).getByRole("heading", {
        name: ONBOARDING_STRINGS.en.controlsTitle,
      }),
    ).toBeInTheDocument();

    // Step 4: TUN pre-selected as default
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnNext }),
    );
    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.en.startTitle }),
    ).toBeInTheDocument();
    const engineGroup = within(dialog).getByRole("radiogroup", {
      name: ONBOARDING_STRINGS.en.engineSelectorLabel,
    });
    expect(
      within(engineGroup).getByRole("radio", {
        name: ONBOARDING_STRINGS.en.engineTunOption,
      }),
    ).toHaveAttribute("aria-checked", "true");
    expect(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.ctaRunTun }),
    ).toBeEnabled();
  });

  it("starts a temporary TUN session from Step 4 Run for now and persists onboarding completion", async () => {
    setupFirstRunMockState();
    const firstRender = render(<App />);

    const dialog = await screen.findByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });
    advanceToStep4(dialog, "en");

    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.ctaRunTun }),
    );

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(
      await screen.findByRole("heading", { name: "Protected (Session)" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Running for this session only"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Stop session" }),
    ).toBeEnabled();

    // Remount without resetting mock IPC state -> onboarding stays completed
    firstRender.unmount();
    render(<App />);
    expect(
      await screen.findByRole("heading", { name: "Protected (Session)" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("installs the background TUN service from Step 4 Install background service", async () => {
    setupFirstRunMockState();
    const firstRender = render(<App />);

    const dialog = await screen.findByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });
    advanceToStep4(dialog, "en");

    fireEvent.click(within(dialog).getByTestId("onboarding-mode-install"));
    fireEvent.click(
      within(dialog).getByRole("button", {
        name: ONBOARDING_STRINGS.en.ctaInstallTun,
      }),
    );

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(
      await screen.findByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Pause" })).toBeEnabled();
    expect(
      screen.queryByText("Running for this session only"),
    ).not.toBeInTheDocument();

    const engineGroup = screen.getByRole("radiogroup");
    expect(
      within(engineGroup).getByRole("radio", { name: "TUN" }),
    ).toHaveAttribute("aria-checked", "true");

    // Remount confirms onboarding stays dismissed and service remains installed
    firstRender.unmount();
    render(<App />);
    expect(
      await screen.findByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("persists Skip for now across remounts and respects saveGuiPreferences onboardingCompleted", async () => {
    setupFirstRunMockState();
    const firstRender = render(<App />);

    const dialog = await screen.findByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnSkip }),
    );

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(
      await screen.findByRole("heading", { name: "Service Not Installed" }),
    ).toBeInTheDocument();

    // Remount without resetting mock IPC state -> onboarding must not reopen
    firstRender.unmount();
    const secondRender = render(<App />);
    expect(
      await screen.findByRole("heading", { name: "Service Not Installed" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Resetting onboardingCompleted to false via saveGuiPreferences re-enables first-run modal
    secondRender.unmount();
    await saveGuiPreferences({
      theme: "system",
      language: "tr",
      keepInTrayOnClose: false,
      minimizeToTray: false,
      startMinimizedToTray: false,
      showTaskbarIconWhenMinimized: false,
      onboardingCompleted: false,
    });

    render(<App />);
    const reopenedDialog = await screen.findByRole("dialog", {
      name: ONBOARDING_STRINGS.tr.dialogAria,
    });
    expect(
      within(reopenedDialog).getByRole("heading", {
        name: ONBOARDING_STRINGS.tr.langTitle,
      }),
    ).toBeInTheDocument();
  });

  it("reopens the tutorial from Settings, shows already-installed state on Step 4, and closes cleanly", async () => {
    render(<App />);
    expect(
      await screen.findByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    fireEvent.click(getNavButton("Settings"));
    expect(
      await screen.findByRole("heading", { name: "Appearance" }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Open tutorial" }));

    const dialog = await screen.findByRole("dialog", {
      name: ONBOARDING_STRINGS.en.dialogAria,
    });
    expect(
      within(dialog).getByRole("heading", { name: ONBOARDING_STRINGS.en.langTitle }),
    ).toBeInTheDocument();
    // Replay mode shows Close instead of Skip for now on Steps 1-3
    expect(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnClose }),
    ).toBeInTheDocument();

    advanceToStep4(dialog, "en");
    expect(
      within(dialog).getByText(ONBOARDING_STRINGS.en.alreadyInstalledTitle),
    ).toBeInTheDocument();

    fireEvent.click(
      within(dialog).getByRole("button", { name: ONBOARDING_STRINGS.en.btnDone }),
    );
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(
      screen.getByRole("heading", { name: "Appearance" }),
    ).toBeInTheDocument();
  });
});
