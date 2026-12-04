import {
  act,
  render,
  screen,
  fireEvent,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { getStatus, resetMockIpcState } from "../lib/ipc";
import type {
  ActionResult,
  AppUpdateProgress,
  DesktopStatusSnapshot,
  EngineMode,
  UpdateCheckPayload,
} from "../types";

type StatusSnapshotOverride =
  | Partial<DesktopStatusSnapshot>
  | ((snapshot: DesktopStatusSnapshot) => DesktopStatusSnapshot);

let statusSnapshotOverride: StatusSnapshotOverride | null = null;
let checkUpdatesOverride:
  | ((force?: boolean) => Promise<UpdateCheckPayload>)
  | null = null;
let installAppUpdateOverride: (() => Promise<ActionResult>) | null = null;
const provisionWintunMock = vi.hoisted(() => vi.fn<() => Promise<ActionResult>>());
let appUpdateProgressListener: ((progress: AppUpdateProgress) => void) | null =
  null;
let upgradeServiceOverride: (() => Promise<ActionResult>) | null = null;
let resetNetworkSettingsOverride: (() => Promise<ActionResult>) | null = null;
let onSwitchEngineCall: ((engine: EngineMode) => void) | null = null;
let switchEngineOverride: ((engine: EngineMode) => Promise<ActionResult>) | null = null;
let removePacketDriverOverride: (() => Promise<ActionResult>) | null = null;
let onInstallPacketDriverCall: (() => void) | null = null;
let onSaveLanShareCall: ((enabled: boolean) => void) | null = null;
let onRunAutoProbeCall: (() => void) | null = null;

vi.mock("../lib/ipc", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/ipc")>();
  const applyOverride = (
    snapshot: DesktopStatusSnapshot,
  ): DesktopStatusSnapshot => {
    if (!statusSnapshotOverride) {
      return snapshot;
    }
    return typeof statusSnapshotOverride === "function"
      ? statusSnapshotOverride(snapshot)
      : { ...snapshot, ...statusSnapshotOverride };
  };
  return {
    ...actual,
    getStatus: async (force?: boolean) =>
      applyOverride(await actual.getStatus(force)),
    subscribeStatus: async (cb: (snapshot: DesktopStatusSnapshot) => void) =>
      actual.subscribeStatus((snapshot) => cb(applyOverride(snapshot))),
    subscribeAppUpdateProgress: async (
      cb: (progress: AppUpdateProgress) => void,
    ) => {
      appUpdateProgressListener = cb;
      const unlisten = await actual.subscribeAppUpdateProgress(cb);
      return () => {
        if (appUpdateProgressListener === cb) {
          appUpdateProgressListener = null;
        }
        unlisten();
      };
    },
    checkUpdates: async (force?: boolean) =>
      checkUpdatesOverride
        ? checkUpdatesOverride(force)
        : actual.checkUpdates(force),
    installAppUpdate: async () =>
      installAppUpdateOverride
        ? installAppUpdateOverride()
        : actual.installAppUpdate(),
    provisionWintun: provisionWintunMock,
    upgradeService: async () =>
      upgradeServiceOverride
        ? upgradeServiceOverride()
        : actual.upgradeService(),
    switchEngine: async (engine: EngineMode) => {
      onSwitchEngineCall?.(engine);
      return switchEngineOverride ? switchEngineOverride(engine) : actual.switchEngine(engine);
    },
    removePacketDriver: async () =>
      removePacketDriverOverride ? removePacketDriverOverride() : actual.removePacketDriver(),
    installPacketDriver: async () => {
      onInstallPacketDriverCall?.();
      return actual.installPacketDriver();
    },
    saveLanShare: async (enabled: boolean) => {
      onSaveLanShareCall?.(enabled);
      const result = await actual.saveLanShare(enabled);
      return {
        ...result,
        snapshot: result.snapshot ? applyOverride(result.snapshot) : undefined,
      };
    },
    runAutoProbe: async () => {
      onRunAutoProbeCall?.();
      return actual.runAutoProbe();
    },
    resetNetworkSettings: async () => {
      if (resetNetworkSettingsOverride) {
        return resetNetworkSettingsOverride();
      }
      if (typeof actual.resetNetworkSettings === "function") {
        const result = await actual.resetNetworkSettings();
        return {
          ...result,
          snapshot: result.snapshot ? applyOverride(result.snapshot) : undefined,
        };
      }
      const snapshot = applyOverride(await actual.getStatus(true));
      return {
        ok: true,
        message: "Network settings reset to defaults.",
        snapshot: {
          ...snapshot,
          serviceState:
            snapshot.serviceState === "running"
              ? "stopped"
              : snapshot.serviceState,
          live: null,
        },
      };
    },
  };
});

function getNavButton(name: RegExp | string) {
  const nav = screen.getByRole("navigation", { name: "Primary" });
  return within(nav).getByRole("button", { name });
}

const installedWinDivert = {
  supported: true, backend: "windivert", requiresDriverDownload: true,
  installed: true, verified: true, driverActive: false, anticheatWarning: true,
  version: "2.2.2-A", installDir: null, message: "",
};

async function requestLeavingPacketMode() {
  render(<App />);
  await screen.findByRole("heading", { name: "Protected" });
  fireEvent.click(within(screen.getByRole("radiogroup")).getByRole("radio", { name: "Proxy" }));
  return screen.findByRole("alertdialog", { name: "Remove WinDivert" });
}

describe("App", () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.body.style.overflow = "";
    statusSnapshotOverride = null;
    checkUpdatesOverride = null;
    installAppUpdateOverride = null;
    appUpdateProgressListener = null;
    upgradeServiceOverride = null;
    resetNetworkSettingsOverride = null;
    onSwitchEngineCall = null;
    onInstallPacketDriverCall = null;
    onSaveLanShareCall = null;
    onRunAutoProbeCall = null;
    resetMockIpcState();
    vi.clearAllMocks();
    switchEngineOverride = null;
    removePacketDriverOverride = null;
  });

  afterEach(() => {
    window.localStorage.clear();
    document.body.style.overflow = "";
    statusSnapshotOverride = null;
    checkUpdatesOverride = null;
    installAppUpdateOverride = null;
    appUpdateProgressListener = null;
    upgradeServiceOverride = null;
    resetNetworkSettingsOverride = null;
    onSwitchEngineCall = null;
    onInstallPacketDriverCall = null;
    onSaveLanShareCall = null;
    onRunAutoProbeCall = null;
    resetMockIpcState();
  });

  it("renders the Overview dashboard with live protection status and telemetry", async () => {
    render(<App />);

    expect(
      await screen.findByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();

    expect(screen.getByRole("button", { name: "Pause" })).toBeEnabled();

    const engineGroup = screen.getByRole("radiogroup");
    expect(
      within(engineGroup).getByRole("radio", { name: "TUN" }),
    ).toHaveAttribute("aria-checked", "true");
    expect(
      within(engineGroup).getByRole("radio", { name: "Proxy" }),
    ).toHaveAttribute("aria-checked", "false");

    const telemetry = screen.getByLabelText("Live telemetry");
    expect(within(telemetry).getByText("Session Transfer")).toBeInTheDocument();
    expect(within(telemetry).getByText("1.1.1.1")).toBeInTheDocument();
    expect(within(telemetry).getByText("DoH")).toBeInTheDocument();
    expect(
      within(telemetry).getByRole("button", { name: /Split: 2 excluded/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Throughput" }),
    ).toBeInTheDocument();

    expect(screen.getByText("TUN · Active")).toBeInTheDocument();
    expect(screen.getByText("Window only")).toBeInTheDocument();
  });

  it("switches across all 6 navigation tabs cleanly", async () => {
    render(<App />);

    await screen.findByRole("heading", { name: "Protected" });
    expect(getNavButton("Overview")).toHaveAttribute("aria-current", "page");

    // 2. Split Tunnel
    fireEvent.click(getNavButton(/Split Tunnel/i));
    expect(
      await screen.findByRole("heading", { name: "Split Tunneling" }),
    ).toBeInTheDocument();
    expect(getNavButton(/Split Tunnel/i)).toHaveAttribute(
      "aria-current",
      "page",
    );

    // 3. DNS & Rules
    fireEvent.click(getNavButton("DNS & Rules"));
    expect(
      await screen.findByRole("heading", { name: "DNS & Rules" }),
    ).toBeInTheDocument();
    expect(getNavButton("DNS & Rules")).toHaveAttribute("aria-current", "page");

    // 4. Diagnostics
    fireEvent.click(getNavButton("Diagnostics"));
    expect(
      await screen.findByRole("heading", { name: "Diagnostics" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Ready to run diagnostics")).toBeInTheDocument();
    expect(getNavButton("Diagnostics")).toHaveAttribute("aria-current", "page");

    // 5. Settings
    fireEvent.click(getNavButton("Settings"));
    expect(
      await screen.findByRole("heading", { name: "Window & System Tray" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Background Service" }),
    ).toBeInTheDocument();
    expect(getNavButton("Settings")).toHaveAttribute("aria-current", "page");

    // 6. Installation
    fireEvent.click(getNavButton("Installation"));
    expect(
      await screen.findByRole("heading", { name: "Installation" }),
    ).toBeInTheDocument();
    expect(getNavButton("Installation")).toHaveAttribute(
      "aria-current",
      "page",
    );

    // Back to Overview
    fireEvent.click(getNavButton("Overview"));
    expect(
      await screen.findByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();
  });

  it("toggles Connect/Pause protection state and switches between TUN and Proxy engines", async () => {
    render(<App />);

    await screen.findByRole("heading", { name: "Protected" });

    // Pause protection
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    expect(
      await screen.findByRole("heading", { name: "Paused" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Connect" })).toBeEnabled();

    // Reconnect protection
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(
      await screen.findByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Pause" })).toBeEnabled();

    // Switch engine from TUN to Proxy while running -> prompts confirmation dialog
    fireEvent.click(screen.getByRole("radio", { name: "Proxy" }));
    const cancelDialog = await screen.findByRole("dialog", {
      name: "Switch engine to Proxy?",
    });
    // Cancelling leaves TUN active
    fireEvent.click(within(cancelDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(screen.getByRole("radio", { name: "TUN" })).toHaveAttribute(
      "aria-checked",
      "true",
    );

    // Confirm switching engine from TUN to Proxy
    fireEvent.click(screen.getByRole("radio", { name: "Proxy" }));
    const proxyDialog = await screen.findByRole("dialog", {
      name: "Switch engine to Proxy?",
    });
    fireEvent.click(
      within(proxyDialog).getByRole("button", { name: "Switch to Proxy" }),
    );

    await waitFor(() => {
      expect(screen.getByRole("radio", { name: "Proxy" })).toHaveAttribute(
        "aria-checked",
        "true",
      );
    });
    expect(screen.getByRole("radio", { name: "TUN" })).toHaveAttribute(
      "aria-checked",
      "false",
    );
    expect(screen.getByText(/127\.0\.0\.1:18080/)).toBeInTheDocument();
    expect(screen.getByText("Proxy · :18080")).toBeInTheDocument();

    // Switch back from Proxy to TUN while running -> confirm dialog
    fireEvent.click(screen.getByRole("radio", { name: "TUN" }));
    const tunDialog = await screen.findByRole("dialog", {
      name: "Switch engine to TUN?",
    });
    fireEvent.click(
      within(tunDialog).getByRole("button", { name: "Switch to TUN" }),
    );
    await waitFor(() => {
      expect(screen.getByRole("radio", { name: "TUN" })).toHaveAttribute(
        "aria-checked",
        "true",
      );
    });
    expect(screen.getByText(/vdpi-tun0 via Ethernet/)).toBeInTheDocument();
  });

  it("redacts custom DoH URL profile tokens across DNS & Rules and Overview UI", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    fireEvent.click(getNavButton("DNS & Rules"));
    await screen.findByRole("heading", { name: "DNS & Rules" });

    // Select Custom DNS card
    fireEvent.click(
      screen.getByRole("radio", { name: /Custom DNS/i }),
    );

    const customInput = screen.getByLabelText(
      "Custom IP Address or DoH Endpoint URL",
    );
    expect(customInput).toHaveAttribute("type", "text");

    const secretToken = "secret-profile-999";
    const secretDohUrl = `https://dns.nextdns.io/${secretToken}/dns-query`;
    fireEvent.change(customInput, { target: { value: secretDohUrl } });
    expect(customInput).toHaveAttribute("type", "password");

    const preview = screen.getByLabelText("Redacted DNS preview");
    expect(preview).toHaveTextContent("https://dns.nextdns.io/[hidden]");
    expect(preview).not.toHaveTextContent(secretToken);

    // Encrypted DNS (DoH) switch should be locked ON for custom https:// URL
    const dohSwitch = screen.getByRole("switch", {
      name: /Encrypted DNS \(DoH\)/i,
    });
    expect(dohSwitch).toHaveAttribute("aria-checked", "true");
    expect(dohSwitch).toBeDisabled();

    // Save & Apply custom DoH URL
    const stickyBar = screen.getByRole("region", {
      name: "Unsaved DNS and rule changes",
    });
    // Flush the save and its effects before leaving the dirty-state guard.
    await act(async () => {
      fireEvent.click(within(stickyBar).getByRole("button", { name: "Save & Apply" }));
    });
    expect(stickyBar).not.toBeInTheDocument();

    // Switch back to Overview and confirm redacted DoH preview is displayed without leaking token
    fireEvent.click(getNavButton("Overview"));
    expect(
      screen.queryByRole("alertdialog", { name: /discard unsaved dns/i }),
    ).not.toBeInTheDocument();
    await screen.findByRole("heading", { name: "Protected" });

    const telemetry = screen.getByLabelText("Live telemetry");
    expect(
      within(telemetry).getByText("https://dns.nextdns.io/[hidden]"),
    ).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(secretToken);
  });

  it("defaults Keep in system tray when closed to OFF and persists tray toggles", async () => {
    const firstRender = render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    // Sidebar initially reflects tray OFF
    expect(screen.getByText("Window only")).toBeInTheDocument();

    fireEvent.click(getNavButton("Settings"));
    await screen.findByRole("heading", { name: "Window & System Tray" });

    const keepInTraySwitch = screen.getByRole("switch", {
      name: "Keep in system tray when closed",
    });
    const minimizeToTraySwitch = screen.getByRole("switch", {
      name: "Minimize to system tray",
    });
    const startMinimizedSwitch = screen.getByRole("switch", {
      name: "Start minimized to tray",
    });

    expect(keepInTraySwitch).toHaveAttribute("aria-checked", "false");
    expect(minimizeToTraySwitch).toHaveAttribute("aria-checked", "false");
    expect(startMinimizedSwitch).toHaveAttribute("aria-checked", "false");
    expect(screen.getByText("No tray icon")).toBeInTheDocument();
    expect(
      screen.queryByRole("switch", { name: "Show taskbar icon when minimized" }),
    ).not.toBeInTheDocument();

    // Toggle "Keep in system tray when closed" ON
    fireEvent.click(keepInTraySwitch);
    await waitFor(() => {
      expect(keepInTraySwitch).toHaveAttribute("aria-checked", "true");
    });
    expect(screen.getByText("Tray active")).toBeInTheDocument();
    expect(screen.getByText("Tray on")).toBeInTheDocument();

    // Toggle "Minimize to system tray" ON and verify nested taskbar icon toggle appears
    // below "Start minimized to tray" and defaults to OFF (showTaskbarIconWhenMinimized: false)
    fireEvent.click(minimizeToTraySwitch);
    await waitFor(() => {
      expect(minimizeToTraySwitch).toHaveAttribute("aria-checked", "true");
    });
    const showTaskbarSwitch = await screen.findByRole("switch", {
      name: "Show taskbar icon when minimized",
    });
    expect(showTaskbarSwitch).toHaveAttribute("aria-checked", "false");
    expect(
      Boolean(
        startMinimizedSwitch.compareDocumentPosition(showTaskbarSwitch) &
          Node.DOCUMENT_POSITION_FOLLOWING,
      ),
    ).toBe(true);

    fireEvent.click(showTaskbarSwitch);
    await waitFor(() => {
      expect(showTaskbarSwitch).toHaveAttribute("aria-checked", "true");
    });

    // Unmount and remount App without resetting IPC store to verify persistence
    firstRender.unmount();
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });
    expect(screen.getByText("Tray on")).toBeInTheDocument();

    fireEvent.click(getNavButton("Settings"));
    await screen.findByRole("heading", { name: "Window & System Tray" });
    expect(
      screen.getByRole("switch", { name: "Keep in system tray when closed" }),
    ).toHaveAttribute("aria-checked", "true");
    expect(
      screen.getByRole("switch", { name: "Minimize to system tray" }),
    ).toHaveAttribute("aria-checked", "true");
    expect(
      screen.getByRole("switch", { name: "Show taskbar icon when minimized" }),
    ).toHaveAttribute("aria-checked", "true");
  });

  it("runs read-only Diagnostics and copies the redacted report", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    fireEvent.click(getNavButton("Diagnostics"));
    await screen.findByRole("heading", { name: "Diagnostics" });

    const copyBtn = screen.getByRole("button", {
      name: "Copy Redacted Report",
    });
    expect(copyBtn).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Run Diagnostics" }));

    expect(
      await screen.findByText(/All checks passed \(6\/6\)/i),
    ).toBeInTheDocument();

    const resultsCard = screen.getByLabelText("Diagnostic check results");
    expect(within(resultsCard).getByText("VPN coexistence")).toBeInTheDocument();
    expect(within(resultsCard).getByText("Wintun driver")).toBeInTheDocument();
    expect(
      within(resultsCard).getByText("Encrypted DNS (DoH)"),
    ).toBeInTheDocument();
    expect(
      within(resultsCard).getByText("Discord Web & Gateway"),
    ).toBeInTheDocument();
    expect(
      within(resultsCard).getByText("Roblox ClientSettings"),
    ).toBeInTheDocument();
    expect(
      within(resultsCard).getByText("Service & Runtime Hygiene"),
    ).toBeInTheDocument();

    expect(copyBtn).toBeEnabled();
    fireEvent.click(copyBtn);

    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenCalledTimes(1);
    });
    expect(
      vi.mocked(navigator.clipboard.writeText).mock.calls[0][0],
    ).toContain("vdpi Diagnostics Report");
    expect(await screen.findByRole("button", { name: "Copied" })).toBeInTheDocument();
  });

  it("guards dirty tab switches with ConfirmDialog for both Split Tunnel and DNS & Rules", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    // 1. Split Tunnel dirty-tab ConfirmDialog
    fireEvent.click(getNavButton(/Split Tunnel/i));
    await screen.findByRole("heading", { name: "Split Tunneling" });
    await screen.findByText("Google Chrome");

    fireEvent.click(
      screen.getByRole("switch", { name: /Exclude Google Chrome \(chrome\.exe\)/i }),
    );
    expect(
      screen.getByRole("region", { name: "Unsaved Changes" }),
    ).toBeInTheDocument();

    // Attempt to leave -> ConfirmDialog intercepts
    fireEvent.click(getNavButton("Overview"));
    const splitDialog = await screen.findByRole("alertdialog", {
      name: "Discard unsaved split tunnel changes?",
    });
    // Stay keeps us on Split Tunneling
    fireEvent.click(within(splitDialog).getByRole("button", { name: "Stay" }));
    await waitFor(() => {
      expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    });
    expect(
      screen.getByRole("heading", { name: "Split Tunneling" }),
    ).toBeInTheDocument();

    // Leave again and confirm Discard & Leave
    fireEvent.click(getNavButton("Overview"));
    const splitDialogConfirm = await screen.findByRole("alertdialog", {
      name: "Discard unsaved split tunnel changes?",
    });
    fireEvent.click(
      within(splitDialogConfirm).getByRole("button", {
        name: "Discard & Leave",
      }),
    );
    expect(
      await screen.findByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();

    // 2. DNS & Rules dirty-tab ConfirmDialog
    fireEvent.click(getNavButton("DNS & Rules"));
    await screen.findByRole("heading", { name: "DNS & Rules" });

    fireEvent.click(screen.getByRole("radio", { name: /Quad9/i }));
    expect(
      screen.getByRole("region", { name: "Unsaved DNS and rule changes" }),
    ).toBeInTheDocument();

    // Attempt to leave -> ConfirmDialog intercepts
    fireEvent.click(getNavButton("Overview"));
    const dnsDialog = await screen.findByRole("alertdialog", {
      name: "Discard unsaved DNS & Rules changes?",
    });
    // Stay keeps us on DNS & Rules
    fireEvent.click(within(dnsDialog).getByRole("button", { name: "Stay" }));
    await waitFor(() => {
      expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    });
    expect(
      screen.getByRole("heading", { name: "DNS & Rules" }),
    ).toBeInTheDocument();

    // Leave again and confirm Discard & Leave
    fireEvent.click(getNavButton("Overview"));
    const dnsDialogConfirm = await screen.findByRole("alertdialog", {
      name: "Discard unsaved DNS & Rules changes?",
    });
    fireEvent.click(
      within(dnsDialogConfirm).getByRole("button", {
        name: "Discard & Leave",
      }),
    );
    expect(
      await screen.findByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();
  });

  it("switches to the Settings tab on Cmd+, (metaKey + Comma)", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    expect(getNavButton("Overview")).toHaveAttribute("aria-current", "page");

    fireEvent.keyDown(window, { metaKey: true, code: "Comma" });

    expect(
      await screen.findByRole("heading", { name: "Window & System Tray" }),
    ).toBeInTheDocument();
    expect(getNavButton("Settings")).toHaveAttribute("aria-current", "page");
  });

  it("displays Tray unavailable in Sidebar when traySupported is false and tray prefs are enabled", async () => {
    statusSnapshotOverride = {
      platform: "linux",
      traySupported: false,
    };

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    const sidebar = screen.getByRole("complementary", {
      name: "Application navigation",
    });
    expect(within(sidebar).getByText("Window only")).toBeInTheDocument();

    fireEvent.click(getNavButton("Settings"));
    await screen.findByRole("heading", { name: "Window & System Tray" });

    const keepInTraySwitch = screen.getByRole("switch", {
      name: "Keep in system tray when closed",
    });
    fireEvent.click(keepInTraySwitch);

    await waitFor(() => {
      expect(keepInTraySwitch).toHaveAttribute("aria-checked", "true");
    });

    expect(within(sidebar).getByText("Tray unavailable")).toBeInTheDocument();
    expect(within(sidebar).queryByText("Window only")).not.toBeInTheDocument();
  });

  it("shows Menu bar wording in Sidebar and Settings on macOS", async () => {
    statusSnapshotOverride = {
      platform: "macos",
      traySupported: true,
    };

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    const sidebar = screen.getByRole("complementary", {
      name: "Application navigation",
    });

    fireEvent.click(getNavButton("Settings"));
    expect(
      await screen.findByRole("heading", { name: "Window & Menu Bar" }),
    ).toBeInTheDocument();
    expect(screen.getByText("No menu bar icon")).toBeInTheDocument();

    const keepInMenuBarSwitch = screen.getByRole("switch", {
      name: "Keep in menu bar when closed",
    });
    fireEvent.click(keepInMenuBarSwitch);

    await waitFor(() => {
      expect(keepInMenuBarSwitch).toHaveAttribute("aria-checked", "true");
    });

    expect(screen.getByText("Menu bar active")).toBeInTheDocument();
    expect(within(sidebar).getByText("Menu bar")).toBeInTheDocument();
    expect(within(sidebar).queryByText("Tray on")).not.toBeInTheDocument();
  });

  it("manages Proxy/TUN switching, uninstall, and reinstall from the Installation tab", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    fireEvent.click(getNavButton("Installation"));
    expect(
      await screen.findByRole("heading", { name: "Installation" }),
    ).toBeInTheDocument();

    const engineGroup = screen.getByRole("radiogroup", {
      name: "Engine Mode",
    });
    const proxyBtn = within(engineGroup).getByRole("radio", { name: "Proxy" });
    const tunBtn = within(engineGroup).getByRole("radio", { name: "TUN" });
    expect(tunBtn).toHaveAttribute("aria-checked", "true");

    fireEvent.click(proxyBtn);
    const switchDialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(switchDialog).getByRole("button", { name: /Switch/i }),
    );
    await waitFor(() => {
      expect(proxyBtn).toHaveAttribute("aria-checked", "true");
    });

    // Uninstall -> transitions to first-run setup UI
    fireEvent.click(screen.getByRole("button", { name: "Uninstall Service" }));
    const uninstallDialog = await screen.findByRole("alertdialog", {
      name: "Uninstall vdpi service?",
    });
    fireEvent.click(
      within(uninstallDialog).getByRole("button", { name: "Uninstall Service" }),
    );

    expect(
      await screen.findByRole("heading", { name: "Set Up Protection Engine" }),
    ).toBeInTheDocument();

    // Install Proxy Mode from first-run setup
    fireEvent.click(screen.getByRole("button", { name: "Install & Protect" }));
    expect(
      await screen.findByRole("heading", { name: "Engine & Background Service" }),
    ).toBeInTheDocument();
  });

  it("shows the in-app launch update prompt when an older engine is installed and lets user dismiss into the app", async () => {
    statusSnapshotOverride = {
      installedVersion: "0.5.6",
      bundledEngineVersion: "0.6.1",
      cliVersionRelation: "upgrade_available",
    };

    render(<App />);
    const prompt = await screen.findByRole("dialog", {
      name: /Engine update ready/i,
    });
    expect(prompt).toBeInTheDocument();

    fireEvent.click(within(prompt).getByRole("button", { name: "Not Now" }));
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: /Engine update ready/i }),
      ).not.toBeInTheDocument();
    });

    expect(
      screen.getByRole("heading", { name: "Protected" }),
    ).toBeInTheDocument();
    const sidebar = screen.getByRole("complementary", {
      name: "Application navigation",
    });
    expect(
      within(sidebar).getByRole("button", { name: /Installation/i }),
    ).toBeInTheDocument();
  });

  it("blocks Repair when newer_installed, surfaces readonly DMG banner, and switches live to Türkçe in Settings", async () => {
    statusSnapshotOverride = {
      platform: "macos",
      installedVersion: "0.7.0",
      bundledEngineVersion: "0.6.1",
      cliVersionRelation: "newer_installed",
      runningFromReadonlyDmg: true,
    };

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    // Top-level read-only DMG guidance is visible even on Overview
    expect(
      screen.getByText(/Applications folder/i),
    ).toBeInTheDocument();

    // Installation disables Repair so vdpi never downgrades v0.7.0 -> v0.6.1
    fireEvent.click(getNavButton("Installation"));
    expect(
      await screen.findByRole("heading", { name: "Installation" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /Repair \/ Reinstall/i }),
    ).toBeDisabled();

    // Live language switch to Türkçe in Settings updates the sidebar & view immediately
    fireEvent.click(getNavButton("Settings"));
    const trBtn = await screen.findByRole("radio", { name: "Türkçe" });
    fireEvent.click(trBtn);
    await waitFor(() => {
      const trNav = screen.getByRole("navigation", { name: "Ana gezinme" });
      expect(
        within(trNav).getByRole("button", { name: /Kurulum/i }),
      ).toBeInTheDocument();
    });
  });

  it("releases #root inert and body scroll lock after UpdatePromptDialog -> ConfirmDialog same-commit handoff", async () => {
    let resolveCheckUpdates: ((payload: UpdateCheckPayload) => void) | null =
      null;
    checkUpdatesOverride = () =>
      new Promise<UpdateCheckPayload>((resolve) => {
        resolveCheckUpdates = resolve;
      });

    const rootEl = document.createElement("div");
    rootEl.id = "root";
    document.body.appendChild(rootEl);

    const view = render(<App />, { container: rootEl });
    try {
      await screen.findByRole("heading", { name: "Protected" });

      // Dirty the DNS & Rules tab before the launch update check resolves
      fireEvent.click(getNavButton("DNS & Rules"));
      await screen.findByRole("heading", { name: "DNS & Rules" });
      fireEvent.click(screen.getByRole("radio", { name: /Quad9/i }));
      expect(
        screen.getByRole("region", { name: "Unsaved DNS and rule changes" }),
      ).toBeInTheDocument();

      await waitFor(() => {
        expect(resolveCheckUpdates).not.toBeNull();
      });

      await act(async () => {
        resolveCheckUpdates!({
          currentVersion: "0.6.1",
          latestVersion: "0.7.0",
          hasUpdate: true,
          releaseUrl: "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0",
          releaseNotes: ["Stability improvements"],
        });
      });

      const updateDialog = await screen.findByRole("dialog", {
        name: "Update available",
      });
      expect(rootEl.hasAttribute("inert")).toBe(true);
      expect(document.body.style.overflow).toBe("hidden");

      // Same-commit handoff: closes UpdatePromptDialog and opens dirty-tab ConfirmDialog
      fireEvent.click(
        within(updateDialog).getByRole("button", {
          name: "View in Installation",
        }),
      );

      const confirmDialog = await screen.findByRole("alertdialog", {
        name: "Discard unsaved DNS & Rules changes?",
      });
      expect(
        screen.queryByRole("dialog", { name: "Update available" }),
      ).not.toBeInTheDocument();
      expect(rootEl.hasAttribute("inert")).toBe(true);
      expect(document.body.style.overflow).toBe("hidden");

      // Cancel ConfirmDialog -> both modal locks must be cleanly released
      fireEvent.click(within(confirmDialog).getByRole("button", { name: "Stay" }));
      await waitFor(() => {
        expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
      });

      expect(rootEl.hasAttribute("inert")).toBe(false);
      expect(
        (rootEl as HTMLElement & { inert?: boolean }).inert,
      ).not.toBe(true);
      expect(document.body.style.overflow).not.toBe("hidden");
    } finally {
      view.unmount();
      rootEl.remove();
      document.body.style.overflow = "";
    }
  });

  it("disables TUN segment and shows Wintun hint in Overview on Windows Proxy mode when wintun is not ready", async () => {
    statusSnapshotOverride = (snapshot) => ({
      ...snapshot,
      platform: "windows",
      configuredEngine: "proxy",
      wintun: {
        required: false,
        ready: false,
        message: null,
      },
      live: snapshot.live
        ? {
            ...snapshot.live,
            engine: "proxy",
            mode: "proxy-adaptive",
            socksPort: 11080,
            tunInterface: null,
            physicalNic: null,
          }
        : null,
    });

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    const engineGroup = screen.getByRole("radiogroup");
    const proxyRadio = within(engineGroup).getByRole("radio", {
      name: "Proxy",
    });
    const tunRadio = within(engineGroup).getByRole("radio", { name: "TUN" });

    expect(proxyRadio).toHaveAttribute("aria-checked", "true");
    expect(tunRadio).toHaveAttribute("aria-checked", "false");
    expect(tunRadio).toBeDisabled();
    expect(
      screen.getByText(
        /Add wintun\.dll to the app folder to enable Full-PC \(TUN\) mode/i,
      ),
    ).toBeInTheDocument();
  });

  it("offers in-app Wintun provisioning on Windows and refreshes readiness", async () => {
    let ready = false;
    statusSnapshotOverride = (snapshot) => ({
      ...snapshot,
      platform: "windows",
      configuredEngine: "proxy",
      wintun: { required: false, ready, message: null },
      live: null,
    });
    provisionWintunMock.mockImplementationOnce(async () => {
      ready = true;
      return { ok: true, message: "Wintun is verified and ready." };
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /Installation/i }));
    fireEvent.click(await screen.findByRole("button", { name: "Download verified Wintun" }));
    await waitFor(() => {
      expect(provisionWintunMock).toHaveBeenCalledTimes(1);
      expect(screen.queryByRole("button", { name: "Download verified Wintun" })).not.toBeInTheDocument();
    });
  });

  it("offers Wintun on a fresh Windows setup without blocking Proxy installation", async () => {
    statusSnapshotOverride = (snapshot) => ({
      ...snapshot,
      platform: "windows",
      serviceState: "not_installed",
      configuredEngine: "proxy",
      canInstallFromBundle: true,
      wintun: { required: false, ready: false, message: null },
      live: null,
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /Installation/i }));
    fireEvent.click(await screen.findByRole("radio", { name: /Proxy/i }));
    expect(await screen.findByRole("button", { name: "Download verified Wintun" })).toBeEnabled();
    const install = screen.getByRole("button", { name: "Install & Protect" });
    expect(install).toBeEnabled();
    fireEvent.click(screen.getByRole("radio", { name: "TUN Mode" }));
    expect(install).toBeDisabled();
    expect(provisionWintunMock).not.toHaveBeenCalled();
  });

  it("renders Update cancelled instead of Installation cancelled when an engine upgrade is cancelled", async () => {
    statusSnapshotOverride = {
      installedVersion: "0.5.6",
      bundledEngineVersion: "0.6.1",
      cliVersionRelation: "upgrade_available",
    };
    upgradeServiceOverride = async () => ({
      ok: false,
      cancelled: true,
      message: "Administrator prompt cancelled.",
    });

    render(<App />);
    const prompt = await screen.findByRole("dialog", {
      name: /Engine update ready/i,
    });

    fireEvent.click(
      within(prompt).getByRole("button", { name: "View in Installation" }),
    );
    expect(
      await screen.findByRole("heading", { name: "Installation" }),
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /Update Engine to v0\.6\.1/i }),
    );

    expect(await screen.findByText("Update cancelled")).toBeInTheDocument();
    expect(
      screen.queryByText("Installation cancelled"),
    ).not.toBeInTheDocument();
  });

  it("translates Diagnostics check summaries and details in Turkish mode without raw English leaks", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    fireEvent.click(getNavButton("Settings"));
    const trBtn = await screen.findByRole("radio", { name: "Türkçe" });
    fireEvent.click(trBtn);

    const trNav = await screen.findByRole("navigation", {
      name: "Ana gezinme",
    });
    fireEvent.click(within(trNav).getByRole("button", { name: "Tanılama" }));
    await screen.findByRole("heading", { name: "Tanılama" });

    fireEvent.click(
      screen.getByRole("button", { name: "Tanılamayı Çalıştır" }),
    );
    expect(
      await screen.findByText(/Tüm denetimler geçti \(6\/6\)/i),
    ).toBeInTheDocument();

    const resultsCard = screen.getByLabelText("Tanılama denetim sonuçları");
    expect(
      within(resultsCard).getByText("VPN uyumluluğu"),
    ).toBeInTheDocument();
    expect(
      within(resultsCard).getByText("Wintun sürücüsü"),
    ).toBeInTheDocument();
    expect(
      within(resultsCard).getByText("Şifreli DNS (DoH)"),
    ).toBeInTheDocument();
    expect(
      within(resultsCard).getByText("Çalışma durumu"),
    ).toBeInTheDocument();

    const summaryNodes = resultsCard.querySelectorAll(".diag-check-summary");
    const detailNodes = resultsCard.querySelectorAll(".diag-check-detail");
    expect(summaryNodes.length).toBe(6);
    expect(detailNodes.length).toBeGreaterThanOrEqual(4);
    for (const node of Array.from(summaryNodes)) {
      expect(node.textContent?.trim().length).toBeGreaterThan(0);
    }

    const resultsText = resultsCard.textContent ?? "";
    for (const rawEnglishLeak of [
      "No VPN conflict",
      "Exclude (2 apps)",
      "verified and ready for TUN adapter",
      "Resolved via DoH",
      "QUIC blocking:",
      "TLS 1.3 handshake succeeded",
      "TCP flows",
      "VPN coexistence:",
      "adaptive stage",
      "Engine: TUN",
      "Adapter vdpi-tun0 via",
    ]) {
      expect(resultsText).not.toContain(rawEnglishLeak);
    }
  });

  it("resets network settings via ConfirmDialog from Settings and shows success toast", async () => {
    const resetSpy = vi.fn(async (): Promise<ActionResult> => {
      const current = await getStatus(true);
      return {
        ok: true,
        message: "Network settings reset to defaults.",
        snapshot: {
          ...current,
          serviceState: "stopped",
          live: null,
        },
      };
    });
    resetNetworkSettingsOverride = resetSpy;

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    fireEvent.click(getNavButton("Settings"));
    await screen.findByRole("heading", { name: "Updates & Local Data" });

    const resetBtn = screen.getByRole("button", { name: "Reset Network" });
    expect(resetBtn).toBeEnabled();
    fireEvent.click(resetBtn);

    const confirmDialog = await screen.findByRole("dialog", {
      name: "Reset network settings to defaults",
    });
    fireEvent.click(
      within(confirmDialog).getByRole("button", { name: "Reset Network" }),
    );

    await waitFor(() => {
      expect(resetSpy).toHaveBeenCalledTimes(1);
    });
    expect(
      await screen.findByText("Network settings reset to defaults."),
    ).toBeInTheDocument();
  });

  it("keeps Reset Network available in Installation when bundled engine is missing", async () => {
    statusSnapshotOverride = {
      serviceState: "not_installed",
      live: null,
      canInstallFromBundle: false,
      cliVersionRelation: "bundled_missing",
    };

    render(<App />);
    await screen.findByRole("heading", { name: "Service Not Installed" });

    fireEvent.click(getNavButton(/^Installation/i));
    await screen.findByRole("heading", { name: "Installation" });

    expect(
      screen.getByText("Bundled engine binary not found"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Install & Protect" }),
    ).toBeDisabled();

    const resetButtons = screen.getAllByRole("button", {
      name: "Reset Network",
    });
    expect(resetButtons.length).toBeGreaterThanOrEqual(2);
    for (const btn of resetButtons) {
      expect(btn).toBeEnabled();
    }

    fireEvent.click(resetButtons[0]);
    const confirmDialog = await screen.findByRole("dialog", {
      name: "Reset network settings to defaults",
    });
    expect(confirmDialog).toBeInTheDocument();
  });

  it("downloads, displays live progress, and installs app update in place from UpdatePromptDialog", async () => {
    checkUpdatesOverride = async () => ({
      currentVersion: "0.6.6",
      latestVersion: "v0.7.0",
      hasUpdate: true,
      releaseUrl: "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0",
      releaseNotes: ["In-place SHA-256 self-updater"],
      selfUpdateSupported: true,
      selfUpdateReason: null,
      assetName: "vdpi-desktop-windows-x86_64-portable.zip",
    });

    let resolveInstall: ((result: ActionResult) => void) | null = null;
    const installSpy = vi.fn(
      () =>
        new Promise<ActionResult>((resolve) => {
          resolveInstall = resolve;
        }),
    );
    installAppUpdateOverride = installSpy;

    render(<App />);
    const updateDialog = await screen.findByRole("dialog", {
      name: "Update available",
    });

    expect(
      within(updateDialog).getByRole("button", { name: "Release Page" }),
    ).toBeEnabled();
    const updateNowBtn = within(updateDialog).getByRole("button", {
      name: "Update Now",
    });
    expect(updateNowBtn).toBeEnabled();

    fireEvent.click(updateNowBtn);
    await waitFor(() => {
      expect(installSpy).toHaveBeenCalledTimes(1);
    });

    act(() => {
      appUpdateProgressListener?.({
        stage: "downloading",
        downloadedBytes: 10 * 1024 * 1024,
        totalBytes: 25 * 1024 * 1024,
        percent: 40,
        message: "Downloading...",
      });
    });

    const progress = within(updateDialog).getByTestId("update-prompt-progress");
    expect(progress).toHaveTextContent("Downloading update...");
    expect(progress).toHaveTextContent("40%");
    expect(progress).toHaveTextContent("10.0 MB / 25.0 MB");

    await act(async () => {
      resolveInstall?.({
        ok: true,
        needsRestart: true,
        message: "Updated vdpi Desktop to v0.7.0. Restarting...",
      });
    });

    expect(
      await screen.findByText(
        "Update verified and installed. Restarting vdpi Desktop...",
      ),
    ).toBeInTheDocument();
  });

  it("falls back to Download Latest when selfUpdateSupported is false and supports self-update from InstallationView", async () => {
    checkUpdatesOverride = async () => ({
      currentVersion: "0.6.6",
      latestVersion: "v0.7.0",
      hasUpdate: true,
      releaseUrl: "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0",
      releaseNotes: ["Manual release fallback"],
      selfUpdateSupported: false,
      selfUpdateReason:
        "Automatic desktop updates are supported for AppImage, .deb, and Flatpak packages on Linux x64.",
      assetName: null,
    });

    render(<App />);
    const updateDialog = await screen.findByRole("dialog", {
      name: "Update available",
    });
    expect(
      within(updateDialog).getByRole("button", { name: "Download Latest" }),
    ).toBeEnabled();
    expect(
      within(updateDialog).getByText(
        "Automatic desktop updates are supported for AppImage, .deb, and Flatpak packages on Linux x64.",
      ),
    ).toBeInTheDocument();

    fireEvent.click(
      within(updateDialog).getByRole("button", {
        name: "View in Installation",
      }),
    );
    await screen.findByRole("heading", { name: "Installation" });
    expect(
      screen.getByRole("button", { name: "Download Latest Release" }),
    ).toBeEnabled();
  });

  it("loads the console and copies the unfiltered session", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });
    fireEvent.click(getNavButton("Console"));
    expect(await screen.findByRole("heading", { name: "Console" })).toBeInTheDocument();
    const actions = within(screen.getByRole("group", { name: "Console controls" }));
    fireEvent.click(actions.getByRole("button", { name: "Pause view" }));
    expect(actions.getByRole("button", { name: "Resume view" })).toBeEnabled();
    const search = actions.getByRole("searchbox", { name: "Filter logs" });
    fireEvent.change(search, { target: { value: "does-not-match" } });
    fireEvent.click(await screen.findByRole("button", { name: "Copy full logs" }));
    await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
      expect.stringContaining("vdpi desktop console"),
    ));
  });

  it.each([true, false])("shows the right Settings update action when in-app support is %s", async (supported) => {
    checkUpdatesOverride = async () => ({
      currentVersion: "0.6.6",
      latestVersion: "v0.7.0",
      hasUpdate: true,
      releaseUrl: "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0",
      releaseNotes: [],
      selfUpdateSupported: supported,
      selfUpdateReason: null,
    });
    const installSpy = vi.fn(async (): Promise<ActionResult> => ({
      ok: true,
      code: "already_up_to_date",
      message: "",
    }));
    installAppUpdateOverride = installSpy;

    render(<App />);
    const dialog = await screen.findByRole("dialog", { name: "Update available" });
    fireEvent.click(within(dialog).getByRole("button", { name: "View in Installation" }));
    fireEvent.click(getNavButton("Settings"));
    fireEvent.click(await screen.findByRole("button", { name: "Check for Updates" }));
    expect(await screen.findByRole("button", { name: "View release" })).toBeEnabled();
    if (supported) {
      fireEvent.click(screen.getByRole("button", { name: "Update Now" }));
      await waitFor(() => expect(installSpy).toHaveBeenCalledTimes(1));
    } else {
      expect(screen.queryByRole("button", { name: "Update Now" })).not.toBeInTheDocument();
      expect(installSpy).not.toHaveBeenCalled();
    }
  });

  it("installs app update with progress bar directly from InstallationView when supported", async () => {
    checkUpdatesOverride = async () => ({
      currentVersion: "0.6.6",
      latestVersion: "v0.7.0",
      hasUpdate: true,
      releaseUrl: "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.7.0",
      releaseNotes: ["Direct install card self-update"],
      selfUpdateSupported: true,
      selfUpdateReason: null,
      assetName: "vdpi-desktop-windows-x86_64-portable.zip",
    });

    let resolveInstall: ((result: ActionResult) => void) | null = null;
    const installSpy = vi.fn(
      () =>
        new Promise<ActionResult>((resolve) => {
          resolveInstall = resolve;
        }),
    );
    installAppUpdateOverride = installSpy;

    render(<App />);
    const updateDialog = await screen.findByRole("dialog", {
      name: "Update available",
    });
    fireEvent.click(
      within(updateDialog).getByRole("button", {
        name: "View in Installation",
      }),
    );

    await screen.findByRole("heading", { name: "Installation" });
    const updateBtn = screen.getByRole("button", { name: "Update Now" });
    expect(updateBtn).toBeEnabled();
    expect(
      screen.getByRole("button", { name: "Release Page" }),
    ).toBeEnabled();

    fireEvent.click(updateBtn);
    await waitFor(() => {
      expect(installSpy).toHaveBeenCalledTimes(1);
    });

    act(() => {
      appUpdateProgressListener?.({
        stage: "downloading",
        downloadedBytes: 15 * 1024 * 1024,
        totalBytes: 30 * 1024 * 1024,
        percent: 50,
        message: "Downloading...",
      });
    });

    const progress = screen.getByTestId("installation-app-update-progress");
    expect(progress).toHaveTextContent("Downloading update...");
    expect(progress).toHaveTextContent("50%");
    expect(progress).toHaveTextContent("15.0 MB / 30.0 MB");

    await act(async () => {
      resolveInstall?.({
        ok: true,
        needsRestart: true,
        message: "Updated vdpi Desktop to v0.7.0. Restarting...",
      });
    });

    expect(
      await screen.findByText(
        "Update verified and installed. Restarting vdpi Desktop...",
      ),
    ).toBeInTheDocument();
  });

  it("opens PacketModeWarningModal from Overview and Installation instead of switching immediately and leaves TUN untouched on cancel", async () => {
    const switchSpy = vi.fn();
    const installDriverSpy = vi.fn();
    onSwitchEngineCall = switchSpy;
    onInstallPacketDriverCall = installDriverSpy;

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    // 1. Overview: clicking Packet opens PacketModeWarningModal without calling switchEngine
    const overviewEngineGroup = screen.getByRole("radiogroup");
    expect(
      within(overviewEngineGroup).getByRole("radio", { name: "TUN" }),
    ).toHaveAttribute("aria-checked", "true");
    const overviewPacketRadio = within(overviewEngineGroup).getByRole("radio", {
      name: "Packet",
    });
    expect(overviewPacketRadio).toHaveAttribute("aria-checked", "false");

    fireEvent.click(overviewPacketRadio);
    const overviewModal = await screen.findByTestId("packet-warning-modal");
    expect(overviewModal).toHaveAttribute("role", "alertdialog");
    expect(
      within(overviewModal).getByTestId("packet-warning-confirm"),
    ).toBeDisabled();
    expect(switchSpy).not.toHaveBeenCalled();
    expect(installDriverSpy).not.toHaveBeenCalled();

    // Canceling closes the modal and leaves TUN untouched
    fireEvent.click(within(overviewModal).getByTestId("packet-warning-cancel"));
    await waitFor(() => {
      expect(
        screen.queryByTestId("packet-warning-modal"),
      ).not.toBeInTheDocument();
    });
    expect(
      within(overviewEngineGroup).getByRole("radio", { name: "TUN" }),
    ).toHaveAttribute("aria-checked", "true");
    expect(
      within(overviewEngineGroup).getByRole("radio", { name: "Packet" }),
    ).toHaveAttribute("aria-checked", "false");
    expect(switchSpy).not.toHaveBeenCalled();
    expect(installDriverSpy).not.toHaveBeenCalled();

    // 2. Installation: clicking Packet also opens PacketModeWarningModal without switching
    fireEvent.click(getNavButton("Installation"));
    await screen.findByRole("heading", { name: "Installation" });

    const installEngineGroup = screen.getByRole("radiogroup", {
      name: "Engine Mode",
    });
    expect(
      within(installEngineGroup).getByRole("radio", { name: "TUN" }),
    ).toHaveAttribute("aria-checked", "true");
    fireEvent.click(
      within(installEngineGroup).getByRole("radio", { name: "Packet" }),
    );

    const installModal = await screen.findByTestId("packet-warning-modal");
    expect(installModal).toHaveAttribute("role", "alertdialog");
    expect(switchSpy).not.toHaveBeenCalled();
    expect(installDriverSpy).not.toHaveBeenCalled();

    // Pressing Escape cancels cleanly and keeps TUN selected
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => {
      expect(
        screen.queryByTestId("packet-warning-modal"),
      ).not.toBeInTheDocument();
    });
    expect(
      within(installEngineGroup).getByRole("radio", { name: "TUN" }),
    ).toHaveAttribute("aria-checked", "true");
    expect(switchSpy).not.toHaveBeenCalled();
    expect(installDriverSpy).not.toHaveBeenCalled();
  });

  it("offers to remove WinDivert on Windows when leaving Packet Mode", async () => {
    statusSnapshotOverride = {
      platform: "windows",
      configuredEngine: "packet",
      packetDriver: installedWinDivert,
    };
    const switchSpy = vi.fn();
    const removeSpy = vi.fn();
    onSwitchEngineCall = switchSpy;
    removePacketDriverOverride = removeSpy;
    const dialog = await requestLeavingPacketMode();
    expect(switchSpy).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Keep for later" }));
    await waitFor(() => expect(switchSpy).toHaveBeenCalledWith("proxy"));
    await screen.findByText("Switched engine to Proxy.");
    expect(removeSpy).not.toHaveBeenCalled();
  });

  it("cancels leaving Packet Mode without switching or removing WinDivert", async () => {
    statusSnapshotOverride = {
      platform: "windows", configuredEngine: "packet", packetDriver: installedWinDivert,
    };
    const switchSpy = vi.fn();
    const removeSpy = vi.fn();
    onSwitchEngineCall = switchSpy;
    removePacketDriverOverride = removeSpy;
    const dialog = await requestLeavingPacketMode();
    const cancel = within(dialog).getByRole("button", { name: "Cancel" });
    expect(cancel).toHaveFocus();
    fireEvent.click(cancel);
    expect(dialog).not.toBeInTheDocument();
    expect(switchSpy).not.toHaveBeenCalled();
    expect(removeSpy).not.toHaveBeenCalled();
  });

  it("waits for a successful switch before removing WinDivert and shows a cleanup failure", async () => {
    let switched = false;
    let completeSwitch!: (result: ActionResult) => void;
    switchEngineOverride = vi.fn(() => new Promise<ActionResult>((resolve) => { completeSwitch = resolve; }));
    statusSnapshotOverride = (snapshot) => ({
      ...snapshot, platform: "windows", configuredEngine: switched ? "proxy" : "packet",
      live: snapshot.live ? { ...snapshot.live, engine: switched ? "proxy" : "packet" } : null,
      packetDriver: { ...installedWinDivert, driverActive: !switched },
    });
    const removeSpy = vi.fn(async () => ({ ok: false, message: "WinDivert driver files are locked." }));
    removePacketDriverOverride = removeSpy;
    const dialog = await requestLeavingPacketMode();
    fireEvent.click(within(dialog).getByRole("button", { name: "Switch and remove" }));
    expect(switchEngineOverride).toHaveBeenCalledWith("proxy");
    expect(removeSpy).not.toHaveBeenCalled();
    await act(async () => {
      switched = true;
      completeSwitch({ ok: true, message: "Switched engine to Proxy." });
    });
    expect(await screen.findByText("WinDivert driver files are locked.")).toBeInTheDocument();
    expect(removeSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("radio", { name: "Proxy" })).toHaveAttribute("aria-checked", "true");
    expect(screen.queryByText(/removed from disk/i)).not.toBeInTheDocument();
  });

  it.each([
    { ok: false, message: "Engine switch failed." },
    { ok: false, cancelled: true, message: "Engine switch cancelled." },
    { ok: true, needsRestart: true, message: "Restart required." },
  ])("does not remove WinDivert when the switch reports $message", async (result) => {
    statusSnapshotOverride = {
      platform: "windows", configuredEngine: "packet", packetDriver: installedWinDivert,
    };
    switchEngineOverride = async () => result;
    const removeSpy = vi.fn();
    removePacketDriverOverride = removeSpy;
    const dialog = await requestLeavingPacketMode();
    fireEvent.click(within(dialog).getByRole("button", { name: "Switch and remove" }));
    await screen.findByText(result.message);
    expect(removeSpy).not.toHaveBeenCalled();
  });

  it("skips WinDivert removal when fresh status still shows Packet Mode", async () => {
    statusSnapshotOverride = {
      platform: "windows", configuredEngine: "packet", packetDriver: installedWinDivert,
    };
    const removeSpy = vi.fn();
    removePacketDriverOverride = removeSpy;
    const dialog = await requestLeavingPacketMode();
    fireEvent.click(within(dialog).getByRole("button", { name: "Switch and remove" }));
    expect(await screen.findByText(/WinDivert was not removed/i)).toBeInTheDocument();
    expect(removeSpy).not.toHaveBeenCalled();
  });

  it("does not remove WinDivert if the new engine cannot be verified while protection is running", async () => {
    let switched = false;
    statusSnapshotOverride = (snapshot) => ({
      ...snapshot,
      platform: "windows",
      configuredEngine: switched ? "proxy" : "packet",
      live: switched ? null : snapshot.live,
      packetDriver: installedWinDivert,
    });
    switchEngineOverride = async () => {
      switched = true;
      return { ok: true, message: "Switched engine to Proxy." };
    };
    const removeSpy = vi.fn();
    removePacketDriverOverride = removeSpy;
    const dialog = await requestLeavingPacketMode();
    fireEvent.click(within(dialog).getByRole("button", { name: "Switch and remove" }));
    expect(await screen.findByText(/WinDivert was not removed/i)).toBeInTheDocument();
    expect(removeSpy).not.toHaveBeenCalled();
  });

  it("requires confirmation to remove WinDivert from Settings", async () => {
    let installed = true;
    statusSnapshotOverride = (snapshot) => ({
      ...snapshot, platform: "windows",
      packetDriver: { ...installedWinDivert, installed },
    });
    const removeSpy = vi.fn(async () => {
      installed = false;
      return { ok: true, message: "WinDivert driver removed." };
    });
    removePacketDriverOverride = removeSpy;
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });
    fireEvent.click(getNavButton("Settings"));
    const removeButton = await screen.findByRole("button", { name: "Remove WinDivert" });
    fireEvent.click(removeButton);
    const dialog = await screen.findByRole("alertdialog", { name: "Remove WinDivert" });
    expect(removeSpy).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(removeButton).not.toBeDisabled();
    fireEvent.click(removeButton);
    const reopened = await screen.findByRole("alertdialog", { name: "Remove WinDivert" });
    fireEvent.click(within(reopened).getByRole("button", { name: "Remove WinDivert" }));
    expect(await screen.findByText("WinDivert driver removed.")).toBeInTheDocument();
    expect(removeSpy).toHaveBeenCalledTimes(1);
    expect(removeButton).not.toBeInTheDocument();
  });

  it("lets Settings retry cleanup of a still-loaded driver after leaving Packet Mode", async () => {
    statusSnapshotOverride = {
      platform: "windows", packetDriver: { ...installedWinDivert, driverActive: true },
    };
    const removeSpy = vi.fn(async () => ({ ok: false, needsRestart: true, message: "Restart required." }));
    removePacketDriverOverride = removeSpy;
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });
    fireEvent.click(getNavButton("Settings"));
    const button = await screen.findByRole("button", { name: "Remove WinDivert" });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    const dialog = await screen.findByRole("alertdialog", { name: "Remove WinDivert" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove WinDivert" }));
    expect(await screen.findByText(/Restart Windows, then try again/i)).toBeInTheDocument();
    expect(removeSpy).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/WinDivert files are no longer on disk/i)).not.toBeInTheDocument();
  });

  it("does not remove WinDivert from Settings if Packet Mode resumes before confirmation", async () => {
    let packet = false;
    statusSnapshotOverride = (snapshot) => ({
      ...snapshot, platform: "windows",
      configuredEngine: packet ? "packet" : snapshot.configuredEngine,
      packetDriver: { ...installedWinDivert, driverActive: packet },
    });
    const removeSpy = vi.fn();
    removePacketDriverOverride = removeSpy;
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });
    fireEvent.click(getNavButton("Settings"));
    fireEvent.click(await screen.findByRole("button", { name: "Remove WinDivert" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Remove WinDivert" });
    packet = true;
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove WinDivert" }));
    expect(await screen.findByText(/WinDivert was not removed/i)).toBeInTheDocument();
    expect(removeSpy).not.toHaveBeenCalled();
  });

  it("hides Packet Mode in Overview and Installation when packetDriver.supported is false (macOS)", async () => {
    statusSnapshotOverride = {
      platform: "macos",
      packetDriver: {
        supported: false,
        backend: "unsupported",
        requiresDriverDownload: false,
        installed: false,
        verified: false,
        driverActive: false,
        anticheatWarning: false,
        version: "2.2.2-A",
        installDir: null,
        message: "Packet Mode is not supported on macOS.",
      },
    };

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    const overviewEngineGroup = screen.getByRole("radiogroup");
    expect(
      within(overviewEngineGroup).getByRole("radio", { name: "TUN" }),
    ).toBeInTheDocument();
    expect(
      within(overviewEngineGroup).getByRole("radio", { name: "Proxy" }),
    ).toBeInTheDocument();
    expect(
      within(overviewEngineGroup).queryByRole("radio", { name: /Packet/i }),
    ).not.toBeInTheDocument();

    fireEvent.click(getNavButton("Installation"));
    await screen.findByRole("heading", { name: "Installation" });

    const installEngineGroup = screen.getByRole("radiogroup", {
      name: "Engine Mode",
    });
    expect(
      within(installEngineGroup).getByRole("radio", { name: "TUN" }),
    ).toBeInTheDocument();
    expect(
      within(installEngineGroup).getByRole("radio", { name: "Proxy" }),
    ).toBeInTheDocument();
    expect(
      within(installEngineGroup).queryByRole("radio", { name: /Packet/i }),
    ).not.toBeInTheDocument();
  });

  it("does not advertise usable LAN endpoints without a private address", async () => {
    statusSnapshotOverride = {
      lanShare: { enabled: true, lanIp: null, httpPort: 8080, socksPort: 1080, dnsPort: 53 },
    };
    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });
    fireEvent.click(getNavButton("Settings"));
    const lan = within(await screen.findByTestId("settings-lan-share-card"));
    expect(lan.getByRole("switch")).toHaveAttribute("aria-checked", "true");
    expect(lan.getByTestId("lan-share-status-badge")).toHaveTextContent("No LAN address");
    expect(lan.getByRole("button", { name: "Copy HTTP / HTTPS Proxy" })).toBeDisabled();
    expect(lan.getByRole("button", { name: "Copy SOCKS5 Proxy" })).toBeDisabled();
    expect(lan.getByRole("button", { name: "Copy DNS Port" })).toBeDisabled();
  });

  it("renders LAN & Console Share toggle in Settings and invokes saveLanShare IPC cleanly", async () => {
    const lanShareSpy = vi.fn();
    onSaveLanShareCall = lanShareSpy;

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    fireEvent.click(getNavButton("Settings"));
    const lanCard = await screen.findByTestId("settings-lan-share-card");
    expect(
      within(lanCard).getByRole("heading", { name: "LAN & Console Share" }),
    ).toBeInTheDocument();

    const lanSwitch = within(lanCard).getByRole("switch", {
      name: "Enable LAN & Console Share",
    });
    const statusBadge = within(lanCard).getByTestId("lan-share-status-badge");
    expect(lanSwitch).toHaveAttribute("aria-checked", "false");
    expect(statusBadge).toHaveTextContent("Off");

    // Enable LAN & Console Share
    fireEvent.click(lanSwitch);
    await waitFor(() => {
      expect(lanShareSpy).toHaveBeenCalledWith(true);
      expect(lanSwitch).toHaveAttribute("aria-checked", "true");
      expect(lanSwitch).toBeEnabled();
    });
    expect(statusBadge).toHaveTextContent("Active on LAN");

    // Disable LAN & Console Share
    fireEvent.click(lanSwitch);
    await waitFor(() => {
      expect(lanShareSpy).toHaveBeenCalledWith(false);
      expect(lanSwitch).toHaveAttribute("aria-checked", "false");
      expect(lanSwitch).toBeEnabled();
    });
    expect(statusBadge).toHaveTextContent("Off");
  });

  it("renders Auto-Probe button in Diagnostics and invokes runAutoProbe IPC cleanly", async () => {
    const autoProbeSpy = vi.fn();
    onRunAutoProbeCall = autoProbeSpy;

    render(<App />);
    await screen.findByRole("heading", { name: "Protected" });

    fireEvent.click(getNavButton("Diagnostics"));
    await screen.findByRole("heading", { name: "Diagnostics" });

    const autoProbeBtn = screen.getByRole("button", {
      name: "Run 5s Auto-Probe",
    });
    expect(autoProbeBtn).toBeEnabled();
    expect(autoProbeBtn).toHaveAttribute("data-testid", "btn-run-auto-probe");

    fireEvent.click(autoProbeBtn);
    await waitFor(() => {
      expect(autoProbeSpy).toHaveBeenCalledTimes(1);
    });

    const probeResults = await screen.findByTestId("auto-probe-results-card");
    expect(within(probeResults).getByText("discord.com")).toBeInTheDocument();
    expect(within(probeResults).getByText("roblox.com")).toBeInTheDocument();
    expect(
      within(probeResults).getByText("cloudflare.com"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("auto-probe-recommendation"),
    ).toBeInTheDocument();
  });
});
