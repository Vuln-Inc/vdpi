import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PacketModeWarningModal } from "../components/PacketModeWarningModal";
import { I18nProvider } from "../i18n/context";
import type { LanguagePreference, PacketDriverStatus } from "../types";

function makeWindowsDriverStatus(
  overrides: Partial<PacketDriverStatus> = {},
): PacketDriverStatus {
  return {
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
    ...overrides,
  };
}

function renderWarningModal(
  options: {
    open?: boolean;
    lang?: LanguagePreference;
    platform?: "windows" | "macos" | "linux";
    driverStatus?: PacketDriverStatus | null;
    onConfirm?: () => void;
    onCancel?: () => void;
  } = {},
) {
  const onConfirm = options.onConfirm ?? vi.fn();
  const onCancel = options.onCancel ?? vi.fn();
  const lang = options.lang ?? "en";
  const open = options.open ?? true;
  const platform = options.platform ?? "windows";
  const driverStatus =
    options.driverStatus === undefined
      ? makeWindowsDriverStatus()
      : options.driverStatus;

  const result = render(
    <I18nProvider preference={lang}>
      <PacketModeWarningModal
        open={open}
        platform={platform}
        driverStatus={driverStatus}
        onConfirm={onConfirm}
        onCancel={onCancel}
      />
    </I18nProvider>,
  );

  return { ...result, onConfirm, onCancel };
}

describe("PacketModeWarningModal", () => {
  beforeEach(() => {
    document.body.style.overflow = "";
  });

  afterEach(() => {
    document.body.style.overflow = "";
    vi.clearAllMocks();
  });

  it("renders anti-cheat warning, last-resort guidance, AV/SHA-256 notice, and clean unload info in EN", () => {
    renderWarningModal({ lang: "en" });

    const dialog = screen.getByRole("alertdialog", {
      name: /Enable Packet Mode - Last-Resort Option/i,
    });
    expect(dialog).toHaveAttribute("aria-modal", "true");

    // Last-resort guidance
    expect(
      within(dialog).getByText(/Use only when TUN and Proxy fail on your ISP/i),
    ).toBeInTheDocument();

    // Anti-cheat warning (Vanguard / FACEIT)
    expect(
      within(dialog).getByText(/Riot Vanguard, FACEIT AC/i),
    ).toBeInTheDocument();

    // Antivirus / PUA + SHA-256 notice
    expect(
      within(dialog).getByText(/SHA-256 verification/i),
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/PUA/i)).toBeInTheDocument();

    // Clean unload info
    expect(
      within(dialog).getByText(
        /automatically stops and unloads the WinDivert driver/i,
      ),
    ).toBeInTheDocument();
  });

  it("renders anti-cheat warning, last-resort guidance, AV/SHA-256 notice, and clean unload info in TR", () => {
    renderWarningModal({ lang: "tr" });

    const dialog = screen.getByRole("alertdialog", {
      name: /Paket Modunu Etkinleştir - Son Çare Seçeneği/i,
    });
    expect(dialog).toHaveAttribute("aria-modal", "true");

    // Last-resort guidance
    expect(
      within(dialog).getByText(
        /Yalnızca TUN ve Proxy modları ISS'nizde başarısız olduğunda/i,
      ),
    ).toBeInTheDocument();

    // Anti-cheat warning (Vanguard / FACEIT)
    expect(
      within(dialog).getByText(/Riot Vanguard, FACEIT AC/i),
    ).toBeInTheDocument();

    // Antivirus / PUA + SHA-256 notice
    expect(
      within(dialog).getByText(/SHA-256 doğrulaması/i),
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/PUA/i)).toBeInTheDocument();

    // Clean unload info
    expect(
      within(dialog).getByText(
        /WinDivert sürücüsünü otomatik olarak durdurup bellekten kaldırır/i,
      ),
    ).toBeInTheDocument();
  });

  it("keeps Confirm disabled until the acknowledgement checkbox is checked, then invokes onConfirm", () => {
    const { onConfirm, onCancel } = renderWarningModal({ lang: "en" });

    const dialog = screen.getByTestId("packet-warning-modal");
    const checkbox = within(dialog).getByTestId("packet-warning-checkbox");
    const confirmBtn = within(dialog).getByTestId("packet-warning-confirm");

    expect(checkbox).not.toBeChecked();
    expect(confirmBtn).toBeDisabled();

    // Attempting to click disabled confirm must not invoke onConfirm
    fireEvent.click(confirmBtn);
    expect(onConfirm).not.toHaveBeenCalled();

    // Checking the acknowledgement checkbox enables Confirm
    fireEvent.click(checkbox);
    expect(checkbox).toBeChecked();
    expect(confirmBtn).toBeEnabled();

    // Unchecking disables Confirm again
    fireEvent.click(checkbox);
    expect(checkbox).not.toBeChecked();
    expect(confirmBtn).toBeDisabled();

    // Re-checking and clicking Confirm invokes onConfirm once
    fireEvent.click(checkbox);
    expect(confirmBtn).toBeEnabled();
    fireEvent.click(confirmBtn);

    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(onCancel).not.toHaveBeenCalled();
  });

  it("invokes onCancel without calling onConfirm when Cancel is clicked or Escape is pressed", () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();

    const { rerender } = renderWarningModal({
      lang: "en",
      onConfirm,
      onCancel,
    });

    const dialog = screen.getByTestId("packet-warning-modal");
    fireEvent.click(within(dialog).getByTestId("packet-warning-checkbox"));
    fireEvent.click(within(dialog).getByTestId("packet-warning-cancel"));

    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onConfirm).not.toHaveBeenCalled();

    // Pressing Escape also cancels without calling onConfirm
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(2);
    expect(onConfirm).not.toHaveBeenCalled();

    // Closing and reopening resets the acknowledgement checkbox
    rerender(
      <I18nProvider preference="en">
        <PacketModeWarningModal
          open={false}
          platform="windows"
          driverStatus={makeWindowsDriverStatus()}
          onConfirm={onConfirm}
          onCancel={onCancel}
        />
      </I18nProvider>,
    );
    expect(
      screen.queryByTestId("packet-warning-modal"),
    ).not.toBeInTheDocument();

    rerender(
      <I18nProvider preference="en">
        <PacketModeWarningModal
          open
          platform="windows"
          driverStatus={makeWindowsDriverStatus()}
          onConfirm={onConfirm}
          onCancel={onCancel}
        />
      </I18nProvider>,
    );
    expect(screen.getByTestId("packet-warning-checkbox")).not.toBeChecked();
    expect(screen.getByTestId("packet-warning-confirm")).toBeDisabled();
  });
});
