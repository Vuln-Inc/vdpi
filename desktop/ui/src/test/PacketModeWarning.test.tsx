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

  const locales = [
    {
      lang: "en",
      title: "Enable Packet Mode",
      guidance: "Use Packet Mode only if both TUN and Proxy fail.",
      gaming: "Switch to TUN before playing.",
      files: "Pausing or switching modes does not by itself delete the driver files.",
      ack: "I understand the anti-cheat and antivirus risks.",
      download: "WinDivert 2.2.2-A will be downloaded and verified.",
      ready: "WinDivert 2.2.2-A is verified and ready.",
      downloadAction: "Download & Enable",
      cancel: "Cancel",
    },
    {
      lang: "tr",
      title: "Paket Modunu Etkinleştir",
      guidance: "Paket Modunu yalnızca TUN ve Proxy işe yaramadığında kullanın.",
      gaming: "Oyuna girmeden önce TUN moduna geçin.",
      files: "Korumayı duraklatmak veya mod değiştirmek tek başına sürücü dosyalarını silmez.",
      ack: "Hile koruması ve antivirüs risklerini anladım.",
      download: "WinDivert 2.2.2-A indirilip doğrulanacak.",
      ready: "WinDivert 2.2.2-A doğrulandı ve hazır.",
      downloadAction: "İndir ve Etkinleştir",
      cancel: "İptal",
    },
  ] as const;

  it.each(locales)("uses one plain title and keeps the Windows warnings in $lang", (copy) => {
    renderWarningModal({ lang: copy.lang });

    const dialog = screen.getByRole("alertdialog", { name: copy.title });
    const content = within(dialog);
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(content.getAllByRole("heading")).toHaveLength(1);
    expect(dialog).toHaveAccessibleDescription(expect.stringContaining(copy.guidance));
    expect(content.getByText(/Riot Vanguard, FACEIT AC, EAC.*BattlEye/)).toHaveTextContent(
      copy.gaming,
    );
    expect(content.getByText(/PUA/)).toHaveTextContent(/HTTPS.*SHA-256/);
    expect(content.getByText(copy.files)).toBeInTheDocument();
    expect(content.getByRole("checkbox", { name: copy.ack })).not.toBeChecked();
    expect(content.getByRole("button", { name: copy.cancel })).toHaveFocus();
  });

  it.each(locales)("distinguishes a verified driver from one that needs downloading in $lang", (copy) => {
    const { unmount } = renderWarningModal({
      lang: copy.lang,
      driverStatus: makeWindowsDriverStatus({ installed: true, verified: false }),
    });
    expect(screen.getByTestId("packet-warning-driver-status")).toHaveTextContent(copy.download);
    expect(screen.getByRole("button", { name: copy.downloadAction })).toBeDisabled();
    unmount();

    renderWarningModal({
      lang: copy.lang,
      driverStatus: makeWindowsDriverStatus({ installed: true, verified: true }),
    });
    expect(screen.getByTestId("packet-warning-driver-status")).toHaveTextContent(copy.ready);
    expect(screen.queryByRole("button", { name: copy.downloadAction })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: copy.title })).toBeDisabled();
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
