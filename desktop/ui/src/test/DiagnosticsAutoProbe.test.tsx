import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider, type ResolvedLanguage } from "../i18n/context";
import { getStatus } from "../lib/ipc";
import type { AutoProbeHostResult, AutoProbeReport, DesktopStatusSnapshot } from "../types";
import { DiagnosticsView } from "../views/DiagnosticsView";

function host(
  name: string,
  overrides: Partial<AutoProbeHostResult> = {},
): AutoProbeHostResult {
  return {
    host: name,
    directOk: false,
    desyncOk: false,
    bestStage: null,
    latencyMs: 109,
    detail: "TCP connect timed out",
    ...overrides,
  };
}

function report(
  hosts: AutoProbeHostResult[],
  overrides: Partial<AutoProbeReport> = {},
): AutoProbeReport {
  return {
    ranAtMs: 1,
    elapsedMs: 329,
    dpiDetected: false,
    dnsPoisoned: false,
    recommendedEngine: "proxy",
    recommendedMode: "proxy",
    summary: "No blocking DPI interference detected; recommended engine: Proxy.",
    hosts,
    ...overrides,
  };
}

const en = {
  lang: "en" as const,
  run: "Run 5s Auto-Probe",
  results: "ISP Auto-Probe results",
  zero: "0/3 hosts returned a TLS ServerHello",
  noStage: "No successful stage",
  noReply: "No TLS reply",
  advice: "Check your network connection and DNS, then try again before changing modes.",
  some: "2/3 hosts returned a TLS ServerHello",
  all: "2/2 hosts returned a TLS ServerHello",
  reply: "TLS reply",
  direct: "Direct (no stage)",
  stage: "Stage 1 - Combo",
  numericStage: "Stage 5",
  scope: "A TLS ServerHello is an initial reply. It does not verify a full TLS handshake, any vdpi mode, or whether your apps work.",
  suggestion: "Suggested mode: Proxy. Test it with the apps you use.",
  tunSuggestion: "Suggested mode: TUN. Test it with the apps you use.",
  fallbackScope: "The vdpi CLI probe was unavailable. Desktop ran basic DNS and HTTPS checks on the current connection, without testing desync stages or app functionality.",
  fallbackAdvice: "Run the full Auto-Probe when the CLI is available before choosing a mode.",
  notTested: "Not tested",
  httpsAll: "2/2 hosts passed the HTTPS check",
  httpsSome: "1/2 hosts passed the HTTPS check",
  httpsOk: "HTTPS OK",
  empty: "No host results were returned",
  packetAdvice: "Packet Mode is a last resort and was not tested.",
  packetUnavailable: "Packet Mode is not available on this device.",
  openPacket: "Open Packet Mode in Installation",
};
const tr = {
  lang: "tr" as const,
  run: "5 sn Otomatik Tara",
  results: "İSS Otomatik Tarama sonuçları",
  zero: "TLS ServerHello yanıtı: 0/3 sunucu",
  noStage: "Başarılı aşama yok",
  noReply: "TLS yanıtı yok",
  advice: "Mod değiştirmeden önce ağ bağlantınızı ve DNS ayarlarınızı kontrol edip tekrar deneyin.",
  some: "TLS ServerHello yanıtı: 2/3 sunucu",
  all: "TLS ServerHello yanıtı: 2/2 sunucu",
  reply: "TLS yanıtı",
  direct: "Doğrudan (aşama yok)",
  stage: "Aşama 1 - Kombo",
  numericStage: "Aşama 5",
  scope: "TLS ServerHello bir ilk yanıttır. TLS el sıkışmasının tamamlandığını, herhangi bir vdpi modunun veya uygulamalarınızın çalıştığını doğrulamaz.",
  suggestion: "Önerilen mod: Proxy. Kullandığınız uygulamalarla deneyin.",
  tunSuggestion: "Önerilen mod: TUN. Kullandığınız uygulamalarla deneyin.",
  fallbackScope: "vdpi CLI taraması kullanılamadı. Masaüstü uygulaması mevcut bağlantıda temel DNS ve HTTPS denetimleri yaptı; ayrıştırma aşamalarını veya uygulamaların çalışıp çalışmadığını test etmedi.",
  fallbackAdvice: "Mod seçmeden önce CLI kullanılabilir olduğunda tam Otomatik Taramayı çalıştırın.",
  notTested: "Test edilmedi",
  httpsAll: "HTTPS denetimini geçen sunucu: 2/2",
  httpsSome: "HTTPS denetimini geçen sunucu: 1/2",
  httpsOk: "HTTPS başarılı",
  empty: "Sunucu sonucu alınamadı",
  packetAdvice: "Paket Modu son çaredir ve test edilmedi.",
  packetUnavailable: "Paket Modu bu cihazda kullanılamaz.",
  openPacket: "Kurulumda Paket Modunu Aç",
};

async function runProbe(
  copy: { lang: ResolvedLanguage; run: string; results: string },
  result: AutoProbeReport,
  status: DesktopStatusSnapshot | null = null,
) {
  const onNavigate = vi.fn();
  render(
    <I18nProvider preference={copy.lang}>
      <DiagnosticsView
        status={status}
        onNavigate={onNavigate}
        onRunAutoProbe={async () => result}
      />
    </I18nProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: copy.run }));
  const results = await screen.findByRole("region", { name: copy.results });
  return { results, onNavigate };
}

describe.each([en, tr])("Diagnostics Auto-Probe ($lang)", (copy) => {
  it("shows zero TLS replies without a stage or mode recommendation", async () => {
    const { results } = await runProbe(copy, report([
      host("discord.com"),
      host("gateway.discord.gg"),
      host("www.roblox.com"),
    ]));

    expect(results).toHaveTextContent(copy.zero);
    expect(within(results).getAllByText(copy.noStage)).toHaveLength(3);
    expect(within(results).getAllByText(copy.noReply)).toHaveLength(3);
    expect(screen.getByText(copy.advice)).toBeVisible();
    expect(screen.queryByText(/Some hosts succeeded|Bazı sunucular/)).not.toBeInTheDocument();
    expect(screen.queryByText(/(?:Stage|Aşama) \d/)).not.toBeInTheDocument();
    expect(screen.queryByText(copy.suggestion)).not.toBeInTheDocument();
  });

  it("keeps direct and stage responses distinct in a partial CLI result", async () => {
    // Same parsed DTO shape as the Rust CLI fixture: one stage response, one
    // direct-only TLS response, and one ordinary TCP connection failure.
    const { results } = await runProbe(copy, report([
      host("discord.com", {
        desyncOk: true,
        bestStage: "ComboMultiRecord",
        detail: "direct ok; TLS ServerHello via Stage 1 (ComboMultiRecord)",
      }),
      host("gateway.discord.gg", {
        directOk: true,
        detail: "direct TLS ServerHello ok (desync probe failed: timed out)",
      }),
      host("www.roblox.com"),
    ]));

    expect(results).toHaveTextContent(copy.some);
    expect(within(results).getAllByText(copy.reply)).toHaveLength(2);
    expect(within(results).getByText(copy.scope)).toBeVisible();
    expect(within(within(results).getByRole("row", { name: /^discord\.com/ })).getByRole("cell", { name: copy.stage })).toBeVisible();
    expect(within(within(results).getByRole("row", { name: /^gateway\.discord\.gg/ })).getByRole("cell", { name: copy.direct })).toBeVisible();
    expect(within(within(results).getByRole("row", { name: /^www\.roblox\.com/ })).getByRole("cell", { name: copy.noReply })).toBeVisible();
    expect(within(results).queryByText(copy.suggestion)).not.toBeInTheDocument();
    expect(screen.getByText(copy.suggestion)).toBeVisible();
  });

  it("shows only the stages actually reported when every host replies", async () => {
    const { results } = await runProbe(copy, report([
      host("discord.com", {
        desyncOk: true,
        bestStage: "Stage 5",
        detail: "TLS ServerHello received",
      }),
      host("gateway.discord.gg", {
        desyncOk: true,
        bestStage: "FutureStageName",
        detail: "TLS ServerHello received",
      }),
    ], { recommendedEngine: "tun", recommendedMode: "tun", dpiDetected: true }));

    expect(results).toHaveTextContent(copy.all);
    expect(within(results).getByRole("cell", { name: copy.numericStage })).toBeVisible();
    expect(within(results).getByRole("cell", { name: "FutureStageName" })).toBeVisible();
    expect(within(results).getByText(copy.scope)).toBeVisible();
    expect(screen.getByText(copy.tunSuggestion)).toBeVisible();
    expect(screen.queryByText(/TUN Mode works|TUN Modu İSS'nizde/)).not.toBeInTheDocument();
  });

  it("reports direct HTTPS instead of desync when the CLI probe is unavailable", async () => {
    const directHttps = {
      directOk: true,
      desyncOk: true,
      detail: "Reachable directly (HTTP 200) - bypass not tested",
    };
    const { results } = await runProbe(copy, report([
      host("discord.com", directHttps),
      host("clientsettings.roblox.com", directHttps),
    ], {
      recommendedEngine: "tun",
      recommendedMode: "combo",
      summary: "All probed endpoints responded cleanly - TUN mode with DoH is ready.",
    }));

    expect(results).toHaveTextContent(copy.httpsAll);
    expect(within(results).getAllByRole("cell", { name: copy.notTested })).toHaveLength(2);
    expect(within(results).getAllByText(copy.httpsOk)).toHaveLength(2);
    expect(within(results).getByText(copy.fallbackScope)).toBeVisible();
    expect(screen.getByText(copy.fallbackAdvice)).toBeVisible();
    expect(screen.queryByText(copy.tunSuggestion)).not.toBeInTheDocument();
    expect(results).not.toHaveTextContent("TLS ServerHello");
  });

  it("does not show the fallback's active-path placeholder as a tested stage", async () => {
    const { results } = await runProbe(copy, report([
      host("discord.com", {
        desyncOk: true,
        bestStage: "combo",
        detail: "Reachable (HTTP 200)",
      }),
      host("clientsettings.roblox.com", { detail: "Reachability check failed" }),
    ], {
      dpiDetected: true,
      recommendedEngine: "tun",
      recommendedMode: "combo",
      summary: "DPI or reachability interference detected - TUN mode with DoH is recommended.",
    }));

    expect(results).toHaveTextContent(copy.httpsSome);
    expect(within(results).getAllByRole("cell", { name: copy.notTested })).toHaveLength(2);
    expect(within(results).getByText(copy.httpsOk)).toBeVisible();
    expect(results).not.toHaveTextContent(/combo|(?:Stage|Aşama) \d/i);
    expect(screen.getByText(copy.fallbackAdvice)).toBeVisible();
  });

  it("distinguishes a report without any host results from a 0/3 outcome", async () => {
    const { results } = await runProbe(copy, report([]));

    expect(results).toHaveTextContent(copy.empty);
    expect(results).not.toHaveTextContent("0/0");
    expect(within(results).queryByRole("table")).not.toBeInTheDocument();
    expect(screen.queryByText(copy.suggestion)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: copy.openPacket })).not.toBeInTheDocument();
  });

  const packetReport = report([
    host("discord.com", { detail: "direct blocked (TLS reset); userspace desync failed" }),
    host("gateway.discord.gg", { detail: "direct blocked (TLS reset); userspace desync failed" }),
    host("www.roblox.com", { directOk: true, detail: "direct TLS ServerHello ok" }),
  ], { recommendedEngine: "packet", recommendedMode: "packet", dpiDetected: true });

  it("offers Packet Mode as an untested last resort even if a different host replied", async () => {
    const { results, onNavigate } = await runProbe(copy, packetReport, {
      ...await getStatus(),
      platform: "windows",
    });

    expect(within(results).getByText(copy.reply)).toBeVisible();
    expect(within(results).getAllByText(copy.noReply)).toHaveLength(2);
    expect(screen.getByText(copy.packetAdvice, { exact: false })).toBeVisible();
    expect(screen.queryByText(copy.suggestion)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: copy.openPacket }));
    expect(onNavigate).toHaveBeenCalledExactlyOnceWith("installation");
  });

  it("explains that Packet Mode is unavailable without offering its action on macOS", async () => {
    await runProbe(copy, packetReport, { ...await getStatus(), platform: "macos" });

    expect(screen.getByText(copy.packetUnavailable, { exact: false })).toBeVisible();
    expect(screen.queryByRole("button", { name: copy.openPacket })).not.toBeInTheDocument();
  });
});
