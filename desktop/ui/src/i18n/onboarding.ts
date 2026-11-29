import { interpolate, type ResolvedLanguage } from "./context";

const en = {
  // Dialog chrome
  dialogAria: "vdpi setup and tutorial",
  closeAria: "Close tutorial",
  stepLabel: "Step {current} of {total}",
  stepNavAria: "Tutorial steps",
  stepLanguage: "Language",
  stepHowItWorks: "How it works",
  stepControls: "Controls",
  stepStart: "Get started",

  // Navigation buttons
  btnBack: "Back",
  btnNext: "Continue",
  btnSkip: "Skip for now",
  btnDone: "Done",
  btnClose: "Close",

  // Step 1: Language (first-first)
  langTitle: "Choose your language",
  langSubtitle:
    "Select how vdpi is displayed. You can change this anytime in Settings.",
  langEnglishName: "English",
  langEnglishSub: "English (International)",
  langTurkishName: "Türkçe",
  langTurkishSub: "Türkçe (Türkiye)",
  langSystemLabel: "Match OS language automatically",
  langSystemHint: "Currently detected: {detected}",
  langActiveBadge: "Selected",

  // Step 2: How vdpi works + Engine comparison
  howTitle: "Local packet shaping, zero remote servers",
  howSubtitle:
    "vdpi modifies TLS/TCP handshakes directly on your machine so traffic goes straight to its destination without VPN latency.",
  diagramApps: "Your apps",
  diagramEngine: "vdpi · TUN",
  diagramLocal: "Local only",
  diagramInternet: "Direct internet",
  engineTunTitle: "TUN Mode",
  engineTunBadge: "Default",
  engineTunPoint1: "Protects every app system-wide via a virtual adapter",
  engineTunPoint2: "Covers browsers, Discord voice, Steam, games, and UDP/QUIC",
  engineTunPoint3: "Supports per-app Split Tunneling",
  engineProxyTitle: "Proxy Mode",
  engineProxyBadge: "Lightweight",
  engineProxyPoint1: "Runs a local HTTP & SOCKS5 proxy on 127.0.0.1",
  engineProxyPoint2: "No administrator prompt or virtual network adapter",
  engineProxyPoint3: "Covers proxy-aware web browsers and TCP apps only",

  // Step 3: Everyday controls
  controlsTitle: "Built-in tools when you need them",
  controlsSubtitle:
    "Everything runs locally and stays reversible in one click.",
  ctrlSplitTitle: "Split Tunnel",
  ctrlSplitDesc:
    "Exclude games or anti-cheat, or protect only chosen apps in TUN mode with one-click presets.",
  ctrlDnsTitle: "Encrypted DNS & Rules",
  ctrlDnsDesc:
    "Cloudflare, Google, Quad9, AdGuard, or custom DoH plus domain bypass/include rules and VPN auto-yield.",
  ctrlDiagTitle: "Diagnostics & Reset",
  ctrlDiagDesc:
    "Run live DNS and handshake checks anytime, or use Reset Network to restore OS defaults cleanly.",
  ctrlTrayTitle: "Pause & System Tray",
  ctrlTrayDesc:
    "Pause protection in one click without uninstalling, or keep vdpi tucked in the tray.",

  // Step 4: Choose what to do (Run for now vs Install, TUN default)
  startTitle: "How would you like to run vdpi?",
  startSubtitle:
    "TUN is selected by default for full-PC coverage. Pick temporary session or permanent background service.",
  engineSelectorLabel: "Default engine",
  engineTunOption: "TUN (Default)",
  engineProxyOption: "Proxy",
  engineTunHint:
    "Full-PC coverage for browsers, Discord voice, and games. Requires a one-time admin prompt.",
  engineProxyHint:
    "Browser and proxy-aware TCP apps only. No admin prompt needed.",
  engineWintunUnavailable:
    "wintun.dll is missing beside vdpi.exe. Use Proxy mode or restore wintun.dll to enable TUN.",

  modeRunTitle: "Run for now",
  modeRunBadge: "Temporary",
  modeRunDesc:
    "Start protection for this session only. No background service or startup entry is registered.",
  modeRunBullet1: "Stops and restores network settings when you close vdpi",
  modeRunBullet2: "Ideal for testing or occasional use",

  modeInstallTitle: "Install background service",
  modeInstallBadge: "Always on",
  modeInstallDesc:
    "Install the native OS service so protection stays active silently even after you close the window.",
  modeInstallBullet1: "Starts automatically with your computer",
  modeInstallBullet2: "Pause, switch engines, or uninstall anytime",

  ctaRunTun: "Run TUN for now",
  ctaRunProxy: "Run Proxy for now",
  ctaStartingSession: "Starting session...",
  ctaInstallTun: "Install TUN service",
  ctaInstallProxy: "Install Proxy service",
  ctaInstallingService: "Installing service...",

  alreadyInstalledTitle: "Background service is already installed",
  alreadyInstalledDesc:
    "Your {engine} service is already configured ({state}). You can manage or switch engines anytime from Overview or Installation.",
  stateRunning: "running",
  stateStopped: "paused",
  sessionStartedToast: "Temporary {engine} session is now active.",
  errorSwitchToProxy: "Try Proxy mode instead",
} as const;

export type OnboardingStringKey = keyof typeof en;
type OnboardingDict = Record<OnboardingStringKey, string>;

const tr: OnboardingDict = {
  // Dialog chrome
  dialogAria: "vdpi kurulum ve tanıtım rehberi",
  closeAria: "Rehberi kapat",
  stepLabel: "Adım {current} / {total}",
  stepNavAria: "Rehber adımları",
  stepLanguage: "Dil",
  stepHowItWorks: "Nasıl çalışır",
  stepControls: "Kontroller",
  stepStart: "Başlangıç",

  // Navigation buttons
  btnBack: "Geri",
  btnNext: "Devam et",
  btnSkip: "Şimdilik atla",
  btnDone: "Tamamla",
  btnClose: "Kapat",

  // Step 1: Language (first-first)
  langTitle: "Dilinizi seçin",
  langSubtitle:
    "vdpi arayüz dilini seçin. İstediğiniz zaman Ayarlar'dan değiştirebilirsiniz.",
  langEnglishName: "English",
  langEnglishSub: "English (Uluslararası)",
  langTurkishName: "Türkçe",
  langTurkishSub: "Türkçe (Türkiye)",
  langSystemLabel: "İşletim sistemi dilini otomatik takip et",
  langSystemHint: "Algılanan dil: {detected}",
  langActiveBadge: "Seçili",

  // Step 2: How vdpi works + Engine comparison
  howTitle: "Yerel paket işleme, uzak sunucu yok",
  howSubtitle:
    "vdpi, TLS/TCP el sıkışmalarını doğrudan bilgisayarınızda işler; trafik VPN gecikmesi olmadan doğrudan hedefe gider.",
  diagramApps: "Uygulamalarınız",
  diagramEngine: "vdpi · TUN",
  diagramLocal: "Yalnızca yerel",
  diagramInternet: "Doğrudan internet",
  engineTunTitle: "TUN Modu",
  engineTunBadge: "Varsayılan",
  engineTunPoint1: "Sanal bağdaştırıcı ile sistemdeki tüm uygulamaları korur",
  engineTunPoint2: "Tarayıcıları, Discord sesini, Steam'i, oyunları ve UDP/QUIC'i kapsar",
  engineTunPoint3: "Uygulama bazlı Bölünmüş Tünel desteği sunar",
  engineProxyTitle: "Proxy Modu",
  engineProxyBadge: "Hafif",
  engineProxyPoint1: "127.0.0.1 üzerinde yerel HTTP ve SOCKS5 proxy çalıştırır",
  engineProxyPoint2: "Yönetici izni veya sanal ağ bağdaştırıcısı gerektirmez",
  engineProxyPoint3: "Yalnızca proxy destekli tarayıcıları ve TCP uygulamalarını kapsar",

  // Step 3: Everyday controls
  controlsTitle: "İhtiyacınız olduğunda yerleşik araçlar",
  controlsSubtitle:
    "Her şey yerel olarak çalışır ve tek tıkla geri alınabilir.",
  ctrlSplitTitle: "Bölünmüş Tünel",
  ctrlSplitDesc:
    "TUN modunda oyunları veya anti-cheat yazılımlarını hariç tutun ya da yalnızca seçili uygulamaları koruyun.",
  ctrlDnsTitle: "Şifreli DNS ve Kurallar",
  ctrlDnsDesc:
    "Cloudflare, Google, Quad9, AdGuard veya özel DoH, alan adı kuralları ve otomatik VPN önceliği.",
  ctrlDiagTitle: "Tanılama ve Sıfırlama",
  ctrlDiagDesc:
    "Canlı DNS ve el sıkışma testleri çalıştırın veya Ağı Sıfırla ile işletim sistemi ayarlarını temizleyin.",
  ctrlTrayTitle: "Duraklat ve Sistem Tepsisi",
  ctrlTrayDesc:
    "Servisi kaldırmadan tek tıkla duraklatın veya vdpi'yi sistem tepsisinde hazır tutun.",

  // Step 4: Choose what to do (Run for now vs Install, TUN default)
  startTitle: "vdpi'yi nasıl kullanmak istersiniz?",
  startSubtitle:
    "Tam PC kapsamı için varsayılan olarak TUN seçilidir. Geçici oturumu veya kalıcı arka plan servisini seçin.",
  engineSelectorLabel: "Varsayılan motor",
  engineTunOption: "TUN (Varsayılan)",
  engineProxyOption: "Proxy",
  engineTunHint:
    "Tarayıcılar, Discord sesi ve oyunlar için tam PC kapsamı. Tek seferlik yönetici onayı gerekir.",
  engineProxyHint:
    "Yalnızca tarayıcı ve proxy destekli TCP uygulamaları. Yönetici onayı gerekmez.",
  engineWintunUnavailable:
    "vdpi.exe yanında wintun.dll eksik. Proxy modunu kullanın veya TUN için wintun.dll dosyasını geri yükleyin.",

  modeRunTitle: "Şimdilik çalıştır",
  modeRunBadge: "Geçici",
  modeRunDesc:
    "Korumayı yalnızca bu oturum için başlatır. Arka plan servisi veya başlangıç kaydı oluşturmaz.",
  modeRunBullet1: "vdpi'yi kapattığınızda durur ve ağ ayarlarını geri yükler",
  modeRunBullet2: "Deneme veya ara sıra kullanım için idealdir",

  modeInstallTitle: "Arka plan servisini kur",
  modeInstallBadge: "Her zaman açık",
  modeInstallDesc:
    "Yerel sistem servisini kurar; pencereyi kapatsanız bile koruma arka planda sessizce devam eder.",
  modeInstallBullet1: "Bilgisayarınız açıldığında otomatik başlar",
  modeInstallBullet2: "İstediğiniz zaman duraklatın, motor değiştirin veya kaldırın",

  ctaRunTun: "Şimdilik TUN ile çalıştır",
  ctaRunProxy: "Şimdilik Proxy ile çalıştır",
  ctaStartingSession: "Oturum başlatılıyor...",
  ctaInstallTun: "TUN servisini kur",
  ctaInstallProxy: "Proxy servisini kur",
  ctaInstallingService: "Servis kuruluyor...",

  alreadyInstalledTitle: "Arka plan servisi zaten kurulu",
  alreadyInstalledDesc:
    "{engine} servisiniz zaten yapılandırılmış ({state}). Genel Bakış veya Kurulum sekmesinden istediğiniz zaman yönetebilirsiniz.",
  stateRunning: "çalışıyor",
  stateStopped: "duraklatıldı",
  sessionStartedToast: "Geçici {engine} oturumu artık etkin.",
  errorSwitchToProxy: "Bunun yerine Proxy modunu dene",
};

export const ONBOARDING_STRINGS = { en, tr } as const;

export function tOnboarding(
  lang: ResolvedLanguage,
  key: OnboardingStringKey,
  vars?: Record<string, string | number>,
): string {
  return interpolate(ONBOARDING_STRINGS[lang][key], vars);
}
