import { createTranslator } from "./context";

const en = {
  // Header
  title: "Installation",
  subtitle:
    "Install, update, repair, or remove the background vdpi engine.",

  // Loading
  loadingStatus: "Checking installation status...",

  // App Release Update Card
  releaseCardTitle: "New Desktop Release Available",
  releaseCardBadge: "Update",
  releaseVersionSummary: "{current} -> {latest}",
  releaseNotesLabel: "What's new",
  btnUpdateAppNow: "Update Now",
  btnUpdatingApp: "Updating...",
  btnReleasePage: "Release Page",
  btnDownloadRelease: "Download Latest Release",
  btnCheckAgain: "Check Again",
  btnChecking: "Checking...",
  appUpdateVerifiedHint:
    "Downloads directly from GitHub Releases, verifies SHA-256, and restarts automatically.",
  appUpdateStageChecking: "Checking latest release...",
  appUpdateStageDownloading: "Downloading update...",
  appUpdateStageVerifying: "Verifying SHA-256 checksum...",
  appUpdateStageExtracting: "Extracting verified package...",
  appUpdateStageInstalling: "Installing update...",
  appUpdateStageRestarting: "Restarting vdpi Desktop...",
  appUpdateStageFailed: "Update failed.",

  // macOS Read-only DMG Notice
  dmgNoticeTitle: "Running from a read-only disk image",
  dmgNoticeDesc:
    "Drag vdpi Desktop.app into your Applications folder before installing or updating so macOS can register the background service reliably.",

  // Bundled binary missing warning
  bundledMissingTitle: "Bundled engine binary not found",
  bundledMissingDesc:
    "The vdpi engine executable is missing from the application folder. Re-extract the full release archive or check your antivirus quarantine.",

  // First-time setup card (not_installed)
  setupCardTitle: "Set Up Protection Engine",
  setupCardSubtitle:
    "Choose how vdpi routes traffic on this device. You can switch modes at any time.",
  statusNotInstalled: "Not Installed",
  engineGroupAria: "Engine mode",

  engineProxyTitle: "Proxy Mode",
  engineProxyBadge: "Recommended",
  engineProxyDesc:
    "Local HTTP/SOCKS5 proxy for browsers and proxy-aware apps with zero driver changes. Does not cover Discord voice, most games, or per-app split tunneling.",

  engineTunTitle: "TUN Mode",
  engineTunBadge: "System-wide",
  engineTunDesc:
    "Virtual adapter that protects all apps, games, and voice clients with per-app split tunneling.",

  enginePacketTitle: "Packet Mode",
  enginePacketBadge: "Last resort",
  enginePacketDesc:
    "Raw-packet desync for strict ISPs when TUN and Proxy cannot connect. On Windows, downloads signed WinDivert on demand (conflicts with kernel anti-cheats). On Linux, uses native NFQUEUE.",
  enginePacketUnsupportedDesc:
    "Packet Mode is not supported on macOS. Use TUN (utun) or Proxy instead.",

  // Packet driver status, controls & progress
  packetDriverSectionTitle: "Packet Driver",
  packetDriverBackendWin: "WinDivert {version} (Windows)",
  packetDriverBackendLinux: "Linux Kernel NFQUEUE",
  packetDriverStatusNotDownloaded: "Not downloaded",
  packetDriverStatusInstalled: "Installed",
  packetDriverStatusVerified: "Installed & SHA-256 verified",
  packetDriverStatusInvalid: "SHA-256 verification failed",
  packetDriverStatusActive: "Driver active (WinDivert loaded)",
  packetDriverStatusNativeNfqueue: "Native Linux NFQUEUE (no download needed)",
  packetDriverStatusUnsupportedMac: "Unsupported on macOS",
  packetDriverHintNotDownloaded:
    "WinDivert is not bundled with vdpi. Download and verify it on demand only if TUN and Proxy fail on your ISP.",
  packetDriverHintVerified:
    "Signed WinDivert files passed SHA-256 verification and remain unloaded until Packet Mode starts.",
  packetDriverHintActive:
    "WinDivert is currently loaded in the kernel. Switch to TUN or pause protection before launching Vanguard, FACEIT, EAC, or BattlEye.",
  btnDownloadPacketDriver: "Download & Verify Driver",
  btnDownloadingPacketDriver: "Downloading driver...",
  btnRemovePacketDriver: "Remove Driver",
  packetDriverRemovalBlocked: "Switch to TUN or Proxy and wait for WinDivert to unload before removing the driver files.",
  btnRemovingPacketDriver: "Removing driver...",
  packetDriverProgressDownloading: "Downloading official WinDivert archive...",
  packetDriverProgressVerifying: "Verifying SHA-256 checksums...",
  packetDriverProgressExtracting: "Extracting verified driver files...",
  packetDriverProgressReady: "WinDivert driver verified and ready.",
  packetDriverProgressRemoved: "WinDivert driver unloaded and deleted from disk.",
  packetDriverProgressFailed: "Driver download or verification failed.",

  // PacketModeWarningModal
  packetModalTitle: "Packet Mode - Last-Resort Warning",
  packetModalSubtitle:
    "Review these technical trade-offs before enabling Packet Mode or downloading the WinDivert driver.",
  packetModalBullet1Title: "Last-resort fallback only",
  packetModalBullet1Desc:
    "Use TUN or Proxy first. Packet Mode is only needed when strict ISP middleboxes block standard userspace handshakes.",
  packetModalBullet2Title: "Kernel anti-cheat conflict",
  packetModalBullet2Desc:
    "WinDivert conflicts with Vanguard, FACEIT, Easy Anti-Cheat (EAC), and BattlEye. Pause protection or switch back to TUN before launching games using kernel anti-cheats.",
  packetModalBullet3Title: "Antivirus PUA notice & SHA-256 check",
  packetModalBullet3Desc:
    "Some security tools flag WinDivert as a Potentially Unwanted Application (PUA) because it inspects raw packets. vdpi downloads the official signed release directly and verifies pinned SHA-256 checksums before use.",
  packetModalBullet4Title: "Automatic unload & clean deletion",
  packetModalBullet4Desc:
    "vdpi automatically stops and deletes the WinDivert service whenever you pause, stop, switch back to TUN/Proxy, or uninstall, and you can delete the driver files from disk anytime.",
  packetModalCheckboxLabel:
    "I understand Packet Mode is a last resort and I will switch to TUN or pause before launching games with Vanguard, FACEIT, EAC, or BattlEye.",
  packetModalConfirm: "Continue with Packet Mode",
  packetModalCancel: "Cancel",

  // Wintun warning strip (missing vs SHA-256 invalid)
  wintunMissingTitle: "wintun.dll is required for TUN Mode",
  wintunMissingDesc:
    "Place wintun.dll next to vdpi.exe in the application folder, or select Proxy Mode instead.",
  wintunProvisionDesc:
    "Download verified Wintun for TUN Mode. Windows may ask for administrator permission. Proxy Mode works without Wintun.",
  wintunInvalidTitle: "wintun.dll failed SHA-256 verification",
  wintunInvalidDesc:
    "The wintun.dll file in the application folder does not match the expected SHA-256 hash and may be corrupted or outdated. Replace it with the official copy from the vdpi release archive, or use Proxy Mode instead.",
  wintunStillMissing: "wintun.dll is still missing from the application folder.",
  wintunStillInvalid:
    "wintun.dll still fails SHA-256 verification. Replace it with the official copy and re-check.",
  wintunRecheckReady: "wintun.dll verified. TUN Mode is ready.",
  wintunRecheckError: "Could not re-check wintun.dll status. Try again.",
  btnRecheckWintun: "Re-check",
  btnRechecking: "Checking...",
  btnSwitchToProxy: "Switch to Proxy",

  // Platform-accurate elevation notes
  elevationWindows:
    "Windows will show an administrator (UAC) prompt to register the background service.",
  elevationMacTun:
    "macOS will ask for your administrator password to install the system TUN service.",
  elevationLinuxTun:
    "Linux will show a Polkit authentication prompt to install the system TUN service.",
  elevationLinuxPacket:
    "Linux will show a Polkit authentication prompt to configure NFQUEUE packet mode.",
  elevationUnixProxy:
    "No administrator password required for Proxy Mode - installs as a user background service.",

  // Setup primary CTA & progress
  btnInstallAndProtect: "Install & Protect",
  btnInstalling: "Installing...",
  progressInstalling: "Installing vdpi engine and starting protection...",
  progressInstallingWindows:
    "Installing vdpi engine and starting protection... Approve the Windows administrator (UAC) prompt if shown.",
  progressInstallingMacTun:
    "Installing vdpi engine and starting protection... Enter your macOS administrator password if prompted.",
  progressInstallingLinuxTun:
    "Installing vdpi engine and starting protection... Approve the Linux Polkit authentication prompt if shown.",
  progressUpgrading:
    "Updating vdpi engine while preserving your configuration...",
  progressRepairing: "Repairing and re-registering the background service...",
  progressUninstalling:
    "Stopping protection and removing the background service...",
  progressSwitchingEngine:
    "Switching engine mode and restarting protection...",

  // Collapsible "What gets installed" details
  detailsToggleLabel: "What gets installed",
  detailsItemBinaryWin:
    "Copies the bundled vdpi.exe engine binary into the service directory.",
  detailsItemBinaryUnix:
    "Installs the bundled vdpi engine binary for the background service.",
  detailsItemServiceWin:
    "Registers a Windows background service so protection starts reliably.",
  detailsItemServiceMac:
    "Registers a macOS LaunchDaemon / LaunchAgent for background protection.",
  detailsItemServiceLinux:
    "Registers a systemd background service for automatic protection.",
  detailsItemConfig:
    "Writes config.toml for DNS, split tunnel, and engine settings (never touches browser profiles).",
  detailsItemUninstall:
    "Can be uninstalled cleanly at any time from this screen.",

  // Error recovery banner
  errorTitleCancelled: "Installation cancelled",
  errorTitleCancelledUpgrade: "Update cancelled",
  errorTitleCancelledRepair: "Repair cancelled",
  errorTitleWintun: "TUN driver unavailable",
  errorTitlePacketDriver: "Packet driver unavailable",
  errorTitleAntivirus: "Blocked by security software",
  errorTitleGeneric: "Operation failed",
  errorHintCancelled:
    "Approve the system elevation prompt to finish setting up vdpi.",
  errorHintCancelledUpgrade:
    "Approve the system elevation prompt to finish updating vdpi.",
  errorHintCancelledRepair:
    "Approve the system elevation prompt to finish repairing the background service.",
  errorHintWintun:
    "wintun.dll could not be loaded. Switch to Proxy Mode or inspect the application folder.",
  errorHintWintunInvalid:
    "wintun.dll failed SHA-256 verification. Replace it with the official copy in the application folder or switch to Proxy Mode.",
  errorHintPacketDriverMissing:
    "WinDivert is not installed yet. Download and verify the driver first, or switch back to TUN or Proxy.",
  errorHintPacketDriverInvalid:
    "WinDivert failed SHA-256 verification. Remove and re-download the driver, or switch back to TUN or Proxy.",
  errorHintAntivirus:
    "Security software may have quarantined vdpi.exe or wintun.dll. Allow the app folder and retry.",
  btnTryProxyInstead: "Try Proxy Mode Instead",
  btnRetry: "Retry",
  btnOpenAppFolder: "Open App Folder",
  btnOpenDiagnostics: "Open Diagnostics",
  btnDismissError: "Dismiss error",

  // Post-install callout
  postInstallActiveTitle: "Protection is active",
  postInstallActiveDesc:
    "The background vdpi service is installed and running. Go to Overview to monitor live status and throughput.",
  postInstallReadyTitle: "Engine installed",
  postInstallReadyDesc:
    "The background vdpi service is installed. Go to Overview to start and monitor protection.",
  btnGoToOverview: "Go to Overview",
  btnDismissNotice: "Dismiss notice",

  // Installed engine management card
  engineCardTitle: "Engine & Background Service",
  badgeRunning: "Running",
  badgeStopped: "Stopped",
  badgeUpgradeAvailable: "Update Ready",
  badgeUpToDate: "Up to Date",
  badgeNewerInstalled: "Newer Installed",
  badgeRepairNeeded: "Repair Needed",
  badgeBundleMissing: "Bundle Missing",
  badgeVersionUnknown: "Version Unknown",

  // Bundled engine upgrade banner
  upgradeBannerTitle: "Bundled engine {version} is ready",
  upgradeBannerDesc:
    "Update the installed engine from {installed} to {bundled}. Your DNS, split tunnel, and domain rules are preserved.",
  btnUpdateEngine: "Update Engine to {version}",
  btnUpdatingEngine: "Updating...",

  // Live version stale banner
  liveStaleTitle: "Service restart recommended",
  liveStaleDesc:
    "Engine on disk ({installed}) differs from the running process ({live}). Repair or restart protection to load the updated binary.",

  // Repair needed banner
  repairNeededTitle: "Service installation needs repair",
  repairNeededDesc:
    "The background service registration or binary looks incomplete. Run Repair / Reinstall to restore vdpi without losing your config.",

  // Newer installed notice
  newerInstalledTitle: "Newer engine version detected",
  newerInstalledDesc:
    "Installed engine {installed} is newer than bundled {bundled}. Repair / Reinstall is disabled so vdpi never downgrades your engine.",

  // Status grid
  metaInstalledEngine: "Installed Engine",
  metaBundledEngine: "Bundled Engine",
  metaEngineMode: "Engine Mode",
  metaServiceState: "Service State",
  valueUnknown: "Unknown",
  valueUnavailable: "Unavailable",
  engineLabelTun: "TUN (System-wide)",
  engineLabelProxy: "Proxy (Local)",
  engineLabelPacket: "Packet (Last resort)",
  switchEngineProxy: "Proxy",
  switchEngineTun: "TUN",
  switchEnginePacket: "Packet",
  switchEngineWintunMissing:
    "TUN requires wintun.dll next to vdpi.exe in the app folder.",
  switchEngineWintunInvalid:
    "TUN is unavailable because wintun.dll failed SHA-256 verification.",
  switchEnginePacketUnsupported:
    "Packet Mode is only supported on Windows and Linux.",
  switchEnginePacketDriverMissing:
    "Packet Mode requires downloading the verified WinDivert driver first.",
  serviceLabelRunning: "Running",
  serviceLabelStopped: "Stopped",
  serviceLabelNotInstalled: "Not Installed",

  // Engine switch confirm dialog (when active protection is running)
  switchEngineProxyTitle: "Switch engine to Proxy?",
  switchEngineTunTitle: "Switch engine to TUN?",
  switchEnginePacketTitle: "Switch engine to Packet Mode?",
  switchEngineProxyDesc:
    "Switching engines restarts protection and will briefly interrupt active games, voice calls, and ongoing connections. Proxy mode only covers browsers and proxy-aware apps (not Discord voice, most games, or per-app split tunneling).{adminNote}",
  switchEngineTunDesc:
    "Switching engines restarts protection and will briefly interrupt active games, voice calls, and ongoing connections while the system-wide TUN adapter starts.{adminNote}",
  switchEnginePacketDesc:
    "Switching to Packet Mode restarts protection and briefly interrupts active connections. On Windows, WinDivert loads only while protection is active and conflicts with kernel anti-cheats (Vanguard, FACEIT, EAC, BattlEye).{adminNote}",
  switchEngineAdminWindows:
    " Windows may show an administrator (UAC) prompt to restart the background service.",
  switchEngineAdminMac:
    " macOS may ask for your administrator password to restart the background service.",
  switchEngineAdminLinux:
    " Linux may show a Polkit authentication prompt to restart the background service.",
  switchEngineProxyConfirm: "Switch to Proxy",
  switchEngineTunConfirm: "Switch to TUN",
  switchEnginePacketConfirm: "Switch to Packet",

  // Management actions
  btnRepairReinstall: "Repair / Reinstall",
  btnRepairing: "Repairing...",
  btnCheckUpdates: "Check for Updates",
  btnUninstallService: "Uninstall Service",
  btnUninstalling: "Uninstalling...",
  repairDisabledNewerHint:
    "Disabled because a newer engine version is already installed.",
  repairDisabledBundleHint:
    "Disabled because the bundled engine binary is missing.",
  repairDisabledUnknownHint:
    "Disabled because the installed engine version could not be verified.",

  // Paths & Local Data card
  pathsCardTitle: "Paths & Local Data",
  pathConfigLabel: "Configuration",
  pathLogsLabel: "Logs",
  btnOpenFolder: "Open Folder",
  btnOpenConfigFolderAria: "Open Folder - Configuration",
  btnOpenLogsFolderAria: "Open Folder - Logs",
  btnAppFolder: "App Folder",
  networkRecoveryLabel: "Network recovery",
  networkRecoveryDesc:
    "Reset OS proxy/PAC, WinHTTP, orphan TUN routes, and DNS cache to defaults (works even if antivirus removed vdpi.exe).",
  btnResetNetwork: "Reset Network",
  btnResettingNetwork: "Resetting...",

  // Confirm dialogs
  repairDialogTitle: "Repair / Reinstall background service?",
  repairDialogDesc:
    "This re-copies bundled engine {version} and re-registers the background service. Active connections may reconnect briefly while your configuration stays intact.",
  repairDialogDescNoVersion:
    "This re-copies the bundled engine and re-registers the background service. Active connections may reconnect briefly while your configuration stays intact.",
  repairDialogConfirm: "Repair / Reinstall",

  uninstallDialogTitle: "Uninstall vdpi service?",
  uninstallDialogDesc:
    "This stops protection and removes the background vdpi service. Your config.toml and desktop preferences remain on disk.",
  uninstallDialogConfirm: "Uninstall Service",
  cancel: "Cancel",
} as const;

export type InstallationStringKey = keyof typeof en;
type InstallationDict = Record<InstallationStringKey, string>;

const tr: InstallationDict = {
  // Header
  title: "Kurulum",
  subtitle:
    "Arka plan vdpi motorunu kurun, güncelleyin, onarın veya kaldırın.",

  // Loading
  loadingStatus: "Kurulum durumu denetleniyor...",

  // App Release Update Card
  releaseCardTitle: "Yeni Masaüstü Sürümü Mevcut",
  releaseCardBadge: "Güncelleme",
  releaseVersionSummary: "{current} -> {latest}",
  releaseNotesLabel: "Yenilikler",
  btnUpdateAppNow: "Şimdi Güncelle",
  btnUpdatingApp: "Güncelleniyor...",
  btnReleasePage: "Sürüm Sayfası",
  btnDownloadRelease: "Son Sürümü İndir",
  btnCheckAgain: "Tekrar Kontrol Et",
  btnChecking: "Kontrol ediliyor...",
  appUpdateVerifiedHint:
    "Doğrudan GitHub Sürümleri üzerinden indirir, SHA-256 doğrular ve otomatik yeniden başlar.",
  appUpdateStageChecking: "Son sürüm denetleniyor...",
  appUpdateStageDownloading: "Güncelleme indiriliyor...",
  appUpdateStageVerifying: "SHA-256 doğrulaması yapılıyor...",
  appUpdateStageExtracting: "Doğrulanmış paket çıkarılıyor...",
  appUpdateStageInstalling: "Güncelleme kuruluyor...",
  appUpdateStageRestarting: "vdpi Desktop yeniden başlatılıyor...",
  appUpdateStageFailed: "Güncelleme başarısız oldu.",

  // macOS Read-only DMG Notice
  dmgNoticeTitle: "Salt okunur disk görüntüsünden çalışıyor",
  dmgNoticeDesc:
    "macOS'un arka plan servisini güvenilir şekilde kaydedebilmesi için kurulum veya güncellemeden önce vdpi Desktop.app uygulamasını Uygulamalar klasörüne sürükleyin.",

  // Bundled binary missing warning
  bundledMissingTitle: "Paketli motor ikili dosyası bulunamadı",
  bundledMissingDesc:
    "vdpi motor dosyası uygulama klasöründe eksik. Sürüm arşivini eksiksiz çıkarın veya antivirüs karantinasını kontrol edin.",

  // First-time setup card (not_installed)
  setupCardTitle: "Koruma Motorunu Kur",
  setupCardSubtitle:
    "vdpi'nin bu cihazda trafiği nasıl yönlendireceğini seçin. Modu istediğiniz zaman değiştirebilirsiniz.",
  statusNotInstalled: "Kurulu Değil",
  engineGroupAria: "Motor modu",

  engineProxyTitle: "Proxy Modu",
  engineProxyBadge: "Önerilen",
  engineProxyDesc:
    "Sürücü değişikliği gerektirmeyen yerel HTTP/SOCKS5 proxy; tarayıcıları ve proxy destekli uygulamaları kapsar. Discord sesini, çoğu oyunu veya uygulama bazlı bölünmüş tüneli kapsamaz.",

  engineTunTitle: "TUN Modu",
  engineTunBadge: "Tüm sistem",
  engineTunDesc:
    "Uygulama bazlı bölünmüş tünelle tüm uygulamaları, oyunları ve sesli sohbetleri koruyan sanal bağdaştırıcı.",

  enginePacketTitle: "Paket Modu",
  enginePacketBadge: "Son çare",
  enginePacketDesc:
    "TUN ve Proxy bağlanamadığında katı İSS'ler için ham paket ayrıştırma. Windows'ta imzalı WinDivert sürücüsünü isteğe bağlı indirir (çekirdek anti-cheat yazılımlarıyla çakışır). Linux'ta yerleşik NFQUEUE kullanır.",
  enginePacketUnsupportedDesc:
    "Paket Modu macOS'ta desteklenmez. Bunun yerine TUN (utun) veya Proxy kullanın.",

  // Packet driver status, controls & progress
  packetDriverSectionTitle: "Paket Sürücüsü",
  packetDriverBackendWin: "WinDivert {version} (Windows)",
  packetDriverBackendLinux: "Linux Çekirdeği NFQUEUE",
  packetDriverStatusNotDownloaded: "İndirilmedi",
  packetDriverStatusInstalled: "Kurulu",
  packetDriverStatusVerified: "Kurulu ve SHA-256 doğrulandı",
  packetDriverStatusInvalid: "SHA-256 doğrulaması başarısız",
  packetDriverStatusActive: "Sürücü etkin (WinDivert yüklü)",
  packetDriverStatusNativeNfqueue: "Yerleşik Linux NFQUEUE (indirme gerekmez)",
  packetDriverStatusUnsupportedMac: "macOS'ta desteklenmez",
  packetDriverHintNotDownloaded:
    "WinDivert, vdpi ile paketli gelmez. Yalnızca İSS'nizde TUN ve Proxy başarısız olursa isteğe bağlı indirip doğrulayın.",
  packetDriverHintVerified:
    "İmzalı WinDivert dosyaları SHA-256 doğrulamasından geçti ve Paket Modu başlayana kadar yüklü kalmaz.",
  packetDriverHintActive:
    "WinDivert şu anda çekirdekte yüklü. Vanguard, FACEIT, EAC veya BattlEye açmadan önce TUN moduna geçin veya korumayı duraklatın.",
  btnDownloadPacketDriver: "Sürücüyü İndir ve Doğrula",
  btnDownloadingPacketDriver: "Sürücü indiriliyor...",
  btnRemovePacketDriver: "Sürücüyü Kaldır",
  packetDriverRemovalBlocked: "Sürücü dosyalarını kaldırmadan önce TUN veya Proxy moduna geçin ve WinDivert’in devre dışı kalmasını bekleyin.",
  btnRemovingPacketDriver: "Sürücü kaldırılıyor...",
  packetDriverProgressDownloading: "Resmi WinDivert arşivi indiriliyor...",
  packetDriverProgressVerifying: "SHA-256 doğrulama toplamları denetleniyor...",
  packetDriverProgressExtracting: "Doğrulanmış sürücü dosyaları çıkarılıyor...",
  packetDriverProgressReady: "WinDivert sürücüsü doğrulandı ve hazır.",
  packetDriverProgressRemoved: "WinDivert sürücüsü kaldırıldı ve diskten silindi.",
  packetDriverProgressFailed: "Sürücü indirme veya doğrulama başarısız oldu.",

  // PacketModeWarningModal
  packetModalTitle: "Paket Modu - Son Çare Uyarısı",
  packetModalSubtitle:
    "Paket Modunu etkinleştirmeden veya WinDivert sürücüsünü indirmeden önce bu teknik detayları inceleyin.",
  packetModalBullet1Title: "Yalnızca son çare olarak kullanın",
  packetModalBullet1Desc:
    "Önce TUN veya Proxy kullanın. Paket Modu yalnızca katı İSS DPI sistemleri standart kullanıcı alanı el sıkışmalarını engellediğinde gerekir.",
  packetModalBullet2Title: "Çekirdek anti-cheat çakışması",
  packetModalBullet2Desc:
    "WinDivert; Vanguard, FACEIT, Easy Anti-Cheat (EAC) ve BattlEye ile çakışır. Çekirdek anti-cheat kullanan oyunları açmadan önce korumayı duraklatın veya TUN moduna geçin.",
  packetModalBullet3Title: "Antivirüs PUA uyarısı ve SHA-256 doğrulaması",
  packetModalBullet3Desc:
    "Bazı güvenlik yazılımları ham paket incelediği için WinDivert'i İstenmeyebilecek Uygulama (PUA) olarak işaretleyebilir. vdpi resmi imzalı sürümü doğrudan indirir ve kullanmadan önce sabitlenmiş SHA-256 toplamlarını doğrular.",
  packetModalBullet4Title: "Otomatik kaldırma ve temiz silme",
  packetModalBullet4Desc:
    "vdpi duraklattığınızda, durdurduğunuzda, TUN/Proxy moduna döndüğünüzde veya kaldırdığınızda WinDivert servisini otomatik durdurup siler; sürücü dosyalarını istediğiniz zaman diskten kaldırabilirsiniz.",
  packetModalCheckboxLabel:
    "Paket Modunun son çare olduğunu ve Vanguard, FACEIT, EAC veya BattlEye kullanan oyunları açmadan önce TUN moduna geçeceğimi veya duraklatacağımı anlıyorum.",
  packetModalConfirm: "Paket Modu ile Devam Et",
  packetModalCancel: "İptal",

  // Wintun warning strip (missing vs SHA-256 invalid)
  wintunMissingTitle: "TUN Modu için wintun.dll gerekli",
  wintunMissingDesc:
    "wintun.dll dosyasını uygulama klasöründe vdpi.exe yanına yerleştirin veya bunun yerine Proxy Modunu seçin.",
  wintunProvisionDesc:
    "TUN Modu için doğrulanmış Wintun'u indirin. Windows yönetici onayı isteyebilir. Proxy Modu Wintun olmadan çalışır.",
  wintunInvalidTitle: "wintun.dll SHA-256 doğrulamasından geçemedi",
  wintunInvalidDesc:
    "Uygulama klasöründeki wintun.dll dosyası beklenen SHA-256 karmasıyla eşleşmiyor; bozuk veya eski olabilir. Resmi vdpi sürüm arşivindeki kopyayla değiştirin veya bunun yerine Proxy Modunu kullanın.",
  wintunStillMissing: "wintun.dll uygulama klasöründe hâlâ eksik.",
  wintunStillInvalid:
    "wintun.dll hâlâ SHA-256 doğrulamasından geçemiyor. Resmi kopyayla değiştirip yeniden denetleyin.",
  wintunRecheckReady: "wintun.dll doğrulandı. TUN Modu hazır.",
  wintunRecheckError: "wintun.dll durumu yeniden denetlenemedi. Tekrar deneyin.",
  btnRecheckWintun: "Yeniden Denetle",
  btnRechecking: "Denetleniyor...",
  btnSwitchToProxy: "Proxy'ye Geç",

  // Platform-accurate elevation notes
  elevationWindows:
    "Arka plan servisini kaydetmek için Windows yönetici (UAC) onayı isteyecektir.",
  elevationMacTun:
    "Sistem TUN servisini kurmak için macOS yönetici parolanızı isteyecektir.",
  elevationLinuxTun:
    "Sistem TUN servisini kurmak için Linux Polkit kimlik doğrulama penceresi açacaktır.",
  elevationLinuxPacket:
    "Linux, NFQUEUE paket modunu yapılandırmak için Polkit kimlik doğrulama penceresi açacaktır.",
  elevationUnixProxy:
    "Proxy Modu için yönetici parolası gerekmez - kullanıcı arka plan servisi olarak kurulur.",

  // Setup primary CTA & progress
  btnInstallAndProtect: "Kur ve Koru",
  btnInstalling: "Kuruluyor...",
  progressInstalling: "vdpi motoru kuruluyor ve koruma başlatılıyor...",
  progressInstallingWindows:
    "vdpi motoru kuruluyor ve koruma başlatılıyor... Görüntülenirse Windows yönetici (UAC) onayını kabul edin.",
  progressInstallingMacTun:
    "vdpi motoru kuruluyor ve koruma başlatılıyor... İstenirse macOS yönetici parolanızı girin.",
  progressInstallingLinuxTun:
    "vdpi motoru kuruluyor ve koruma başlatılıyor... Görüntülenirse Linux Polkit kimlik doğrulamasını onaylayın.",
  progressUpgrading:
    "Yapılandırmanız korunarak vdpi motoru güncelleniyor...",
  progressRepairing: "Arka plan servisi onarılıyor ve yeniden kaydediliyor...",
  progressUninstalling:
    "Koruma durduruluyor ve arka plan servisi kaldırılıyor...",
  progressSwitchingEngine:
    "Motor modu değiştiriliyor ve koruma yeniden başlatılıyor...",

  // Collapsible "What gets installed" details
  detailsToggleLabel: "Kurulum içeriği",
  detailsItemBinaryWin:
    "Paketli vdpi.exe motor dosyasını servis dizinine kopyalar.",
  detailsItemBinaryUnix:
    "Arka plan servisi için paketli vdpi motor dosyasını kurar.",
  detailsItemServiceWin:
    "Korumanın güvenilir başlaması için bir Windows arka plan servisi kaydeder.",
  detailsItemServiceMac:
    "Arka plan koruması için bir macOS LaunchDaemon / LaunchAgent kaydeder.",
  detailsItemServiceLinux:
    "Otomatik koruma için bir systemd arka plan servisi kaydeder.",
  detailsItemConfig:
    "DNS, bölünmüş tünel ve motor ayarları için config.toml oluşturur (tarayıcı profillerine dokunmaz).",
  detailsItemUninstall:
    "Bu ekrandan istediğiniz zaman temiz şekilde kaldırılabilir.",

  // Error recovery banner
  errorTitleCancelled: "Kurulum iptal edildi",
  errorTitleCancelledUpgrade: "Güncelleme iptal edildi",
  errorTitleCancelledRepair: "Onarım iptal edildi",
  errorTitleWintun: "TUN sürücüsü kullanılamıyor",
  errorTitlePacketDriver: "Paket sürücüsü kullanılamıyor",
  errorTitleAntivirus: "Güvenlik yazılımı tarafından engellendi",
  errorTitleGeneric: "İşlem başarısız oldu",
  errorHintCancelled:
    "vdpi kurulumunu tamamlamak için sistem yönetici onayını kabul edin.",
  errorHintCancelledUpgrade:
    "vdpi'yi güncelleme işlemini tamamlamak için sistem yönetici onayını kabul edin.",
  errorHintCancelledRepair:
    "Arka plan servisini onarmayı tamamlamak için sistem yönetici onayını kabul edin.",
  errorHintWintun:
    "wintun.dll yüklenemedi. Proxy Moduna geçin veya uygulama klasörünü kontrol edin.",
  errorHintWintunInvalid:
    "wintun.dll SHA-256 doğrulamasından geçemedi. Uygulama klasöründeki dosyayı resmi kopyayla değiştirin veya Proxy Moduna geçin.",
  errorHintPacketDriverMissing:
    "WinDivert henüz kurulmadı. Önce sürücüyü indirip doğrulayın veya TUN ya da Proxy moduna dönün.",
  errorHintPacketDriverInvalid:
    "WinDivert SHA-256 doğrulamasından geçemedi. Sürücüyü kaldırıp yeniden indirin veya TUN ya da Proxy moduna dönün.",
  errorHintAntivirus:
    "Güvenlik yazılımı vdpi.exe veya wintun.dll dosyasını karantinaya almış olabilir. Uygulama klasörüne izin verip tekrar deneyin.",
  btnTryProxyInstead: "Proxy Modunu Dene",
  btnRetry: "Tekrar Dene",
  btnOpenAppFolder: "Uygulama Klasörünü Aç",
  btnOpenDiagnostics: "Tanılamayı Aç",
  btnDismissError: "Hatayı kapat",

  // Post-install callout
  postInstallActiveTitle: "Koruma etkin",
  postInstallActiveDesc:
    "Arka plan vdpi servisi kuruldu ve çalışıyor. Canlı durumu ve veri akışını izlemek için Genel Bakış ekranına geçin.",
  postInstallReadyTitle: "Motor kuruldu",
  postInstallReadyDesc:
    "Arka plan vdpi servisi kuruldu. Korumayı başlatmak ve izlemek için Genel Bakış ekranına geçin.",
  btnGoToOverview: "Genel Bakışa Git",
  btnDismissNotice: "Bildirimi kapat",

  // Installed engine management card
  engineCardTitle: "Motor ve Arka Plan Servisi",
  badgeRunning: "Çalışıyor",
  badgeStopped: "Durduruldu",
  badgeUpgradeAvailable: "Güncelleme Hazır",
  badgeUpToDate: "Güncel",
  badgeNewerInstalled: "Daha Yeni Kurulu",
  badgeRepairNeeded: "Onarım Gerekli",
  badgeBundleMissing: "Paket Eksik",
  badgeVersionUnknown: "Sürüm Bilinmiyor",

  // Bundled engine upgrade banner
  upgradeBannerTitle: "Paketli {version} motoru hazır",
  upgradeBannerDesc:
    "Kurulu motoru {installed} sürümünden {bundled} sürümüne güncelleyin. DNS, bölünmüş tünel ve alan adı kurallarınız korunur.",
  btnUpdateEngine: "Motoru {version} Sürümüne Güncelle",
  btnUpdatingEngine: "Güncelleniyor...",

  // Live version stale banner
  liveStaleTitle: "Servisi yeniden başlatın",
  liveStaleDesc:
    "Diskteki motor ({installed}) çalışan süreçten ({live}) farklı. Güncel dosyayı yüklemek için servisi onarın veya yeniden başlatın.",

  // Repair needed banner
  repairNeededTitle: "Servis kurulumunun onarılması gerekiyor",
  repairNeededDesc:
    "Arka plan servis kaydı veya ikili dosya eksik görünüyor. Yapılandırmanızı kaybetmeden vdpi'yi geri yüklemek için Onar / Yeniden Kur seçeneğini çalıştırın.",

  // Newer installed notice
  newerInstalledTitle: "Daha yeni motor sürümü algılandı",
  newerInstalledDesc:
    "Kurulu {installed} motoru paketli {bundled} sürümünden daha yeni. vdpi'yi yanlışlıkla eski sürüme düşürmemek için Onar / Yeniden Kur devre dışı bırakıldı.",

  // Status grid
  metaInstalledEngine: "Kurulu Motor",
  metaBundledEngine: "Paketli Motor",
  metaEngineMode: "Motor Modu",
  metaServiceState: "Servis Durumu",
  valueUnknown: "Bilinmiyor",
  valueUnavailable: "Yok",
  engineLabelTun: "TUN (Tüm sistem)",
  engineLabelProxy: "Proxy (Yerel)",
  engineLabelPacket: "Paket (Son çare)",
  switchEngineProxy: "Proxy",
  switchEngineTun: "TUN",
  switchEnginePacket: "Paket",
  switchEngineWintunMissing:
    "TUN modu için uygulama klasöründe vdpi.exe yanında wintun.dll gerekir.",
  switchEngineWintunInvalid:
    "wintun.dll SHA-256 doğrulamasından geçemediği için TUN kullanılamıyor.",
  switchEnginePacketUnsupported:
    "Paket Modu yalnızca Windows ve Linux'ta desteklenir.",
  switchEnginePacketDriverMissing:
    "Paket Modu için önce doğrulanmış WinDivert sürücüsünün indirilmesi gerekir.",
  serviceLabelRunning: "Çalışıyor",
  serviceLabelStopped: "Durduruldu",
  serviceLabelNotInstalled: "Kurulu Değil",

  // Engine switch confirm dialog (when active protection is running)
  switchEngineProxyTitle: "Motor Proxy olarak değiştirilsin mi?",
  switchEngineTunTitle: "Motor TUN olarak değiştirilsin mi?",
  switchEnginePacketTitle: "Motor Paket Moduna geçirilsin mi?",
  switchEngineProxyDesc:
    "Motor değiştirmek korumayı yeniden başlatır; etkin oyunlar, sesli aramalar ve mevcut bağlantılar kısa süreliğine kesilir. Proxy modu yalnızca tarayıcıları ve proxy destekli uygulamaları kapsar (Discord sesini, çoğu oyunu veya uygulama bazlı bölünmüş tüneli değil).{adminNote}",
  switchEngineTunDesc:
    "Motor değiştirmek korumayı yeniden başlatır; tüm sistem için TUN bağdaştırıcısı başlarken etkin oyunlar, sesli aramalar ve mevcut bağlantılar kısa süreliğine kesilir.{adminNote}",
  switchEnginePacketDesc:
    "Paket Moduna geçmek korumayı yeniden başlatır ve etkin bağlantıları kısa süreliğine keser. Windows'ta WinDivert yalnızca koruma etkinken yüklenir ve çekirdek anti-cheat yazılımlarıyla (Vanguard, FACEIT, EAC, BattlEye) çakışır.{adminNote}",
  switchEngineAdminWindows:
    " Arka plan servisini yeniden başlatmak için Windows yönetici (UAC) onayı istenebilir.",
  switchEngineAdminMac:
    " Arka plan servisini yeniden başlatmak için macOS yönetici parolası istenebilir.",
  switchEngineAdminLinux:
    " Arka plan servisini yeniden başlatmak için Linux Polkit kimlik doğrulama penceresi açılabilir.",
  switchEngineProxyConfirm: "Proxy'ye Geç",
  switchEngineTunConfirm: "TUN'a Geç",
  switchEnginePacketConfirm: "Paket Moduna Geç",

  // Management actions
  btnRepairReinstall: "Onar / Yeniden Kur",
  btnRepairing: "Onarılıyor...",
  btnCheckUpdates: "Güncelleme Denetle",
  btnUninstallService: "Servisi Kaldır",
  btnUninstalling: "Kaldırılıyor...",
  repairDisabledNewerHint:
    "Daha yeni bir motor sürümü zaten kurulu olduğu için devre dışı.",
  repairDisabledBundleHint:
    "Paketli motor ikili dosyası eksik olduğu için devre dışı.",
  repairDisabledUnknownHint:
    "Kurulu motor sürümü doğrulanamadığı için devre dışı.",

  // Paths & Local Data card
  pathsCardTitle: "Yollar ve Yerel Veriler",
  pathConfigLabel: "Yapılandırma",
  pathLogsLabel: "Günlükler",
  btnOpenFolder: "Klasörü Aç",
  btnOpenConfigFolderAria: "Klasörü Aç - Yapılandırma",
  btnOpenLogsFolderAria: "Klasörü Aç - Günlükler",
  btnAppFolder: "Uygulama Klasörü",
  networkRecoveryLabel: "Ağ kurtarma",
  networkRecoveryDesc:
    "OS proxy/PAC, WinHTTP, sahipsiz TUN yollarını ve DNS önbelleğini varsayılanlara sıfırlayın (antivirüs vdpi.exe dosyasını silse bile çalışır).",
  btnResetNetwork: "Ağı Sıfırla",
  btnResettingNetwork: "Sıfırlanıyor...",

  // Confirm dialogs
  repairDialogTitle: "Arka plan servisi onarılsın mı?",
  repairDialogDesc:
    "Bu işlem paketli {version} motorunu yeniden kopyalar ve arka plan servisini tekrar kaydeder. Etkin bağlantılar kısa süreliğine yeniden kurulabilir; yapılandırmanız korunur.",
  repairDialogDescNoVersion:
    "Bu işlem paketli motoru yeniden kopyalar ve arka plan servisini tekrar kaydeder. Etkin bağlantılar kısa süreliğine yeniden kurulabilir; yapılandırmanız korunur.",
  repairDialogConfirm: "Onar / Yeniden Kur",

  uninstallDialogTitle: "vdpi servisi kaldırılsın mı?",
  uninstallDialogDesc:
    "Bu işlem korumayı durdurur ve vdpi'yi çalıştıran arka plan servisini kaldırır. config.toml ve masaüstü tercihleriniz diskte kalır.",
  uninstallDialogConfirm: "Servisi Kaldır",
  cancel: "İptal",
};

export const INSTALLATION_STRINGS: {
  en: Record<InstallationStringKey, string>;
  tr: Record<InstallationStringKey, string>;
} = { en, tr };

export const tInstallation = createTranslator(INSTALLATION_STRINGS);
