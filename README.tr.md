<div align="center">

[English](./README.md) | **Türkçe**

# <sup><img src="./desktop/src-tauri/icons/128x128.png" width="26" height="26" align="middle" alt=""></sup> vdpi

Engelli siteleri ve çevrimiçi oyunları kendi cihazınızda açın.  
vdpi masaüstü ve mobilde %100 yerel olarak çalışır, dış aktarma sunucusu veya uzak sunucu kullanmaz. Trafiğiniz doğrudan internete gider.

[![Sürüm](https://img.shields.io/badge/Release-v0.7.1-38bdf8?style=for-the-badge&logo=github)](https://github.com/Vuln-Inc/vdpi/releases/latest)
[![Lisans: MIT](https://img.shields.io/badge/License-MIT-34d399?style=for-the-badge)](./LICENSE)
[![Platformlar](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android%20%7C%20iOS-818cf8?style=for-the-badge)](#kurulum)

[Kurulum](#kurulum) | [Nasıl Çalışır](#nasıl-çalışır) | [Komutlar](#komutlar) | [Belgeler](#belgeler) | [Sürümler](https://github.com/Vuln-Inc/vdpi/releases/latest) | [Güvenlik](./SECURITY.md)

</div>

## Ekran görüntüleri

Önceki sürümlerden ekran görüntüleri.

<p align="center">
  <img src="docs/screenshots/desktop-gui-overview.png" alt="vdpi Masaüstü uygulaması: bağlantı durumu, Proxy ve TUN geçişi, canlı hız grafiği" width="49%">
  <img src="docs/screenshots/desktop-gui-split.png" alt="vdpi Masaüstü uygulama seçici ekranı" width="49%">
</p>

<p align="center">
  <img src="docs/screenshots/hero-showcase.png" alt="vdpi Masaüstü, terminal arayüzü ve mobil uygulama" width="100%">
</p>

<p align="center">
  <img src="docs/screenshots/tui-showcase.png" alt="vdpi terminal tanılama ve DNS seçimi" width="49%">
  <img src="docs/screenshots/mobile-showcase.png" alt="vdpi mobil Ayarlar, Tünel ve Tanılama ekranları" width="49%">
</p>

---

## Siteler Neden Engellenir ve vdpi Neyi Değiştirir

Birçok internet sağlayıcısı ilk paketinizdeki site adını okur ve bağlantıyı keser. Bu filtreye DPI denir.

Klasik bir VPN tüm trafiği uzak bir sunucudan geçirerek bunu aşar. Bu ek aktarım gecikme ekler ve genelde ücretli bir hesap gerektirir.

vdpi tamamen cihazınızda yerel olarak çalışır ve dış aktarma sunucusu kullanmaz. Tüm 5 platformda (Windows, macOS, Linux, Android ve iOS) 11 aşamalı uyarlanabilir kullanıcı alanı desync motoru ve UDP/QUIC düşük TTL ön patlatma (pre-burst) kullanarak sağlayıcı filtresinin bağlantıyı eşleştirmesini durdurur. Ayrıca DNS sorgularınızı şifreleyerek adres yönlendirmelerini önler. Trafiğiniz doğrudan siteye gittiği için internet hızınız normal kalır.

### Günlük Kullanım

- Hızlı 5 saniyelik Otomatik Tarama (`vdpi probe`) çalıştırarak internet sağlayıcınızda çalışan desync stratejisini otomatik olarak bulun ve kaydedin.
- Hangi uygulamaların vdpi kullanacağını seçin. Örneğin yalnızca Discord ve Roblox profillerini seçerseniz bu uygulamalar açılırken tarayıcınız banka ve yerel siteler için normal bağlantıyı kullanır.
- İsteğe bağlı LAN ve Konsol Paylaşımı (`--lan-share`) ile ev ağınızdaki oyun konsollarına veya akıllı TV cihazlarına koruma paylaşın. Yalnızca yerel RFC1918 alt ağlarından gelen bağlantıları kabul eder.
- Masaüstü, Android veya iOS'ta istemci olaylarını Konsol'da görün. Günlükler siz kopyalayana kadar cihazda kalır.
- Mevcut VPN uygulamanızı kullanmaya devam edin. Mullvad veya ProtonVPN bağlandığında vdpi otomatik olarak duraklar, böylece iki araç ağ yolları için çakışmaz. VPN kapandığında vdpi kendiliğinden devam eder.
- Proxy ayarlarını kullanmayan oyunlar için TUN modunu seçin. Windows'ta TUN, WinDivert yerine imzalı Wintun kullanır. Hile koruması uyumluluğu oyuna göre değişir.
- Türkçe veya İngilizce kullanın. vdpi sistem dilinizde açılır ve Ayarlar ekranından dil değiştirmenize izin verir.

---

## Kurulum

Normal bir bilgisayar kullanıyorsanız Masaüstü Uygulamasını kurun. Pencere arayüzünü ve arka plan motorunu tek pakette sunar, bu nedenle yalnızca tek dosya indirirsiniz.

Tüm indirme seçeneklerine [vuln-inc.github.io/vdpi](https://vuln-inc.github.io/vdpi/) adresinden de ulaşabilirsiniz.

### Masaüstü Uygulaması

#### Windows (Windows 10 ve 11)

[vdpi Desktop kurulum dosyasını](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-windows-x86_64-setup.exe) çalıştırın. Başlat menüsünden **vdpi Desktop**'ı açın. Kurulum yalnızca uygulamayı ve komut satırı aracını yükler. WebView2 gereklidir.

Tam PC koruması için **Kurulum** ekranında **Doğrulanmış Wintun'u indir** düğmesini seçin. Proxy Modu Wintun gerektirmez.

Taşınabilir sürüm için [vdpi-desktop-windows-x86_64-portable.zip](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-windows-x86_64-portable.zip) arşivini çıkarın ve `vdpi-desktop.exe` dosyasını açın.

Diğer PowerShell kurulum seçenekleri:

```powershell
# Kurulum betiği (dosya özetini doğrular ve Başlat Menüsü kısayolu ekler)
irm https://vuln-inc.github.io/vdpi/install-desktop.ps1 | iex

# Scoop
scoop install https://vuln-inc.github.io/vdpi/vdpi-desktop.json

# WinGet (inceleme sürecinde)
winget install Vuln-Inc.vdpi.Desktop
```

#### macOS (Apple Silicon ve Intel)

Applications klasörüne kurmak için Terminal üzerinde çalıştırın:

```bash
curl -fsSL https://vuln-inc.github.io/vdpi/install-desktop.sh | sh
```

Elle kurmak için [vdpi-desktop-macos-universal.dmg](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-macos-universal.dmg) dosyasını indirin ve vdpi Desktop uygulamasını Applications klasörüne sürükleyin.

#### Linux

Debian veya Ubuntu için .deb, diğer dağıtımlar için AppImage kuran betiği çalıştırın:

```bash
curl -fsSL https://vuln-inc.github.io/vdpi/install-desktop.sh | sh
```

Flathub gerekmeden doğrudan Flatpak paketini kurmak için çalıştırın:

```bash
curl -fsSLO https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-linux-x86_64.flatpak && flatpak install --user -y vdpi-desktop-linux-x86_64.flatpak
```

Doğrudan Linux dosyaları:

- Debian veya Ubuntu: [vdpi-desktop-linux-x86_64.deb](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-linux-x86_64.deb)
- AppImage: [vdpi-desktop-linux-x86_64.AppImage](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-linux-x86_64.AppImage)
- Flatpak paketi: [vdpi-desktop-linux-x86_64.flatpak](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-linux-x86_64.flatpak)

### Mobil

Android (8.0 ve üzeri):

1. [vdpi-android-universal.apk](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-android-universal.apk) dosyasını indirin ve kurun.
2. vdpi uygulamasını açın ve Bağlan düğmesine dokunun.
3. Otomatik güncellemeler için [Obtainium](https://github.com/ImranR98/Obtainium) içine `https://github.com/Vuln-Inc/vdpi` adresini ekleyin.

iOS ve iPadOS (16 ve üzeri):

- AltStore veya SideStore içine `https://vuln-inc.github.io/vdpi/apps.json` kaynağını ekleyin.
- Veya TrollStore ya da ücretli imzalama sertifikası için [vdpi-ios-unsigned.ipa](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-ios-unsigned.ipa) dosyasını indirin.

Apple, ücretsiz Apple kimliklerinin yerel VPN uzantısı imzalamasına izin vermez. Bu kısıtlama nedeniyle iOS kurulumu için TrollStore veya ücretli bir Apple Developer sertifikası gerekir.

### Yalnızca Terminal

Komutları terminalden çalıştırmayı seviyorsanız veya bir Linux sunucu yönetiyorsanız bu sürümü kurun.

Windows PowerShell:

```powershell
irm https://vuln-inc.github.io/vdpi/install.ps1 | iex
# Veya Scoop / WinGet / Cargo ile:
scoop install https://vuln-inc.github.io/vdpi/vdpi.json
winget install Vuln-Inc.vdpi
cargo binstall vdpi
```

macOS ve Linux:

```bash
curl -fsSL https://vuln-inc.github.io/vdpi/install.sh | sh
# Veya Cargo ile:
cargo binstall vdpi
```

Doğrudan terminal arşivleri: [Windows zip](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-windows-x86_64.zip), [macOS tar.gz](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-macos-universal.tar.gz), [Linux x86_64 tar.gz](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-linux-x86_64.tar.gz) ve [Linux arm64 tar.gz](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-linux-arm64.tar.gz).

Windows üzerinde `cargo install vdpi` ile kurarsanız Proxy modu hemen çalışır. Daha sonra TUN moduna geçmek için Windows zip arşivindeki `wintun.dll` dosyasını `vdpi.exe` yanına kopyalayın, böylece Windows sanal bağdaştırıcıyı oluşturabilir.

---

## Nasıl Çalışır

vdpi masaüstünde üç motor modu sunar. Masaüstü Uygulaması üst çubuğundan veya terminalden istediğiniz zaman geçiş yapabilirsiniz.

### TUN Modu (Varsayılan, Önerilen)

TUN modu bilgisayarınızda sanal bir ağ bağdaştırıcısı oluşturur, böylece tüm uygulama ve oyunlar otomatik olarak vdpi üzerinden geçer.

- Windows imzalı Wintun 0.14.1 kullanır. macOS `utun`, Linux ise `/dev/net/tun` kullanır.
- Roblox veya Discord sesli sohbet gibi sistem vekilini yok sayan uygulamaları da kapsar.
- İşletim sisteminiz sanal ağ bağdaştırıcısı oluşturmak için yetki istediğinden ilk kurulumda bir kez yönetici onayı ister.

### Proxy Modu

Proxy modu web tarayıcılarını ve Discord gibi sohbet uygulamalarını sanal bağdaştırıcı veya sürücü kurmadan bilgisayarınızdaki yerel vekil üzerinden yönlendirir.

- macOS ve Linux üzerinde (ve Windows ön plan modunda) normal kullanıcı hesabıyla çalışır, yönetici parolası istemez.
- Ağ bağdaştırıcınıza dokunmaz ve vdpi kapandığında tarayıcılar doğrudan internete döner.

### Paket Modu (İsteğe Bağlı Son Çare - Windows ve Linux)

Paket modu Windows üzerinde WinDivert, Linux üzerinde NFQUEUE kullanarak ham TCP ve UDP paketlerini doğrudan düzenler. TUN modu 11 aşamalı uyarlanabilir desync ve UDP/QUIC düşük TTL ön patlatmayı kullanıcı alanında yaptığı için çoğu kullanıcı bu moda ihtiyaç duymaz.

> [!WARNING]
> **Paket Modu Uyarısı**
>
> - Paket Modunu yalnızca TUN ve Proxy modları internet sağlayıcınızda işe yaramazsa kullanın.
> - Windows'ta Paket Modu, imzalı WinDivert v2.2.2-A sürücüsünü gerektiğinde indirir ve SHA-256 özetini doğrular. Varsayılan paketlerde WinDivert yoktur.
> - WinDivert çekirdek düzeyi hile korumalarıyla (Riot Vanguard, FACEIT AC ve zaman zaman EAC veya BattlEye) çakışır ve antivirüs yazılımlarında PUA uyarılarına yol açabilir.
> - Windows'ta Paket Modundan çıkınca uygulama, vdpi'ye ait WinDivert dosyalarını kaldırmayı önerir. Sürücü etkin değilken bu dosyaları Ayarlar'dan da kaldırabilirsiniz.

Mod değiştirmek için Masaüstü Uygulaması üst çubuğundaki TUN, Proxy veya Packet düğmesine tıklayın. Terminalde `vdpi engine tun`, `vdpi engine proxy` veya `vdpi engine packet` komutunu çalıştırın.

---

## Komutlar

Bu terminal komutları günlük kullanımı kapsar:

```bash
vdpi                       # Etkileşimli terminal menüsünü aç
vdpi start                 # Mevcut terminal penceresinde çalıştır
vdpi start --lan-share     # Yerel RFC1918 alt ağlarında koruma paylaş (konsollar, akıllı TV)
vdpi probe                 # Çalışan ISS stratejisini bulmak için 5 saniyelik Otomatik Tarama
vdpi engine tun            # Masaüstü motorunu değiştir (tun, proxy veya packet)
vdpi install               # Bilgisayar açıldığında otomatik başlat
vdpi pause                 # Korumayı duraklat (devam etmek için vdpi resume)
vdpi dns                   # Şifreli DNS sunucusunu görüntüle veya değiştir
vdpi split                 # Hangi uygulamaların vdpi kullanacağını seç
vdpi doctor                # Engelli siteleri ve DNS bağlantısını test et
vdpi update                # Son sürümü güvenli şekilde indir ve güncelle
vdpi uninstall             # vdpi kurulumunu kaldır ve ağ ayarlarını sıfırla
```

---

## Belgeler

Teknik ayrıntılar için docs klasörünü okuyun:

- [Motor Modları (TUN, Proxy ve Packet)](docs/engines.md)
- [VPN Uyumluluğu ve Özel Kurallar](docs/vpn-and-bypass.md)
- [Tam CLI ve config.toml Başvurusu](docs/cli.md)
- [Tanılama ve Sorun Giderme](docs/diagnostics.md)
- [Kaynaktan Derleme](docs/building.md)
- [Güvenlik ve SHA-256 Doğrulama](./SECURITY.md)
- [Sürüm Geçmişi](./CHANGELOG.md)

---

## Lisans

[MIT Lisansı](./LICENSE) ile yayımlanmıştır. Telif hakkı (c) 2026 [Vuln-Inc](https://github.com/Vuln-Inc).  
Windows arşivleri, WireGuard LLC tarafından sağlanan değiştirilmemiş imzalı Wintun 0.14.1 sürücüsünü Wintun / GPLv2 lisansı ile içerir ([wintun.net](https://www.wintun.net/)).  
İsteğe bağlı Windows Paket Modu, değiştirilmemiş imzalı WinDivert 2.2.2-A sürücüsünü gerektiğinde LGPLv3 / GPLv2 lisansı ile indirir ([reqrypt.org/windivert.html](https://reqrypt.org/windivert.html)). Varsayılan sürümlere dahil edilmez.
