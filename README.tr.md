<div align="center">

[English](./README.md) | **Türkçe**

# vdpi

Engelli siteleri ve çevrimiçi oyunları kendi cihazınızda açın.  
vdpi, masaüstü ve mobilde yerel olarak çalışır. Trafiğiniz uzak bir VPN sunucusu yerine doğrudan internete gider.

[![Sürüm](https://img.shields.io/badge/Release-v0.6.5-38bdf8?style=for-the-badge&logo=github)](https://github.com/Vuln-Inc/vdpi/releases/latest)
[![Lisans: MIT](https://img.shields.io/badge/License-MIT-34d399?style=for-the-badge)](./LICENSE)
[![Platformlar](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android%20%7C%20iOS-818cf8?style=for-the-badge)](#kurulum)

[Kurulum](#kurulum) | [Nasıl Çalışır](#nasıl-çalışır) | [Komutlar](#komutlar) | [Belgeler](#belgeler) | [Sürümler](https://github.com/Vuln-Inc/vdpi/releases/latest) | [Güvenlik](./SECURITY.md)

</div>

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

vdpi, ilk bağlantı paketinin gönderim şeklini değiştirerek sağlayıcı filtresinin eşleşmesini durdurur. Ayrıca DNS sorgularınızı şifreleyerek adres yönlendirmelerini önler. Trafiğiniz doğrudan siteye gittiği için internet hızınız normal kalır.

### Günlük Kullanım

- Hangi uygulamaların vdpi kullanacağını seçin. Örneğin yalnızca Discord ve Roblox profillerini seçerseniz bu uygulamalar açılırken tarayıcınız banka ve yerel siteler için normal bağlantıyı kullanır.
- Mevcut VPN uygulamanızı kullanmaya devam edin. Mullvad veya ProtonVPN bağlandığında vdpi otomatik olarak duraklar, böylece iki araç ağ yolları için çakışmaz. VPN kapandığında vdpi kendiliğinden devam eder.
- Hile korumalı oyunları sorunsuz oynayın. Windows paketleri imzalı Wintun 0.14.1 sürücüsü ile gelir, bu sayede oyun hile koruma yazılımları sanal ağ bağdaştırıcısını kabul eder.
- Türkçe veya İngilizce kullanın. vdpi sistem dilinizde açılır ve Ayarlar ekranından dil değiştirmenize izin verir.

---

## Kurulum

Normal bir bilgisayar kullanıyorsanız Masaüstü Uygulamasını kurun. Pencere arayüzünü ve arka plan motorunu tek pakette sunar, bu nedenle yalnızca tek dosya indirirsiniz.

Tüm indirme seçeneklerine [vuln-inc.github.io/vdpi](https://vuln-inc.github.io/vdpi/) adresinden de ulaşabilirsiniz.

### Masaüstü Uygulaması

#### Windows (Windows 10 ve 11)

PowerShell üzerinde şu komutlardan birini çalıştırın:

```powershell
# Kurulum betiği (dosya özetini doğrular ve Başlat Menüsü kısayolu ekler)
irm https://vuln-inc.github.io/vdpi/install-desktop.ps1 | iex

# Scoop
scoop install https://vuln-inc.github.io/vdpi/vdpi-desktop.json

# WinGet (inceleme sürecinde)
winget install Vuln-Inc.vdpi.Desktop
```

Elle kurmak için [vdpi-desktop-windows-x86_64-portable.zip](https://github.com/Vuln-Inc/vdpi/releases/latest/download/vdpi-desktop-windows-x86_64-portable.zip) arşivini indirin, klasöre çıkarın ve `vdpi-desktop.exe` dosyasını açın.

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

vdpi masaüstünde iki mod sunar. Uygulama üst çubuğundan veya terminalden istediğiniz zaman geçiş yapabilirsiniz.

### Proxy Modu (Varsayılan)

Proxy modu, web tarayıcılarını ve Discord gibi sohbet uygulamalarını bilgisayarınızdaki yerel bir vekil üzerinden yönlendirir.

- Normal bir kullanıcı hesabıyla çalışır, bu yüzden Windows veya macOS parola istemez.
- Ağ bağdaştırıcınıza dokunmaz ve vdpi kapandığında tarayıcılar doğrudan internete döner.

### TUN Modu (Oyunlar ve Tüm Uygulamalar)

Birçok oyun sistem vekili ayarını yok sayar. TUN modu bilgisayarınızda sanal bir ağ bağdaştırıcısı oluşturur, böylece tüm uygulama ve oyunlar vdpi üzerinden geçer.

- Roblox veya Valorant gibi oyunları oynarken ya da Discord sesli sohbet Proxy modunda açılmadığında TUN modunu kullanın.
- İşletim sisteminiz sanal ağ bağdaştırıcısı oluşturmak için yetki istediğinden ilk geçişte yönetici onayı ister.

Mod değiştirmek için Masaüstü Uygulaması üst çubuğundaki Proxy veya TUN düğmesine tıklayın. Terminalde `vdpi engine tun` veya `vdpi engine proxy` komutunu çalıştırın.

---

## Komutlar

Bu terminal komutları günlük kullanımı kapsar:

```bash
vdpi              # Etkileşimli terminal menüsünü aç
vdpi start        # Mevcut terminal penceresinde çalıştır
vdpi install      # Bilgisayar açıldığında otomatik başlat
vdpi pause        # Korumayı duraklat (devam etmek için vdpi resume)
vdpi dns          # Şifreli DNS sunucusunu görüntüle veya değiştir
vdpi split        # Hangi uygulamaların vdpi kullanacağını seç
vdpi doctor       # Engelli siteleri ve DNS bağlantısını test et
vdpi update       # Son sürümü güvenli şekilde indir ve güncelle
vdpi uninstall    # vdpi kurulumunu kaldır ve ağ ayarlarını sıfırla
```

---

## Belgeler

Teknik ayrıntılar için docs klasörünü okuyun:

- [Motor Modları (TUN ve Proxy)](docs/engines.md)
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
