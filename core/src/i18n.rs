//! Lightweight English (`en`) / Turkish (`tr`) localization for `vdpi` interactive TUIs
//! and console prompts.
//!
//! Resolution precedence:
//! 1. Explicit thread-local override ([`push_thread_lang`], used by unit tests for parallel safety)
//! 2. `VDPI_LANG` environment variable (`en`, `tr`, or `auto`)
//! 3. Persisted `language` preference in `config.toml` (loaded via [`init_from_config`] or set via [`set_language_pref`])
//! 4. OS UI locale detection (Windows `GetUserDefaultUILanguage`, Unix `LC_ALL`/`LC_MESSAGES`/`LANG`/`LANGUAGE`)
//! 5. Fallback [`Lang::En`] (and always [`Lang::En`] under `#[cfg(test)]` unless explicitly overridden)

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Supported UI languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Tr,
}

impl Lang {
    /// Canonical lowercase ISO 639-1 code persisted in `config.toml`.
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Tr => "tr",
        }
    }

    /// Short uppercase badge shown in compact TUI headers.
    pub const fn badge(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::Tr => "TR",
        }
    }

    /// Returns the other supported language.
    pub const fn toggle(self) -> Self {
        match self {
            Self::En => Self::Tr,
            Self::Tr => Self::En,
        }
    }

    /// Parses a language code or locale tag (e.g. `"en"`, `"tr"`, `"tr_TR.UTF-8"`, `"en-US"`).
    pub fn parse(raw: &str) -> Option<Self> {
        parse_lang_tag(raw)
    }
}

const PREF_AUTO: u8 = 0;
const PREF_EN: u8 = 1;
const PREF_TR: u8 = 2;

const THREAD_NONE: u8 = 0;
const THREAD_AUTO: u8 = 1;
const THREAD_EN: u8 = 2;
const THREAD_TR: u8 = 3;

static GLOBAL_PREF: AtomicU8 = AtomicU8::new(PREF_AUTO);
static CONFIG_INITIALIZED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static THREAD_OVERRIDE: Cell<u8> = const { Cell::new(THREAD_NONE) };
}

/// RAII guard restoring the previous thread-local language override on drop.
pub struct ThreadLangGuard {
    prev: u8,
}

impl Drop for ThreadLangGuard {
    fn drop(&mut self) {
        THREAD_OVERRIDE.with(|cell| cell.set(self.prev));
    }
}

/// Temporarily overrides [`active_lang`] on the current thread only.
///
/// Pass `Some(Lang::Tr)` or `Some(Lang::En)` to pin a language, or `None` to force
/// auto-resolution while ignoring any outer thread-local pin. Safe for parallel tests.
pub fn push_thread_lang(lang: Option<Lang>) -> ThreadLangGuard {
    let encoded = match lang {
        None => THREAD_AUTO,
        Some(Lang::En) => THREAD_EN,
        Some(Lang::Tr) => THREAD_TR,
    };
    let prev = THREAD_OVERRIDE.with(|cell| {
        let old = cell.get();
        cell.set(encoded);
        old
    });
    ThreadLangGuard { prev }
}

/// Validates and canonicalizes a `config.toml` `language` preference value.
///
/// Accepts `"auto"`, `"en"`, and `"tr"` (case-insensitive, surrounding whitespace ignored).
pub fn parse_config_language(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto") {
        Some("auto")
    } else if trimmed.eq_ignore_ascii_case("en") {
        Some("en")
    } else if trimmed.eq_ignore_ascii_case("tr") {
        Some("tr")
    } else {
        None
    }
}

/// Parses a language code or POSIX locale tag (e.g. `"tr"`, `"tr_TR.UTF-8"`, `"en-US"`)
/// into a supported [`Lang`].
pub fn parse_lang_tag(raw: &str) -> Option<Lang> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_mod = trimmed.split('@').next().unwrap_or(trimmed);
    let without_enc = without_mod.split('.').next().unwrap_or(without_mod);
    let primary = without_enc
        .split(['-', '_'])
        .next()
        .unwrap_or(without_enc)
        .trim();

    if primary.eq_ignore_ascii_case("tr")
        || primary.eq_ignore_ascii_case("turkish")
        || primary.eq_ignore_ascii_case("turkce")
        || (!primary.is_ascii() && primary.to_lowercase() == "türkçe")
    {
        Some(Lang::Tr)
    } else if primary.eq_ignore_ascii_case("en") || primary.eq_ignore_ascii_case("english") {
        Some(Lang::En)
    } else {
        None
    }
}

/// Sets the process-wide persisted language preference (`None` means `"auto"`).
pub fn set_language_pref(pref: Option<Lang>) {
    let encoded = match pref {
        None => PREF_AUTO,
        Some(Lang::En) => PREF_EN,
        Some(Lang::Tr) => PREF_TR,
    };
    GLOBAL_PREF.store(encoded, Ordering::Release);
    CONFIG_INITIALIZED.store(true, Ordering::Release);
}

/// Alias for [`set_language_pref`] for TUI startup initialization.
pub fn set_override(pref: Option<Lang>) {
    set_language_pref(pref);
}

/// Returns the currently stored process-wide language preference (`None` when `"auto"`).
pub fn language_pref() -> Option<Lang> {
    match GLOBAL_PREF.load(Ordering::Acquire) {
        PREF_EN => Some(Lang::En),
        PREF_TR => Some(Lang::Tr),
        _ => None,
    }
}

/// Loads the `language` setting from `config.toml` once at interactive TUI entry
/// if no preference has been set yet in this process.
///
/// Under `#[cfg(test)]` this is a no-op so unit tests never inherit a developer's
/// host `config.toml`.
pub fn init_from_config() {
    init_from_config_impl();
}

#[cfg(test)]
fn init_from_config_impl() {}

#[cfg(not(test))]
fn init_from_config_impl() {
    if CONFIG_INITIALIZED.swap(true, Ordering::AcqRel) {
        return;
    }
    let user_lang = crate::config_file::load_file_config(
        Some(&crate::config_file::user_config_path()),
        false,
    )
    .ok()
    .and_then(|(_, cfg)| cfg.language);

    let configured = user_lang.or_else(|| {
        crate::config_file::load_file_config(
            Some(&crate::config_file::system_config_path()),
            false,
        )
        .ok()
        .and_then(|(_, cfg)| cfg.language)
    });

    if let Some(raw) = configured {
        if raw.trim().eq_ignore_ascii_case("auto") {
            GLOBAL_PREF.store(PREF_AUTO, Ordering::Release);
        } else if let Some(lang) = parse_lang_tag(&raw) {
            let encoded = match lang {
                Lang::En => PREF_EN,
                Lang::Tr => PREF_TR,
            };
            GLOBAL_PREF.store(encoded, Ordering::Release);
        }
    }
}

/// Returns `true` when a Win32 `LANGID` has Turkish (`0x1F`) as its primary language ID.
pub const fn is_turkish_win_lang_id(lang_id: u16) -> bool {
    (lang_id & 0x03FF) == 0x1F
}

#[cfg(windows)]
fn detect_system_lang_impl() -> Lang {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    // SAFETY: `GetUserDefaultUILanguage` takes no arguments and returns the current user's Win32 LANGID.
    let lang_id = unsafe { GetUserDefaultUILanguage() };
    if is_turkish_win_lang_id(lang_id) {
        Lang::Tr
    } else {
        Lang::En
    }
}

#[cfg(not(windows))]
fn detect_system_lang_impl() -> Lang {
    detect_lang_from_locale_vars(|key| std::env::var(key).ok())
}

#[cfg(any(not(windows), test))]
fn detect_lang_from_locale_vars<F>(mut get_var: F) -> Lang
where
    F: FnMut(&str) -> Option<String>,
{
    let get_non_empty = |lookup: &mut F, key: &str| -> Option<String> {
        lookup(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };

    let lc_all = get_non_empty(&mut get_var, "LC_ALL");
    let lc_messages = get_non_empty(&mut get_var, "LC_MESSAGES");
    let lang = get_non_empty(&mut get_var, "LANG");

    // Effective POSIX message locale (`LC_ALL` > `LC_MESSAGES` > `LANG`).
    // Per GNU gettext, `C`/`POSIX` disables `LANGUAGE` fallback lists.
    let effective_posix = lc_all
        .as_deref()
        .or(lc_messages.as_deref())
        .or(lang.as_deref());
    if effective_posix.is_some_and(is_posix_c_locale) {
        return Lang::En;
    }

    if let Some(language) = get_non_empty(&mut get_var, "LANGUAGE") {
        for entry in language.split(':') {
            let item = entry.trim();
            if item.is_empty() {
                continue;
            }
            if is_posix_c_locale(item) {
                return Lang::En;
            }
            if let Some(parsed) = parse_lang_tag(item) {
                return parsed;
            }
        }
    }

    effective_posix
        .and_then(parse_lang_tag)
        .unwrap_or(Lang::En)
}

#[cfg(any(not(windows), test))]
fn is_posix_c_locale(raw: &str) -> bool {
    let base = raw
        .split('@')
        .next()
        .unwrap_or(raw)
        .split('.')
        .next()
        .unwrap_or(raw)
        .trim();
    base.eq_ignore_ascii_case("c") || base.eq_ignore_ascii_case("posix")
}

/// Detects the active OS UI language directly (Windows `GetUserDefaultUILanguage`
/// or Unix `LC_ALL` / `LC_MESSAGES` / `LANG` / `LANGUAGE`).
pub fn detect_system_lang() -> Lang {
    detect_system_lang_impl()
}

fn resolve_lang_with<F>(
    thread_override: u8,
    env_vdpi_lang: Option<&str>,
    global_pref: Option<Lang>,
    detect_auto: F,
) -> Lang
where
    F: FnOnce() -> Lang,
{
    match thread_override {
        THREAD_EN => return Lang::En,
        THREAD_TR => return Lang::Tr,
        _ => {}
    }

    if let Some(raw) = env_vdpi_lang.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.eq_ignore_ascii_case("auto") {
            return detect_auto();
        }
        if let Some(lang) = parse_lang_tag(raw) {
            return lang;
        }
    }

    if let Some(pref) = global_pref {
        return pref;
    }

    detect_auto()
}

/// Resolves the active language using `auto_fallback` instead of querying the OS UI locale
/// when no explicit override or `VDPI_LANG` is active.
///
/// Useful for binary-crate unit tests running on non-English hosts (where library crate `vdpi`
/// is compiled without `#[cfg(test)]`).
pub fn active_lang_with_fallback(auto_fallback: Lang) -> Lang {
    let thread_override = THREAD_OVERRIDE.with(Cell::get);
    let env_val = std::env::var("VDPI_LANG").ok();
    resolve_lang_with(thread_override, env_val.as_deref(), language_pref(), || {
        auto_fallback
    })
}

/// Returns the active UI language.
///
/// Under `#[cfg(test)]`, defaults to [`Lang::En`] unless explicitly overridden via
/// [`push_thread_lang`], `VDPI_LANG`, or [`set_language_pref`].
pub fn active_lang() -> Lang {
    active_lang_impl()
}

#[cfg(test)]
fn active_lang_impl() -> Lang {
    active_lang_with_fallback(Lang::En)
}

#[cfg(not(test))]
fn active_lang_impl() -> Lang {
    let thread_override = THREAD_OVERRIDE.with(Cell::get);
    let env_val = std::env::var("VDPI_LANG").ok();
    resolve_lang_with(
        thread_override,
        env_val.as_deref(),
        language_pref(),
        detect_system_lang,
    )
}

/// Picks either `en` or `tr_text` according to `lang`.
#[inline]
pub const fn tr_for(lang: Lang, en: &'static str, tr_text: &'static str) -> &'static str {
    match lang {
        Lang::En => en,
        Lang::Tr => tr_text,
    }
}

/// Picks either `en` or `tr_text` according to [`active_lang`].
#[inline]
pub fn tr(en: &'static str, tr_text: &'static str) -> &'static str {
    tr_for(active_lang(), en, tr_text)
}

/// Total number of adaptive userspace TLS ClientHello desync stages in v0.7.0.
pub const DESYNC_STAGE_COUNT: usize = 11;

/// Packet Mode title (EN / TR).
pub const fn packet_mode_title_for(lang: Lang) -> &'static str {
    tr_for(lang, "Packet Mode (Last Resort)", "Paket Modu (Son Çare)")
}

/// Packet Mode title in the active UI language.
pub fn packet_mode_title() -> &'static str {
    packet_mode_title_for(active_lang())
}

/// Concise single-line Packet Mode description (fits within 60 columns in TUI hints).
pub const fn packet_mode_short_desc_for(lang: Lang) -> &'static str {
    tr_for(
        lang,
        "Raw packet desync (last resort, anti-cheat conflicts).",
        "Ham paket desync (son çare, hile koruması çakışması).",
    )
}

/// Concise single-line Packet Mode description in the active UI language.
pub fn packet_mode_short_desc() -> &'static str {
    packet_mode_short_desc_for(active_lang())
}

/// macOS notice shown where Packet Mode is hidden/disabled.
pub const fn packet_mode_macos_note_for(lang: Lang) -> &'static str {
    tr_for(
        lang,
        "Packet Mode is unavailable on macOS - use TUN (utun) or Proxy.",
        "Paket Modu macOS üzerinde kullanılamaz - TUN (utun) veya Proxy kullanın.",
    )
}

/// macOS notice in the active UI language.
pub fn packet_mode_macos_note() -> &'static str {
    packet_mode_macos_note_for(active_lang())
}

/// Packet Mode confirmation modal heading.
pub const fn packet_mode_warning_title_for(lang: Lang) -> &'static str {
    tr_for(
        lang,
        "Confirm Packet Mode (Last Resort)",
        "Paket Modunu Onayla (Son Çare)",
    )
}

/// Packet Mode confirmation modal heading in the active UI language.
pub fn packet_mode_warning_title() -> &'static str {
    packet_mode_warning_title_for(active_lang())
}

/// Full anti-cheat, antivirus PUA, last-resort, and automatic driver unload warning
/// shown before enabling Packet Mode or persisting `packet_warning_accepted = true`.
pub const fn packet_mode_warning_body_for(lang: Lang) -> &'static str {
    tr_for(
        lang,
        "Use Packet Mode only as a last resort when TUN and Proxy fail on your ISP. On Windows it downloads signed WinDivert on demand (SHA-256 verified, never bundled). Kernel anti-cheats (Riot Vanguard, FACEIT AC, EAC, BattlEye) conflict with WinDivert and antivirus tools may flag it as PUA. Pausing, stopping, or switching back to TUN or Proxy automatically stops and unloads the driver.",
        "Paket Modunu yalnızca TUN ve Proxy internet sağlayıcınızda işe yaramadığında son çare olarak kullanın. Windows üzerinde imzalı WinDivert gerektiğinde indirilir (SHA-256 doğrulamalı, paketle gelmez). Çekirdek hile korumaları (Riot Vanguard, FACEIT AC, EAC, BattlEye) WinDivert ile çakışır ve antivirüs yazılımları PUA uyarısı verebilir. Duraklatma, durdurma veya TUN/Proxy moduna dönüşte sürücü otomatik olarak durdurulur ve bellekten kaldırılır.",
    )
}

/// Full Packet Mode warning body in the active UI language.
pub fn packet_mode_warning_body() -> &'static str {
    packet_mode_warning_body_for(active_lang())
}

/// Unbracketed Packet Mode anti-cheat badge label for Control Center status rows.
pub const fn packet_anticheat_badge_for(lang: Lang) -> &'static str {
    tr_for(lang, "ANTI-CHEAT", "HİLE KORUMASI")
}

/// Unbracketed Packet Mode anti-cheat badge label in the active UI language.
pub fn packet_anticheat_badge() -> &'static str {
    packet_anticheat_badge_for(active_lang())
}

/// Bracketed Packet Mode anti-cheat active badge for full-width dashboard status bars.
pub const fn packet_anticheat_active_badge_for(lang: Lang) -> &'static str {
    tr_for(lang, "[ANTI-CHEAT ACTIVE]", "[HİLE KORUMASI ETKİN]")
}

/// Bracketed Packet Mode anti-cheat active badge in the active UI language.
pub fn packet_anticheat_active_badge() -> &'static str {
    packet_anticheat_active_badge_for(active_lang())
}

/// Compact bracketed Packet Mode anti-cheat badge for narrow terminals.
pub const fn packet_anticheat_compact_badge_for(lang: Lang) -> &'static str {
    tr_for(lang, "[ANTI-CHEAT]", "[HİLE KOR.]")
}

/// Compact bracketed Packet Mode anti-cheat badge in the active UI language.
pub fn packet_anticheat_compact_badge() -> &'static str {
    packet_anticheat_compact_badge_for(active_lang())
}

/// Short label for opt-in LAN Share.
pub const fn lan_share_label_for(lang: Lang) -> &'static str {
    tr_for(lang, "LAN Share", "LAN Paylaşımı")
}

/// Short label for opt-in LAN Share in the active UI language.
pub fn lan_share_label() -> &'static str {
    lan_share_label_for(active_lang())
}

/// Formatted LAN Share status line showing the active local RFC1918 endpoint.
pub fn lan_share_status_line_for(lang: Lang, addr: &str) -> String {
    let trimmed = addr.trim();
    match lang {
        Lang::En => format!("LAN Share: {trimmed} (local RFC1918 only)"),
        Lang::Tr => format!("LAN Paylaşımı: {trimmed} (yalnızca yerel RFC1918)"),
    }
}

/// Formatted LAN Share status line in the active UI language.
pub fn lan_share_status_line(addr: &str) -> String {
    lan_share_status_line_for(active_lang(), addr)
}

/// Disabled label for LAN Share.
pub const fn lan_share_disabled_for(lang: Lang) -> &'static str {
    tr_for(lang, "Disabled", "Kapalı")
}

/// Disabled label for LAN Share in the active UI language.
pub fn lan_share_disabled() -> &'static str {
    lan_share_disabled_for(active_lang())
}

/// Human-readable localized label for each of the 11 adaptive userspace TLS desync stages.
pub const fn desync_stage_label_for(
    lang: Lang,
    stage: crate::desync::LearnedStrategy,
) -> &'static str {
    use crate::desync::LearnedStrategy;
    match stage {
        LearnedStrategy::Primary => tr_for(lang, "Combo Multi-Record", "Çoklu Kayıt Kombo"),
        LearnedStrategy::OobSniDesync => tr_for(lang, "OOB SNI Desync", "OOB SNI Desync"),
        LearnedStrategy::MultiRecordOob => tr_for(lang, "Multi-Record + OOB", "Çoklu Kayıt + OOB"),
        LearnedStrategy::FineFragment => tr_for(lang, "Fine Fragment", "İnce Parçalama"),
        LearnedStrategy::DeepRecordStorm => {
            tr_for(lang, "Deep Record Storm", "Derin Kayıt Fırtınası")
        }
        LearnedStrategy::SlowSniSlice => tr_for(lang, "Slow SNI Slice", "Yavaş SNI Dilimleme"),
        LearnedStrategy::DirectPassthrough => {
            tr_for(lang, "Direct Passthrough", "Doğrudan Geçiş")
        }
        LearnedStrategy::MicroPacedSniLead => {
            tr_for(lang, "Micro-Paced SNI Lead", "Mikro Hızlı SNI Başlangıç")
        }
        LearnedStrategy::TlsRecordFloodOob => {
            tr_for(lang, "TLS Record Flood + OOB", "TLS Kayıt Seli + OOB")
        }
        LearnedStrategy::ReverseTlsHeaderSplit => {
            tr_for(lang, "Reverse TLS Header Split", "Ters TLS Başlık Bölme")
        }
        LearnedStrategy::HybridMaxDesync => {
            tr_for(lang, "Hybrid Max Desync", "Hibrit Maksimum Desync")
        }
    }
}

/// Localized label for a [`crate::desync::LearnedStrategy`] in the active UI language.
pub fn desync_stage_label(stage: crate::desync::LearnedStrategy) -> &'static str {
    desync_stage_label_for(active_lang(), stage)
}

/// Compact localized label for each of the 11 adaptive TLS desync stages.
pub const fn desync_stage_short_label_for(
    lang: Lang,
    stage: crate::desync::LearnedStrategy,
) -> &'static str {
    use crate::desync::LearnedStrategy;
    match stage {
        LearnedStrategy::Primary => tr_for(lang, "Combo", "Kombo"),
        LearnedStrategy::OobSniDesync => tr_for(lang, "OOB SNI", "OOB SNI"),
        LearnedStrategy::MultiRecordOob => tr_for(lang, "Multi + OOB", "Çoklu + OOB"),
        LearnedStrategy::FineFragment => tr_for(lang, "Fine Fragment", "İnce Parçalama"),
        LearnedStrategy::DeepRecordStorm => tr_for(lang, "Deep Storm", "Derin Fırtına"),
        LearnedStrategy::SlowSniSlice => tr_for(lang, "Slow SNI", "Yavaş SNI"),
        LearnedStrategy::DirectPassthrough => tr_for(lang, "Passthrough", "Doğrudan Geçiş"),
        LearnedStrategy::MicroPacedSniLead => tr_for(lang, "Micro SNI", "Mikro SNI"),
        LearnedStrategy::TlsRecordFloodOob => tr_for(lang, "Flood + OOB", "Sel + OOB"),
        LearnedStrategy::ReverseTlsHeaderSplit => tr_for(lang, "Header Split", "Başlık Bölme"),
        LearnedStrategy::HybridMaxDesync => tr_for(lang, "Hybrid Max", "Hibrit Maks."),
    }
}

/// Compact localized label for a [`crate::desync::LearnedStrategy`] in the active UI language.
pub fn desync_stage_short_label(stage: crate::desync::LearnedStrategy) -> &'static str {
    desync_stage_short_label_for(active_lang(), stage)
}

/// Resolves a 1-indexed stage number (`1..=11`) to its localized desync stage label.
pub const fn desync_stage_label_by_number_for(lang: Lang, stage_number: u8) -> Option<&'static str> {
    use crate::desync::LearnedStrategy;
    let stage = match stage_number {
        1 => LearnedStrategy::Primary,
        2 => LearnedStrategy::OobSniDesync,
        3 => LearnedStrategy::MultiRecordOob,
        4 => LearnedStrategy::FineFragment,
        5 => LearnedStrategy::DeepRecordStorm,
        6 => LearnedStrategy::SlowSniSlice,
        7 => LearnedStrategy::DirectPassthrough,
        8 => LearnedStrategy::MicroPacedSniLead,
        9 => LearnedStrategy::TlsRecordFloodOob,
        10 => LearnedStrategy::ReverseTlsHeaderSplit,
        11 => LearnedStrategy::HybridMaxDesync,
        _ => return None,
    };
    Some(desync_stage_label_for(lang, stage))
}

/// Resolves a canonical [`crate::desync::LearnedStrategy::label`] string to its localized label.
pub fn desync_stage_label_by_name_for(lang: Lang, raw: &str) -> Option<&'static str> {
    use crate::desync::LearnedStrategy;
    let stage = match raw.trim() {
        "ComboMultiRecord" => LearnedStrategy::Primary,
        "OobSniDesync" => LearnedStrategy::OobSniDesync,
        "MultiRecordOob" => LearnedStrategy::MultiRecordOob,
        "FineFragment" => LearnedStrategy::FineFragment,
        "DeepRecordStorm" => LearnedStrategy::DeepRecordStorm,
        "SlowSniSlice" => LearnedStrategy::SlowSniSlice,
        "DirectPassthrough" => LearnedStrategy::DirectPassthrough,
        "MicroPacedSniLead" => LearnedStrategy::MicroPacedSniLead,
        "TlsRecordFloodOob" => LearnedStrategy::TlsRecordFloodOob,
        "ReverseTlsHeaderSplit" => LearnedStrategy::ReverseTlsHeaderSplit,
        "HybridMaxDesync" => LearnedStrategy::HybridMaxDesync,
        _ => return None,
    };
    Some(desync_stage_label_for(lang, stage))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lang_tags_and_config_values() {
        assert_eq!(Lang::parse("en"), Some(Lang::En));
        assert_eq!(Lang::parse("EN"), Some(Lang::En));
        assert_eq!(Lang::parse("en-US"), Some(Lang::En));
        assert_eq!(Lang::parse("en_GB.UTF-8"), Some(Lang::En));
        assert_eq!(Lang::parse("English"), Some(Lang::En));

        assert_eq!(Lang::parse("tr"), Some(Lang::Tr));
        assert_eq!(Lang::parse("TR"), Some(Lang::Tr));
        assert_eq!(Lang::parse("tr-TR"), Some(Lang::Tr));
        assert_eq!(Lang::parse("tr_TR.UTF-8"), Some(Lang::Tr));
        assert_eq!(Lang::parse("tr_TR.UTF-8@euro"), Some(Lang::Tr));
        assert_eq!(Lang::parse("Turkish"), Some(Lang::Tr));
        assert_eq!(Lang::parse("Türkçe"), Some(Lang::Tr));
        assert_eq!(Lang::parse("turkce"), Some(Lang::Tr));

        assert_eq!(Lang::parse(""), None);
        assert_eq!(Lang::parse("   "), None);
        assert_eq!(Lang::parse("auto"), None);
        assert_eq!(Lang::parse("de-DE"), None);

        assert_eq!(parse_config_language("auto"), Some("auto"));
        assert_eq!(parse_config_language(" AUTO "), Some("auto"));
        assert_eq!(parse_config_language("en"), Some("en"));
        assert_eq!(parse_config_language("EN"), Some("en"));
        assert_eq!(parse_config_language("tr"), Some("tr"));
        assert_eq!(parse_config_language("Tr"), Some("tr"));
        assert_eq!(parse_config_language("fr"), None);
        assert_eq!(parse_config_language("tr-TR"), None);
    }

    #[test]
    fn lang_methods_and_toggle_work() {
        assert_eq!(Lang::En.code(), "en");
        assert_eq!(Lang::Tr.code(), "tr");
        assert_eq!(Lang::En.badge(), "EN");
        assert_eq!(Lang::Tr.badge(), "TR");
        assert_eq!(Lang::En.toggle(), Lang::Tr);
        assert_eq!(Lang::Tr.toggle(), Lang::En);
    }

    #[test]
    fn windows_lang_id_detection_matches_turkish_primary_lang() {
        // 0x041F = tr-TR (LANG_TURKISH = 0x1F, SUBLANG_TURKISH_TURKEY = 0x01)
        assert!(is_turkish_win_lang_id(0x041F));
        assert!(is_turkish_win_lang_id(0x001F));
        assert!(is_turkish_win_lang_id(0x081F));
        // 0x0409 = en-US, 0x0809 = en-GB, 0x041E = th-TH, 0x0407 = de-DE
        assert!(!is_turkish_win_lang_id(0x0409));
        assert!(!is_turkish_win_lang_id(0x0809));
        assert!(!is_turkish_win_lang_id(0x041E));
        assert!(!is_turkish_win_lang_id(0x0407));
    }

    #[test]
    fn unix_locale_var_detection_follows_posix_precedence() {
        let lookup = |pairs: &[(&str, &str)]| {
            detect_lang_from_locale_vars(|key| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_string())
            })
        };

        assert_eq!(lookup(&[]), Lang::En);
        assert_eq!(lookup(&[("LANG", "tr_TR.UTF-8")]), Lang::Tr);
        assert_eq!(lookup(&[("LC_MESSAGES", "tr_TR")]), Lang::Tr);
        assert_eq!(lookup(&[("LC_ALL", "tr_TR.UTF-8")]), Lang::Tr);
        assert_eq!(lookup(&[("LANGUAGE", "tr:en")]), Lang::Tr);
        assert_eq!(lookup(&[("LANGUAGE", "en:tr")]), Lang::En);
        // LC_ALL overrides LANG
        assert_eq!(
            lookup(&[("LC_ALL", "en_US.UTF-8"), ("LANG", "tr_TR.UTF-8")]),
            Lang::En
        );
        // LC_ALL=C / POSIX forces English even if LANG is Turkish
        assert_eq!(
            lookup(&[("LC_ALL", "C.UTF-8"), ("LANG", "tr_TR.UTF-8")]),
            Lang::En
        );
        assert_eq!(
            lookup(&[("LC_ALL", "POSIX"), ("LANG", "tr_TR.UTF-8")]),
            Lang::En
        );
        // Empty higher-priority vars are skipped cleanly
        assert_eq!(
            lookup(&[("LC_ALL", ""), ("LC_MESSAGES", "   "), ("LANG", "tr_TR")]),
            Lang::Tr
        );
        // LANGUAGE overrides LANG when effective POSIX locale is not C/POSIX
        assert_eq!(
            lookup(&[("LANG", "en_US.UTF-8"), ("LANGUAGE", "tr:en")]),
            Lang::Tr
        );
        // Colon-separated LANGUAGE list continues past unsupported entries
        assert_eq!(
            lookup(&[("LANG", "en_US.UTF-8"), ("LANGUAGE", "az:tr:en")]),
            Lang::Tr
        );
        assert_eq!(lookup(&[("LANGUAGE", "az:fr:en:tr")]), Lang::En);
        assert_eq!(lookup(&[("LANGUAGE", "az:C:tr")]), Lang::En);
        // Falls back to LANG when LANGUAGE contains only unsupported tags
        assert_eq!(
            lookup(&[("LANG", "tr_TR.UTF-8"), ("LANGUAGE", "az:de")]),
            Lang::Tr
        );
        // LC_ALL=C / POSIX and LANG=C / POSIX disable LANGUAGE fallback lists
        assert_eq!(
            lookup(&[("LC_ALL", "C"), ("LANGUAGE", "tr:en")]),
            Lang::En
        );
        assert_eq!(
            lookup(&[("LC_ALL", "POSIX"), ("LANGUAGE", "tr:en")]),
            Lang::En
        );
        assert_eq!(
            lookup(&[("LANG", "C.UTF-8"), ("LANGUAGE", "tr:en")]),
            Lang::En
        );
        assert_eq!(
            lookup(&[("LANG", "POSIX"), ("LANGUAGE", "tr:en")]),
            Lang::En
        );
        // Non-Turkish locales default to English
        assert_eq!(lookup(&[("LANG", "de_DE.UTF-8")]), Lang::En);
    }

    #[test]
    fn precedence_resolves_thread_env_pref_and_auto() {
        // Thread override beats everything
        assert_eq!(
            resolve_lang_with(THREAD_TR, Some("en"), Some(Lang::En), || Lang::En),
            Lang::Tr
        );
        assert_eq!(
            resolve_lang_with(THREAD_EN, Some("tr"), Some(Lang::Tr), || Lang::Tr),
            Lang::En
        );

        // VDPI_LANG beats persisted pref and OS locale
        assert_eq!(
            resolve_lang_with(THREAD_NONE, Some("tr"), Some(Lang::En), || Lang::En),
            Lang::Tr
        );
        assert_eq!(
            resolve_lang_with(THREAD_NONE, Some("en"), Some(Lang::Tr), || Lang::Tr),
            Lang::En
        );
        // VDPI_LANG=auto bypasses persisted pref and uses OS locale
        assert_eq!(
            resolve_lang_with(THREAD_NONE, Some("auto"), Some(Lang::En), || Lang::Tr),
            Lang::Tr
        );
        // Invalid VDPI_LANG falls through to persisted pref
        assert_eq!(
            resolve_lang_with(THREAD_NONE, Some("xx"), Some(Lang::Tr), || Lang::En),
            Lang::Tr
        );

        // Persisted pref beats OS locale when VDPI_LANG is unset
        assert_eq!(
            resolve_lang_with(THREAD_NONE, None, Some(Lang::Tr), || Lang::En),
            Lang::Tr
        );
        // Auto fallback uses OS locale
        assert_eq!(
            resolve_lang_with(THREAD_NONE, None, None, || Lang::Tr),
            Lang::Tr
        );
    }

    #[test]
    fn test_default_is_english_and_thread_guard_restores_cleanly() {
        assert_eq!(active_lang(), Lang::En);
        assert_eq!(tr("Quit", "Çıkış"), "Quit");

        {
            let _guard = push_thread_lang(Some(Lang::Tr));
            assert_eq!(active_lang(), Lang::Tr);
            assert_eq!(tr("Quit", "Çıkış"), "Çıkış");
            {
                let _nested = push_thread_lang(Some(Lang::En));
                assert_eq!(active_lang(), Lang::En);
                assert_eq!(tr("Quit", "Çıkış"), "Quit");
            }
            assert_eq!(active_lang(), Lang::Tr);
        }

        assert_eq!(active_lang(), Lang::En);
        assert_eq!(tr("Quit", "Çıkış"), "Quit");
    }

    #[test]
    fn v070_packet_lan_and_eleven_stage_strings_have_en_tr_parity_and_no_em_dash_or_emoji() {
        use crate::desync::LearnedStrategy;

        let all_stages = [
            LearnedStrategy::Primary,
            LearnedStrategy::OobSniDesync,
            LearnedStrategy::MultiRecordOob,
            LearnedStrategy::FineFragment,
            LearnedStrategy::DeepRecordStorm,
            LearnedStrategy::SlowSniSlice,
            LearnedStrategy::DirectPassthrough,
            LearnedStrategy::MicroPacedSniLead,
            LearnedStrategy::TlsRecordFloodOob,
            LearnedStrategy::ReverseTlsHeaderSplit,
            LearnedStrategy::HybridMaxDesync,
        ];
        assert_eq!(all_stages.len(), DESYNC_STAGE_COUNT);

        let mut strings: Vec<String> = Vec::new();
        for lang in [Lang::En, Lang::Tr] {
            let title = packet_mode_title_for(lang);
            let short_desc = packet_mode_short_desc_for(lang);
            let macos_note = packet_mode_macos_note_for(lang);
            let warn_title = packet_mode_warning_title_for(lang);
            let warn_body = packet_mode_warning_body_for(lang);
            let badge = packet_anticheat_badge_for(lang);
            let active_badge = packet_anticheat_active_badge_for(lang);
            let compact_badge = packet_anticheat_compact_badge_for(lang);
            let lan_label = lan_share_label_for(lang);
            let lan_line = lan_share_status_line_for(lang, "192.168.1.42:8080");
            let lan_off = lan_share_disabled_for(lang);

            assert!(!title.is_empty());
            assert!(short_desc.chars().count() <= 60);
            assert!(macos_note.contains("macOS"));
            assert!(!warn_title.is_empty());
            assert!(warn_body.contains("Vanguard"));
            assert!(warn_body.contains("FACEIT"));
            assert!(warn_body.contains("EAC"));
            assert!(warn_body.contains("BattlEye"));
            assert!(warn_body.contains("PUA"));
            assert!(warn_body.contains("WinDivert"));
            assert!(!badge.is_empty());
            assert!(active_badge.starts_with('[') && active_badge.ends_with(']'));
            assert!(compact_badge.starts_with('[') && compact_badge.ends_with(']'));
            assert!(!lan_label.is_empty());
            assert!(lan_line.contains("192.168.1.42:8080"));
            assert!(lan_line.contains("RFC1918"));
            assert!(!lan_off.is_empty());

            strings.extend([
                title.to_string(),
                short_desc.to_string(),
                macos_note.to_string(),
                warn_title.to_string(),
                warn_body.to_string(),
                badge.to_string(),
                active_badge.to_string(),
                compact_badge.to_string(),
                lan_label.to_string(),
                lan_line,
                lan_off.to_string(),
            ]);

            for (idx, stage) in all_stages.iter().enumerate() {
                let stage_num = (idx + 1) as u8;
                let full = desync_stage_label_for(lang, *stage);
                let short = desync_stage_short_label_for(lang, *stage);
                assert!(!full.is_empty());
                assert!(!short.is_empty());
                assert_eq!(desync_stage_label_by_number_for(lang, stage_num), Some(full));
                assert_eq!(
                    desync_stage_label_by_name_for(lang, stage.label()),
                    Some(full)
                );
                strings.push(full.to_string());
                strings.push(short.to_string());
            }
            assert_eq!(desync_stage_label_by_number_for(lang, 0), None);
            assert_eq!(desync_stage_label_by_number_for(lang, 12), None);
            assert_eq!(desync_stage_label_by_name_for(lang, "UnknownStage"), None);
        }

        // Verify EN warning mentions automatic unload and TR warning mentions otomatik + kaldırılır.
        assert!(packet_mode_warning_body_for(Lang::En).contains("automatically stops and unloads"));
        assert!(packet_mode_warning_body_for(Lang::Tr).contains("otomatik olarak durdurulur"));

        // Zero em dashes (U+2014) and zero emoji/pictographic codepoints.
        for s in &strings {
            assert!(!s.contains('\u{2014}'), "em dash found in: {s}");
            assert!(
                !s.chars()
                    .any(|ch| ('\u{1F300}'..='\u{1FAFF}').contains(&ch)
                        || ('\u{2600}'..='\u{27BF}').contains(&ch)),
                "emoji found in: {s}"
            );
        }
    }
}
