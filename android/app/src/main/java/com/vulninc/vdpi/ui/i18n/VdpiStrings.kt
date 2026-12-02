package com.vulninc.vdpi.ui.i18n

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import com.vulninc.vdpi.data.AppLanguage
import com.vulninc.vdpi.data.SettingsImportException
import com.vulninc.vdpi.data.SplitTunnelMode
import com.vulninc.vdpi.data.ThemePreference
import com.vulninc.vdpi.data.UpdateDownloadFailureReason
import com.vulninc.vdpi.engine.DesyncMode
import com.vulninc.vdpi.util.defaultStageKeyForNumber
import com.vulninc.vdpi.vpn.TunnelPhase
import java.util.Locale

@Immutable
data class AutoProbeStrings(
    val stageMicroPacedSni: String,
    val stageRecordFloodOob: String,
    val stageTlsHeaderSplit: String,
    val stageHybridMax: String,
    val sectionTitle: String,
    val actionRun: String,
    val actionRerun: String,
    val runningMessage: String,
    val idleMessage: String,
    val emptyMessage: String,
    val footerHint: String,
    val winningStageLabel: String,
    val directBlockedTag: String,
    val stageUnresolved: String,
    val reportSectionHeader: String,
    val reportWinningStageLabel: String,
    val reportNoStage: String,
)

@Immutable
data class UpdateDownloadStrings(
    val actionCancel: String,
    val actionRetry: String,
    val actionInstall: String,
    val actionAllowInstall: String,
    val actionOpenReleases: String,
    val subtitleDownloadVerifyApk: String,
    val subtitleOpenReleasesManual: String,
    val updateDownloading: String,
    val updateVerifying: String,
    val updateReadyTitle: String,
    val updatePermissionTitle: String,
    val updatePermissionSubtitle: String,
    val updateFailedTitle: String,
    val updateInstallLaunchFailed: String,
    val updateErrorMissingAssets: String,
    val updateErrorUntrustedUrl: String,
    val updateErrorNetwork: String,
    val updateErrorChecksumMissing: String,
    val updateErrorChecksumMismatch: String,
    val updateErrorFileTooLarge: String,
    val updateErrorStorage: String,
)

@Immutable
data class VdpiStrings(
    val languageCode: String,

    // ── Navigation Tabs ──
    val tabTunnel: String,
    val tabApps: String,
    val tabSettings: String,

    // ── Common Actions & Values ──
    val actionConnect: String,
    val actionDisconnect: String,
    val actionReconnect: String,
    val actionDone: String,
    val actionDismiss: String,
    val actionUndo: String,
    val actionApply: String,
    val actionAdd: String,
    val actionOpen: String,
    val actionDownload: String,
    val actionCopy: String,
    val actionCopied: String,
    val actionRerun: String,
    val actionClearSearch: String,
    val valueEnabled: String,
    val valueOff: String,
    val valueAllowed: String,
    val valueAllApps: String,
    val customDohLabel: String,

    // ── Tunnel Status & Hero ──
    val statusConnected: String,
    val statusConnecting: String,
    val statusConnectingEllipsis: String,
    val statusNotConnected: String,
    val statusDisconnected: String,
    val statusConnectionError: String,
    val statusTunnelError: String,
    val statusPassed: String,
    val statusFailed: String,
    val heroEstablishingTunnel: String,
    val heroTunnelReady: String,
    val heroTunnelStoppedUnexpectedly: String,

    // ── Floating Chrome & Reconnect ──
    val reconnectSettingsChanged: String,
    val reconnectToApply: String,
    val reconnectToApplyPrefix: String,
    val accessoryEstablishingTunnel: String,
    val accessoryConnectionInterrupted: String,
    val accessoryTapToOpen: String,
    val cdReconnectTunnel: String,
    val cdDisconnectTunnel: String,
    val changeKeyMode: String,
    val changeKeyChunk: String,
    val changeKeyDns: String,
    val changeKeyDoh: String,
    val changeKeyIpv4: String,
    val changeKeyQuic: String,
    val changeKeyBypass: String,
    val changeKeyApps: String,

    // ── Tunnel Dashboard Telemetry & Profile ──
    val sectionConnection: String,
    val sectionProfile: String,
    val metricDownload: String,
    val metricUpload: String,
    val metricUptime: String,
    val metricActivity: String,
    val metricStrategy: String,
    val metricMode: String,
    val metricDns: String,
    val metricQuicBlocked: String,
    val metricQuicBlocking: String,
    val metricDroppedPackets: String,
    val metricSplitTunnel: String,
    val cdLiveThroughputPrefix: String,
    val splitNoneProtected: String,
    val splitBypassedSuffix: String,
    val splitRoutedSuffix: String,

    // ── Stage Labels ──
    val stageWord: String,
    val stageCombo: String,
    val stageOobSni: String,
    val stageMultiOob: String,
    val stageFineFragment: String,
    val stageDeepStorm: String,
    val stageSlowSni: String,
    val stagePassthrough: String,

    // ── Diagnostics & Engine Logs Sheets ──
    val diagnosticsTitle: String,
    val diagnosticsChecksHeader: String,
    val diagnosticsRunning: String,
    val diagnosticsEmptyReturned: String,
    val diagnosticsTapToRun: String,
    val diagnosticsShareSubject: String,
    val diagnosticsShareChooser: String,
    val cdShareDiagnostics: String,
    val logsTitle: String,
    val logsEmptyTitle: String,
    val logsEmptySubtitle: String,
    val logsClipboardLabel: String,
    val logsCopyFull: String,
    val logsCopyUnavailable: String,

    // ── Diagnostics Report ──
    val reportHeader: String,
    val reportAppVersionLabel: String,
    val reportEngineLabel: String,
    val reportTunnelStateLabel: String,
    val reportActiveStageLabel: String,
    val reportDesyncModeLabel: String,
    val reportChunkParam: String,
    val reportIpv4OnlyLabel: String,
    val reportStateEnabled: String,
    val reportStateDisabled: String,
    val reportYes: String,
    val reportNo: String,
    val reportBypassDomainsLabel: String,
    val reportProbesLabel: String,
    val reportProbesNotRun: String,
    val reportBadgePass: String,
    val reportBadgeFail: String,

    // ── Apps (Split Tunneling) ──
    val appsTitle: String,
    val splitModeBypassSelected: String,
    val splitModeOnlySelected: String,
    val appsBypassSelectedFooter: String,
    val appsOnlySelectedFooter: String,
    val cdResetSelectedApps: String,
    val filterAll: String,
    val filterSelected: String,
    val filterSystem: String,
    val badgeSystem: String,
    val appsLoading: String,
    val appsEmptySelectedTitle: String,
    val appsEmptySearchTitle: String,
    val appsEmptyAllTitle: String,
    val appsEmptySelectedSubtitle: String,
    val appsEmptySearchSubtitle: String,
    val appsEmptyAllSubtitle: String,
    val appsSearchPlaceholder: String,
    val cdClearSearch: String,

    // ── Settings Screen ──
    val settingsTitle: String,
    val sectionDesyncEngine: String,
    val desyncComboLabel: String,
    val desyncComboSummary: String,
    val desyncTlsRecordLabel: String,
    val desyncTlsRecordSummary: String,
    val desyncFragmentLabel: String,
    val desyncFragmentSummary: String,
    val desyncSplitLabel: String,
    val desyncSplitSummary: String,
    val labelChunkSize: String,
    val cdDecreaseChunkSize: String,
    val cdIncreaseChunkSize: String,
    val footerDesyncEngine: String,

    val sectionDnsPrivacy: String,
    val placeholderCustomDns: String,
    val errorInvalidDns: String,
    val labelDoh: String,
    val subtitleDohRequired: String,
    val subtitleDohDefault: String,
    val labelBlockQuic: String,
    val subtitleBlockQuic: String,
    val labelIpv4Only: String,
    val subtitleIpv4Only: String,
    val footerDnsPrivacy: String,

    val sectionBypassDomains: String,
    val placeholderAddDomain: String,
    val errorInvalidDomain: String,
    val footerBypassDomains: String,

    val sectionAppearance: String,
    val themeSystem: String,
    val themeDark: String,
    val themeLight: String,

    val sectionLanguage: String,
    val languageSystem: String,
    val languageEnglish: String,
    val languageTurkish: String,

    val sectionSystem: String,
    val labelClearCache: String,
    val subtitleClearCache: String,
    val labelSystemVpn: String,
    val subtitleSystemVpn: String,

    val sectionBackupRestore: String,
    val labelExportSettings: String,
    val subtitleExportSettings: String,
    val labelImportSettings: String,
    val subtitleImportSettings: String,
    val footerBackupRestore: String,

    val sectionUpdates: String,
    val updateAvailable: String,
    val updateAvailableTitle: String,
    val subtitleOpenRelease: String,
    val labelCheckForUpdates: String,
    val updateUpToDate: String,
    val updateCheckFailed: String,
    val cdDismissUpdate: String,
    val updateDownload: UpdateDownloadStrings,
    val autoProbe: AutoProbeStrings,

    val sectionAbout: String,
    val labelGitHubRepo: String,

    // ── Feedback & ViewModel Messages ──
    val feedbackVpnPermissionDenied: String,
    val feedbackVpnPermissionRequired: String,
    val feedbackExportSerializeFailed: String,
    val feedbackSettingsExported: String,
    val feedbackSettingsExportFailed: String,
    val feedbackImportFileTooLarge: String,
    val feedbackImportReadFailed: String,
    val feedbackImportFileEmpty: String,
    val feedbackFilePickerUnavailable: String,
    val feedbackSystemVpnUnavailable: String,
    val feedbackCacheCleared: String,
    val feedbackCacheClearFailed: String,
    val importEmpty: String,
    val importTooLarge: String,
    val importInvalidJson: String,
    val importUnrecognizedFormat: String,
    val importInvalidSchema: String,
    val importUnsupportedSchemaPrefix: String,
    val importInvalidDesyncModePrefix: String,
    val importInvalidDnsPrefix: String,
    val importInvalidSplitModePrefix: String,
    val importInvalidThemePrefix: String,
    val importInvalidLanguagePrefix: String,
    val importSuccess: String,
    val importSuccessReconnect: String,

    // ── VPN Service, Notifications, Tile & Widget ──
    val notificationChannelName: String,
    val notificationChannelDesc: String,
    val notificationActionDisconnect: String,
    val notificationActionReconnect: String,
    val notificationTitleConnected: String,
    val notificationTitleConnecting: String,
    val notificationSubtitleConnecting: String,
    val notificationPermissionHint: String,
    val notificationSettingsAction: String,
    val errorBackgroundStartBlocked: String,
    val errorNativeEngineLoadFailed: String,
    val errorVpnInterfaceFailed: String,
    val errorEngineStartFailed: String,
    val errorEngineExitedImmediately: String,
    val errorVpnBackgroundStart: String,
    val errorVpnReconnect: String,
    val tileStarting: String,
    val tileOff: String,
    val widgetStatusConnected: String,
    val widgetStatusConnecting: String,
    val widgetStatusOff: String,
    val widgetStatusError: String,
    val widgetActionConnect: String,
    val widgetActionDisconnect: String,
) {
    val isTurkish: Boolean
        get() = languageCode == "tr"

    val actionCancel: String get() = updateDownload.actionCancel
    val actionRetry: String get() = updateDownload.actionRetry
    val actionInstall: String get() = updateDownload.actionInstall
    val actionAllowInstall: String get() = updateDownload.actionAllowInstall
    val actionOpenReleases: String get() = updateDownload.actionOpenReleases
    val subtitleDownloadVerifyApk: String get() = updateDownload.subtitleDownloadVerifyApk
    val subtitleOpenReleasesManual: String get() = updateDownload.subtitleOpenReleasesManual
    val updateDownloading: String get() = updateDownload.updateDownloading
    val updateVerifying: String get() = updateDownload.updateVerifying
    val updateReadyTitle: String get() = updateDownload.updateReadyTitle
    val updatePermissionTitle: String get() = updateDownload.updatePermissionTitle
    val updatePermissionSubtitle: String get() = updateDownload.updatePermissionSubtitle
    val updateFailedTitle: String get() = updateDownload.updateFailedTitle
    val updateInstallLaunchFailed: String get() = updateDownload.updateInstallLaunchFailed
    val updateErrorMissingAssets: String get() = updateDownload.updateErrorMissingAssets
    val updateErrorUntrustedUrl: String get() = updateDownload.updateErrorUntrustedUrl
    val updateErrorNetwork: String get() = updateDownload.updateErrorNetwork
    val updateErrorChecksumMissing: String get() = updateDownload.updateErrorChecksumMissing
    val updateErrorChecksumMismatch: String get() = updateDownload.updateErrorChecksumMismatch
    val updateErrorFileTooLarge: String get() = updateDownload.updateErrorFileTooLarge
    val updateErrorStorage: String get() = updateDownload.updateErrorStorage

    fun desyncModeLabel(mode: DesyncMode): String = when (mode) {
        DesyncMode.COMBO -> desyncComboLabel
        DesyncMode.TLS_RECORD -> desyncTlsRecordLabel
        DesyncMode.FRAGMENT -> desyncFragmentLabel
        DesyncMode.SPLIT -> desyncSplitLabel
    }

    fun desyncModeSummary(mode: DesyncMode): String = when (mode) {
        DesyncMode.COMBO -> desyncComboSummary
        DesyncMode.TLS_RECORD -> desyncTlsRecordSummary
        DesyncMode.FRAGMENT -> desyncFragmentSummary
        DesyncMode.SPLIT -> desyncSplitSummary
    }

    fun splitTunnelModeLabel(mode: SplitTunnelMode): String = when (mode) {
        SplitTunnelMode.BYPASS_SELECTED -> splitModeBypassSelected
        SplitTunnelMode.ONLY_SELECTED -> splitModeOnlySelected
    }

    fun themeLabel(theme: ThemePreference): String = when (theme) {
        ThemePreference.SYSTEM -> themeSystem
        ThemePreference.DARK -> themeDark
        ThemePreference.LIGHT -> themeLight
    }

    fun languageOptionLabel(language: AppLanguage): String = when (language) {
        AppLanguage.SYSTEM -> languageSystem
        AppLanguage.EN -> languageEnglish
        AppLanguage.TR -> languageTurkish
    }

    fun stageLabel(rawStageLabel: String): String = when (rawStageLabel) {
        "ComboMultiRecord" -> stageCombo
        "OobSniDesync" -> stageOobSni
        "MultiRecordOob" -> stageMultiOob
        "FineFragment" -> stageFineFragment
        "DeepRecordStorm" -> stageDeepStorm
        "SlowSniSlice" -> stageSlowSni
        "DirectPassthrough" -> stagePassthrough
        "MicroPacedSniLead" -> autoProbe.stageMicroPacedSni
        "TlsRecordFloodOob" -> autoProbe.stageRecordFloodOob
        "ReverseTlsHeaderSplit" -> autoProbe.stageTlsHeaderSplit
        "HybridMaxDesync" -> autoProbe.stageHybridMax
        else -> rawStageLabel
    }

    fun stageShort(stageNumber: Int, rawStageLabel: String): String {
        val resolvedKey = rawStageLabel.ifBlank { defaultStageKeyForNumber(stageNumber) }
        val display = stageLabel(resolvedKey)
        return if (display.isNotBlank()) {
            "$stageWord $stageNumber \u00B7 $display"
        } else {
            "$stageWord $stageNumber"
        }
    }

    fun autoProbeFormatElapsed(elapsedMs: Long): String {
        val safe = elapsedMs.coerceAtLeast(0L)
        if (safe < 1000L) return "$safe ms"
        val secs = String.format(Locale.US, "%.1f", safe / 1000.0)
        return if (isTurkish) "$secs sn" else "${secs}s"
    }

    fun autoProbeSummary(reachableCount: Int, total: Int, elapsedMs: Long): String {
        val elapsed = autoProbeFormatElapsed(elapsedMs)
        return if (reachableCount == total && total > 0) {
            if (isTurkish) {
                "$total sunucunun tamamına ulaşıldı ($elapsed)"
            } else {
                "All $total hosts reached ($elapsed)"
            }
        } else {
            if (isTurkish) {
                "$total sunucudan $reachableCount erişilebilir ($elapsed)"
            } else {
                "$reachableCount of $total hosts reached ($elapsed)"
            }
        }
    }

    fun autoProbeWinningSummary(stageNumber: Int, rawStageLabel: String?): String =
        "${autoProbe.winningStageLabel}: ${stageShort(stageNumber, rawStageLabel.orEmpty())}"

    fun autoProbeHostStageBadge(stageNumber: Int?, rawStageLabel: String?): String =
        if (stageNumber != null && stageNumber in 1..11) {
            stageShort(stageNumber, rawStageLabel.orEmpty())
        } else {
            autoProbe.stageUnresolved
        }

    fun reportAutoProbeHeader(ok: Boolean, reachableCount: Int, total: Int, elapsedMs: Long): String {
        val badge = if (ok) reportBadgePass else reportBadgeFail
        val elapsed = autoProbeFormatElapsed(elapsedMs)
        return if (isTurkish) {
            "${autoProbe.reportSectionHeader}: $badge ($reachableCount/$total sunucu, $elapsed)"
        } else {
            "${autoProbe.reportSectionHeader}: $badge ($reachableCount/$total hosts, $elapsed)"
        }
    }

    fun tileStage(stageNumber: Int): String =
        "$stageWord ${stageNumber.coerceAtLeast(1)}"

    fun notificationConnectedSubtitle(stageNumber: Int, rxText: String, txText: String): String =
        "$stageWord ${stageNumber.coerceAtLeast(1)} \u00B7 \u2193 $rxText  \u2191 $txText"

    fun localizeChangeSummary(rawSummary: String): String {
        if (rawSummary.isBlank()) return ""
        return rawSummary
            .split(',')
            .mapNotNull { token ->
                val trimmed = token.trim()
                if (trimmed.isEmpty()) return@mapNotNull null
                when (trimmed) {
                    "Mode" -> changeKeyMode
                    "Chunk" -> changeKeyChunk
                    "DNS" -> changeKeyDns
                    "DoH" -> changeKeyDoh
                    "IPv4" -> changeKeyIpv4
                    "QUIC" -> changeKeyQuic
                    "Bypass" -> changeKeyBypass
                    "Apps" -> changeKeyApps
                    else -> trimmed
                }
            }
            .joinToString(", ")
    }

    fun reconnectToApplyWithSummary(rawSummary: String): String {
        val localized = localizeChangeSummary(rawSummary)
        return if (localized.isNotBlank()) {
            "$reconnectToApplyPrefix \u00B7 $localized"
        } else {
            reconnectToApply
        }
    }

    fun filterSelectedCount(count: Int): String = "$filterSelected ($count)"

    fun splitBypassedCount(count: Int): String = "$count $splitBypassedSuffix"

    fun splitRoutedCount(count: Int): String = "$count $splitRoutedSuffix"

    fun updateVersionOnGitHub(versionTag: String): String =
        if (isTurkish) "GitHub'da $versionTag" else "$versionTag on GitHub"

    fun updateAvailableWithTag(versionTag: String): String =
        "$updateAvailableTitle \u00B7 $versionTag"

    fun updateVersionAvailable(version: String): String {
        val tag = if (version.startsWith("v", ignoreCase = true)) version else "v$version"
        return if (isTurkish) "$tag sürümü mevcut" else "Update $tag available"
    }

    fun updateDownloadingPercent(percent: Int): String =
        if (isTurkish) "İndiriliyor %$percent" else "Downloading $percent%"

    fun updateVerifyingSubtitle(versionTag: String): String =
        if (isTurkish) "SHA-256 doğrulanıyor \u00B7 $versionTag" else "Checking SHA-256 \u00B7 $versionTag"

    fun updateVerifiedSubtitle(versionTag: String): String =
        if (isTurkish) "Doğrulandı \u00B7 $versionTag" else "Verified \u00B7 $versionTag"

    fun updateDownloadFailureReason(reason: UpdateDownloadFailureReason): String = when (reason) {
        UpdateDownloadFailureReason.MISSING_ASSETS -> updateErrorMissingAssets
        UpdateDownloadFailureReason.UNTRUSTED_URL -> updateErrorUntrustedUrl
        UpdateDownloadFailureReason.NETWORK_ERROR -> updateErrorNetwork
        UpdateDownloadFailureReason.CHECKSUM_MISSING -> updateErrorChecksumMissing
        UpdateDownloadFailureReason.CHECKSUM_MISMATCH -> updateErrorChecksumMismatch
        UpdateDownloadFailureReason.FILE_TOO_LARGE -> updateErrorFileTooLarge
        UpdateDownloadFailureReason.STORAGE_ERROR -> updateErrorStorage
    }

    fun cdLiveThroughput(rateLabel: String): String = "$cdLiveThroughputPrefix $rateLabel"

    fun diagnosticsAllPassed(total: Int): String =
        if (isTurkish) "$total kontrolün tamamı geçti" else "All $total checks passed"

    fun diagnosticsPartialPassed(passedCount: Int, total: Int): String =
        if (isTurkish) "$total kontrolden $passedCount geçti" else "$passedCount of $total passed"

    fun diagnosticsIssuesDetected(failedCount: Int): String =
        if (isTurkish) {
            "$failedCount sorun algılandı - DNS veya ağ ayarlarını kontrol edin"
        } else {
            val noun = if (failedCount == 1) "issue" else "issues"
            "$failedCount $noun detected - check DNS or network settings"
        }

    fun errorDuplicateDomain(domain: String): String =
        if (isTurkish) "$domain zaten istisna listesinde" else "$domain is already in the bypass list"

    fun cdRemoveDomain(domain: String): String =
        if (isTurkish) "$domain kaldır" else "Remove $domain"

    fun clearedSelectedApps(count: Int): String =
        if (isTurkish) {
            "$count seçili uygulama temizlendi"
        } else {
            val noun = if (count == 1) "app" else "apps"
            "Cleared $count selected $noun"
        }

    fun dnsUpdatedTo(displayAddr: String): String =
        if (isTurkish) "DNS güncellendi: $displayAddr" else "DNS updated to $displayAddr"

    fun addedBypassDomain(domain: String): String =
        if (isTurkish) "$domain istisna listesine eklendi" else "Added $domain to bypass list"

    fun removedBypassDomain(domain: String): String =
        if (isTurkish) "$domain kaldırıldı" else "Removed $domain"

    fun importFailed(reason: String): String =
        if (isTurkish) "İçe aktarma başarısız: $reason" else "Import failed: $reason"

    fun importErrorReason(error: SettingsImportException): String = when (error) {
        is SettingsImportException.Empty -> importEmpty
        is SettingsImportException.TooLarge -> importTooLarge
        is SettingsImportException.InvalidJson -> importInvalidJson
        is SettingsImportException.UnrecognizedFormat -> importUnrecognizedFormat
        is SettingsImportException.UnsupportedSchema -> {
            if (error.version != null) {
                "$importUnsupportedSchemaPrefix: ${error.version}"
            } else {
                importInvalidSchema
            }
        }
        is SettingsImportException.InvalidDesyncMode ->
            withOptionalDetail(importInvalidDesyncModePrefix, error.value)
        is SettingsImportException.InvalidDns ->
            withOptionalDetail(importInvalidDnsPrefix, error.redactedValue)
        is SettingsImportException.InvalidSplitMode ->
            withOptionalDetail(importInvalidSplitModePrefix, error.value)
        is SettingsImportException.InvalidTheme ->
            withOptionalDetail(importInvalidThemePrefix, error.value)
        is SettingsImportException.InvalidLanguage ->
            withOptionalDetail(importInvalidLanguagePrefix, error.value)
    }

    private fun withOptionalDetail(prefix: String, detail: String): String =
        if (detail.isNotBlank()) "$prefix: $detail" else prefix

    fun doctorCheckName(rawName: String): String {
        if (!isTurkish) return rawName
        return when (rawName) {
            "Engine Init" -> "Motor Başlatma"
            "DNS Ring" -> "DNS Halkası"
            "Native Library" -> "Yerel Kütüphane"
            else -> rawName
        }
    }

    fun reportTunnelPhase(phase: TunnelPhase): String = if (isTurkish) {
        when (phase) {
            TunnelPhase.CONNECTED -> statusConnected
            TunnelPhase.CONNECTING -> statusConnecting
            TunnelPhase.DISCONNECTED -> statusNotConnected
            TunnelPhase.ERROR -> statusTunnelError
        }
    } else {
        phase.name
    }

    fun reportBypassDomainsValue(count: Int): String =
        if (isTurkish) "$count yapılandırıldı (gizlendi)" else "$count configured (redacted)"

    fun reportSplitTunnelMode(mode: SplitTunnelMode): String =
        if (isTurkish) splitTunnelModeLabel(mode) else mode.label

    fun reportSplitTunnelValue(mode: SplitTunnelMode, appCount: Int): String =
        if (isTurkish) {
            "${reportSplitTunnelMode(mode)} ($appCount uygulama, gizlendi)"
        } else {
            "${reportSplitTunnelMode(mode)} ($appCount apps, redacted)"
        }

    fun reportProbesSummary(ok: Boolean, checkCount: Int): String {
        val badge = if (ok) reportBadgePass else reportBadgeFail
        return if (isTurkish) {
            "$reportProbesLabel: $badge ($checkCount kontrol)"
        } else {
            "$reportProbesLabel: $badge ($checkCount checks)"
        }
    }

    companion object {
        fun resolve(
            language: AppLanguage,
            systemLocale: Locale = Locale.getDefault(),
        ): VdpiStrings = when (language) {
            AppLanguage.EN -> EnglishStrings
            AppLanguage.TR -> TurkishStrings
            AppLanguage.SYSTEM -> {
                val lang = systemLocale.language.lowercase(Locale.ROOT)
                if (lang == "tr") TurkishStrings else EnglishStrings
            }
        }

        fun forLanguage(
            language: AppLanguage,
            systemLocale: Locale = Locale.getDefault(),
        ): VdpiStrings = resolve(language, systemLocale)
    }
}

val EnglishStrings = VdpiStrings(
    languageCode = "en",

    tabTunnel = "Tunnel",
    tabApps = "Apps",
    tabSettings = "Settings",

    actionConnect = "Connect",
    actionDisconnect = "Disconnect",
    actionReconnect = "Reconnect",
    actionDone = "Done",
    actionDismiss = "Dismiss",
    actionUndo = "Undo",
    actionApply = "Apply",
    actionAdd = "Add",
    actionOpen = "Open",
    actionDownload = "Download",
    actionCopy = "Copy",
    actionCopied = "Copied",
    actionRerun = "Re-run",
    actionClearSearch = "Clear Search",
    valueEnabled = "Enabled",
    valueOff = "Off",
    valueAllowed = "Allowed",
    valueAllApps = "All Apps",
    customDohLabel = "custom DoH",

    statusConnected = "Connected",
    statusConnecting = "Connecting",
    statusConnectingEllipsis = "Connecting...",
    statusNotConnected = "Not Connected",
    statusDisconnected = "Disconnected",
    statusConnectionError = "Connection Error",
    statusTunnelError = "Tunnel Error",
    statusPassed = "Passed",
    statusFailed = "Failed",
    heroEstablishingTunnel = "Establishing local tunnel...",
    heroTunnelReady = "Local anti-DPI tunnel ready",
    heroTunnelStoppedUnexpectedly = "Tunnel stopped unexpectedly",

    reconnectSettingsChanged = "Settings Changed",
    reconnectToApply = "Reconnect to apply",
    reconnectToApplyPrefix = "Reconnect to apply",
    accessoryEstablishingTunnel = "Establishing tunnel",
    accessoryConnectionInterrupted = "Connection interrupted",
    accessoryTapToOpen = "Tap to open tunnel",
    cdReconnectTunnel = "Reconnect tunnel",
    cdDisconnectTunnel = "Disconnect tunnel",
    changeKeyMode = "Mode",
    changeKeyChunk = "Chunk",
    changeKeyDns = "DNS",
    changeKeyDoh = "DoH",
    changeKeyIpv4 = "IPv4",
    changeKeyQuic = "QUIC",
    changeKeyBypass = "Bypass",
    changeKeyApps = "Apps",

    sectionConnection = "Connection",
    sectionProfile = "Profile",
    metricDownload = "Download",
    metricUpload = "Upload",
    metricUptime = "Uptime",
    metricActivity = "Activity",
    metricStrategy = "Strategy",
    metricMode = "Mode",
    metricDns = "DNS",
    metricQuicBlocked = "QUIC Blocked",
    metricQuicBlocking = "QUIC Blocking",
    metricDroppedPackets = "Dropped Packets",
    metricSplitTunnel = "Split Tunnel",
    cdLiveThroughputPrefix = "Live throughput",
    splitNoneProtected = "0 apps (none protected)",
    splitBypassedSuffix = "Bypassed",
    splitRoutedSuffix = "Routed",

    stageWord = "Stage",
    stageCombo = "Combo",
    stageOobSni = "OOB SNI",
    stageMultiOob = "Multi + OOB",
    stageFineFragment = "Fine Fragment",
    stageDeepStorm = "Deep Storm",
    stageSlowSni = "Slow SNI",
    stagePassthrough = "Passthrough",

    diagnosticsTitle = "Diagnostics",
    diagnosticsChecksHeader = "Checks",
    diagnosticsRunning = "Verifying DNS, DoH, and TLS connectivity...",
    diagnosticsEmptyReturned = "No diagnostic checks were returned. Tap Re-run to try again.",
    diagnosticsTapToRun = "Tap Re-run to verify DNS, DoH, and TLS endpoints.",
    diagnosticsShareSubject = "vdpi Diagnostics Report",
    diagnosticsShareChooser = "Share Diagnostics",
    cdShareDiagnostics = "Share diagnostics report",
    logsTitle = "Engine Logs",
    logsEmptyTitle = "No Engine Logs Yet",
    logsEmptySubtitle = "Connect the tunnel to record activity.",
    logsClipboardLabel = "vdpi engine logs",
    logsCopyFull = "Copy full logs",
    logsCopyUnavailable = "Full logs aren’t available.",

    reportHeader = "vdpi Android Diagnostics Report",
    reportAppVersionLabel = "App Version",
    reportEngineLabel = "Engine",
    reportTunnelStateLabel = "Tunnel State",
    reportActiveStageLabel = "Active Stage",
    reportDesyncModeLabel = "Desync Mode",
    reportChunkParam = "chunk",
    reportIpv4OnlyLabel = "IPv4-only",
    reportStateEnabled = "enabled",
    reportStateDisabled = "disabled",
    reportYes = "yes",
    reportNo = "no",
    reportBypassDomainsLabel = "Bypass Domains",
    reportProbesLabel = "Diagnostic Probes",
    reportProbesNotRun = "not run yet",
    reportBadgePass = "PASS",
    reportBadgeFail = "FAIL",

    appsTitle = "Apps",
    splitModeBypassSelected = "Bypass Selected",
    splitModeOnlySelected = "Only Selected",
    appsBypassSelectedFooter = "Selected apps connect directly without DPI bypass.",
    appsOnlySelectedFooter = "Only selected apps route through vdpi.",
    cdResetSelectedApps = "Reset selected apps",
    filterAll = "All",
    filterSelected = "Selected",
    filterSystem = "System",
    badgeSystem = "System",
    appsLoading = "Loading installed apps",
    appsEmptySelectedTitle = "No Apps Selected",
    appsEmptySearchTitle = "No Matching Apps",
    appsEmptyAllTitle = "No Apps Available",
    appsEmptySelectedSubtitle = "Switch to All and toggle any app to include it.",
    appsEmptySearchSubtitle = "Try another app name or package identifier.",
    appsEmptyAllSubtitle = "Enable System to inspect system packages.",
    appsSearchPlaceholder = "Search apps",
    cdClearSearch = "Clear search",

    settingsTitle = "Settings",
    sectionDesyncEngine = "Desync Engine",
    desyncComboLabel = "Combo",
    desyncComboSummary = "4-record TLS split + adaptive 11-stage auto-heal",
    desyncTlsRecordLabel = "TLS Record",
    desyncTlsRecordSummary = "Split ClientHello across two RFC TLS records",
    desyncFragmentLabel = "Fragment",
    desyncFragmentSummary = "Single outer TLS record sliced at SNI boundaries",
    desyncSplitLabel = "Split",
    desyncSplitSummary = "Initial chunk-byte TCP split on first flight",
    labelChunkSize = "Chunk Size",
    cdDecreaseChunkSize = "Decrease chunk size",
    cdIncreaseChunkSize = "Increase chunk size",
    footerDesyncEngine = "Splits initial TLS ClientHello packets to evade DPI inspection. Chunk size sets the first fragment length (1-64 bytes).",

    sectionDnsPrivacy = "DNS & Privacy",
    placeholderCustomDns = "Custom DNS (IP or https://...)",
    errorInvalidDns = "Enter a valid IPv4, IPv6, or https:// DoH URL",
    labelDoh = "DNS over HTTPS",
    subtitleDohRequired = "Required for HTTPS DoH URL",
    subtitleDohDefault = "Encrypt DNS queries with automatic failover",
    labelBlockQuic = "Block QUIC",
    subtitleBlockQuic = "Drop UDP/443 so apps fall back to TCP TLS",
    labelIpv4Only = "IPv4 Only",
    subtitleIpv4Only = "Skip AAAA lookups and IPv6 tunnel routes",
    footerDnsPrivacy = "Blocking QUIC forces HTTP/3 traffic onto TCP where DPI desync applies.",

    sectionBypassDomains = "Bypass Domains",
    placeholderAddDomain = "Add domain (e.g. example.com)",
    errorInvalidDomain = "Enter a valid domain (e.g. example.com or *.example.com)",
    footerBypassDomains = "Matching domains and subdomains connect directly without DPI desync. Local networks are bypassed automatically.",

    sectionAppearance = "Appearance",
    themeSystem = "System",
    themeDark = "Dark",
    themeLight = "Light",

    sectionLanguage = "Language",
    languageSystem = "System",
    languageEnglish = "English",
    languageTurkish = "Türkçe",

    sectionSystem = "System",
    labelClearCache = "Clear Engine Cache",
    subtitleClearCache = "Reset learned TLS stages and DNS entries",
    labelSystemVpn = "System VPN Settings",
    subtitleSystemVpn = "Configure Always-on VPN in Android settings",

    sectionBackupRestore = "Backup & Restore",
    labelExportSettings = "Export Settings",
    subtitleExportSettings = "Save configuration as JSON",
    labelImportSettings = "Import Settings",
    subtitleImportSettings = "Restore configuration from JSON",
    footerBackupRestore = "Exports desync, DNS, bypass domains, split tunnel, theme, and language preferences.",

    sectionUpdates = "Updates",
    updateAvailable = "Update available",
    updateAvailableTitle = "Update Available",
    subtitleOpenRelease = "Open release on GitHub",
    labelCheckForUpdates = "Check for Updates",
    updateUpToDate = "Up to date",
    updateCheckFailed = "Unable to check for updates",
    cdDismissUpdate = "Dismiss update notice",
    updateDownload = UpdateDownloadStrings(
        actionCancel = "Cancel",
        actionRetry = "Retry",
        actionInstall = "Install",
        actionAllowInstall = "Allow install",
        actionOpenReleases = "Open Releases",
        subtitleDownloadVerifyApk = "Download and verify APK",
        subtitleOpenReleasesManual = "Download manually from GitHub",
        updateDownloading = "Downloading...",
        updateVerifying = "Verifying...",
        updateReadyTitle = "Update ready",
        updatePermissionTitle = "Install permission needed",
        updatePermissionSubtitle = "Allow vdpi to install updates",
        updateFailedTitle = "Update failed",
        updateInstallLaunchFailed = "Could not open Android package installer",
        updateErrorMissingAssets = "Release files unavailable for in-app update",
        updateErrorUntrustedUrl = "Blocked untrusted download address",
        updateErrorNetwork = "Download interrupted - check connection",
        updateErrorChecksumMissing = "SHA-256 checksum missing for this APK",
        updateErrorChecksumMismatch = "SHA-256 verification failed",
        updateErrorFileTooLarge = "Update file exceeds size limit",
        updateErrorStorage = "Could not save update file",
    ),
    autoProbe = AutoProbeStrings(
        stageMicroPacedSni = "Micro-Paced SNI",
        stageRecordFloodOob = "Record Flood + OOB",
        stageTlsHeaderSplit = "TLS Header Split",
        stageHybridMax = "Hybrid Max",
        sectionTitle = "5s ISP Auto-Probe",
        actionRun = "Run 5s Auto-Probe",
        actionRerun = "Re-run Auto-Probe",
        runningMessage = "Probing stages 1-11 against your ISP (~5s)...",
        idleMessage = "Detect and cache the fastest working desync stage (1-11) for your current network.",
        emptyMessage = "No host results returned. Tap Re-run Auto-Probe to try again.",
        footerHint = "Runs a 5-second local multi-stage probe across representative hosts and caches the winning stage.",
        winningStageLabel = "Winning Stage",
        directBlockedTag = "DPI blocked direct",
        stageUnresolved = "No stage",
        reportSectionHeader = "5s ISP Auto-Probe",
        reportWinningStageLabel = "Winning Stage",
        reportNoStage = "none",
    ),

    sectionAbout = "About",
    labelGitHubRepo = "GitHub Repository",

    feedbackVpnPermissionDenied = "VPN permission was denied",
    feedbackVpnPermissionRequired = "VPN permission required",
    feedbackExportSerializeFailed = "Failed to serialize settings",
    feedbackSettingsExported = "Settings exported",
    feedbackSettingsExportFailed = "Failed to export settings",
    feedbackImportFileTooLarge = "Settings file too large (max 256 KB)",
    feedbackImportReadFailed = "Could not read settings file",
    feedbackImportFileEmpty = "Settings file is empty",
    feedbackFilePickerUnavailable = "File picker unavailable",
    feedbackSystemVpnUnavailable = "System VPN settings unavailable on this device",
    feedbackCacheCleared = "Adaptive cache cleared",
    feedbackCacheClearFailed = "Failed to clear adaptive cache",
    importEmpty = "Settings JSON is empty",
    importTooLarge = "Settings JSON exceeds maximum size",
    importInvalidJson = "Invalid settings JSON",
    importUnrecognizedFormat = "Unrecognized settings backup format",
    importInvalidSchema = "Invalid backup schema version",
    importUnsupportedSchemaPrefix = "Unsupported backup schema version",
    importInvalidDesyncModePrefix = "Unsupported desync mode",
    importInvalidDnsPrefix = "Invalid DNS address",
    importInvalidSplitModePrefix = "Unsupported split tunnel mode",
    importInvalidThemePrefix = "Unsupported theme preference",
    importInvalidLanguagePrefix = "Unsupported language preference",
    importSuccess = "Settings imported",
    importSuccessReconnect = "Settings imported \u00B7 reconnect to apply",

    notificationChannelName = "Tunnel Status",
    notificationChannelDesc = "Shows tunnel status while vdpi is connected",
    notificationActionDisconnect = "Disconnect",
    notificationActionReconnect = "Reconnect",
    notificationTitleConnected = "vdpi Connected",
    notificationTitleConnecting = "Connecting to vdpi",
    notificationSubtitleConnecting = "Starting local tunnel",
    notificationPermissionHint = "Allow notifications to keep vdpi visible while connected",
    notificationSettingsAction = "Settings",
    errorBackgroundStartBlocked = "Background start blocked by system",
    errorNativeEngineLoadFailed = "Failed to load native engine",
    errorVpnInterfaceFailed = "VPN permission revoked or interface could not be created",
    errorEngineStartFailed = "Engine failed to start",
    errorEngineExitedImmediately = "Engine exited immediately after start",
    errorVpnBackgroundStart = "Unable to start VPN service in background",
    errorVpnReconnect = "Unable to reconnect VPN service",
    tileStarting = "Starting",
    tileOff = "Off",
    widgetStatusConnected = "Protected",
    widgetStatusConnecting = "Connecting...",
    widgetStatusOff = "Off",
    widgetStatusError = "Needs attention",
    widgetActionConnect = "Connect",
    widgetActionDisconnect = "Disconnect",
)

val TurkishStrings = VdpiStrings(
    languageCode = "tr",

    tabTunnel = "Tünel",
    tabApps = "Uygulamalar",
    tabSettings = "Ayarlar",

    actionConnect = "Bağlan",
    actionDisconnect = "Bağlantıyı Kes",
    actionReconnect = "Yeniden Bağlan",
    actionDone = "Bitti",
    actionDismiss = "Kapat",
    actionUndo = "Geri Al",
    actionApply = "Uygula",
    actionAdd = "Ekle",
    actionOpen = "Aç",
    actionDownload = "İndir",
    actionCopy = "Kopyala",
    actionCopied = "Kopyalandı",
    actionRerun = "Tekrar Çalıştır",
    actionClearSearch = "Aramayı Temizle",
    valueEnabled = "Açık",
    valueOff = "Kapalı",
    valueAllowed = "İzin Verildi",
    valueAllApps = "Tüm Uygulamalar",
    customDohLabel = "özel DoH",

    statusConnected = "Bağlı",
    statusConnecting = "Bağlanıyor",
    statusConnectingEllipsis = "Bağlanıyor...",
    statusNotConnected = "Bağlı Değil",
    statusDisconnected = "Bağlantı Kesildi",
    statusConnectionError = "Bağlantı Hatası",
    statusTunnelError = "Tünel Hatası",
    statusPassed = "Geçti",
    statusFailed = "Başarısız",
    heroEstablishingTunnel = "Yerel tünel kuruluyor...",
    heroTunnelReady = "Yerel anti-DPI tüneli hazır",
    heroTunnelStoppedUnexpectedly = "Tünel beklenmedik şekilde durdu",

    reconnectSettingsChanged = "Ayarlar Değişti",
    reconnectToApply = "Uygulamak için yeniden bağlanın",
    reconnectToApplyPrefix = "Yeniden bağlanın",
    accessoryEstablishingTunnel = "Tünel kuruluyor",
    accessoryConnectionInterrupted = "Bağlantı kesildi",
    accessoryTapToOpen = "Tüneli açmak için dokunun",
    cdReconnectTunnel = "Tüneli yeniden bağla",
    cdDisconnectTunnel = "Tünel bağlantısını kes",
    changeKeyMode = "Mod",
    changeKeyChunk = "Parça",
    changeKeyDns = "DNS",
    changeKeyDoh = "DoH",
    changeKeyIpv4 = "IPv4",
    changeKeyQuic = "QUIC",
    changeKeyBypass = "İstisna",
    changeKeyApps = "Uygulamalar",

    sectionConnection = "Bağlantı",
    sectionProfile = "Profil",
    metricDownload = "İndirme",
    metricUpload = "Yükleme",
    metricUptime = "Çalışma Süresi",
    metricActivity = "Etkinlik",
    metricStrategy = "Strateji",
    metricMode = "Mod",
    metricDns = "DNS",
    metricQuicBlocked = "Engellenen QUIC",
    metricQuicBlocking = "QUIC Engelleme",
    metricDroppedPackets = "Düşen Paketler",
    metricSplitTunnel = "Bölünmüş Tünel",
    cdLiveThroughputPrefix = "Anlık hız",
    splitNoneProtected = "0 uygulama (korumasız)",
    splitBypassedSuffix = "Hariç",
    splitRoutedSuffix = "Tünelde",

    stageWord = "Aşama",
    stageCombo = "Kombo",
    stageOobSni = "OOB SNI",
    stageMultiOob = "Çoklu + OOB",
    stageFineFragment = "İnce Parçalama",
    stageDeepStorm = "Derin Fırtına",
    stageSlowSni = "Yavaş SNI",
    stagePassthrough = "Doğrudan Geçiş",

    diagnosticsTitle = "Tanılama",
    diagnosticsChecksHeader = "Kontroller",
    diagnosticsRunning = "DNS, DoH ve TLS bağlantısı doğrulanıyor...",
    diagnosticsEmptyReturned = "Tanılama sonucu alınamadı. Yeniden denemek için Tekrar Çalıştır'a dokunun.",
    diagnosticsTapToRun = "DNS, DoH ve TLS uç noktalarını doğrulamak için Tekrar Çalıştır'a dokunun.",
    diagnosticsShareSubject = "vdpi Tanılama Raporu",
    diagnosticsShareChooser = "Tanılamayı Paylaş",
    cdShareDiagnostics = "Tanılama raporunu paylaş",
    logsTitle = "Motor Günlükleri",
    logsEmptyTitle = "Henüz Motor Günlüğü Yok",
    logsEmptySubtitle = "Etkinliği kaydetmek için tüneli bağlayın.",
    logsClipboardLabel = "vdpi motor günlükleri",
    logsCopyFull = "Tüm günlükleri kopyala",
    logsCopyUnavailable = "Tüm günlükler kullanılamıyor.",

    reportHeader = "vdpi Android Tanılama Raporu",
    reportAppVersionLabel = "Uygulama Sürümü",
    reportEngineLabel = "Motor",
    reportTunnelStateLabel = "Tünel Durumu",
    reportActiveStageLabel = "Etkin Aşama",
    reportDesyncModeLabel = "Desync Modu",
    reportChunkParam = "parça",
    reportIpv4OnlyLabel = "Yalnızca IPv4",
    reportStateEnabled = "etkin",
    reportStateDisabled = "devre dışı",
    reportYes = "evet",
    reportNo = "hayır",
    reportBypassDomainsLabel = "İstisna Alan Adları",
    reportProbesLabel = "Tanılama Testleri",
    reportProbesNotRun = "henüz çalıştırılmadı",
    reportBadgePass = "BAŞARILI",
    reportBadgeFail = "BAŞARISIZ",

    appsTitle = "Uygulamalar",
    splitModeBypassSelected = "Seçilileri Atla",
    splitModeOnlySelected = "Sadece Seçililer",
    appsBypassSelectedFooter = "Seçili uygulamalar DPI aşımı olmadan doğrudan bağlanır.",
    appsOnlySelectedFooter = "Yalnızca seçili uygulamalar vdpi üzerinden yönlendirilir.",
    cdResetSelectedApps = "Seçili uygulamaları sıfırla",
    filterAll = "Tümü",
    filterSelected = "Seçili",
    filterSystem = "Sistem",
    badgeSystem = "Sistem",
    appsLoading = "Yüklü uygulamalar yükleniyor",
    appsEmptySelectedTitle = "Seçili Uygulama Yok",
    appsEmptySearchTitle = "Eşleşen Uygulama Yok",
    appsEmptyAllTitle = "Uygulama Bulunamadı",
    appsEmptySelectedSubtitle = "Eklemek için Tümü sekmesine geçip bir uygulamayı seçin.",
    appsEmptySearchSubtitle = "Başka bir uygulama adı veya paket adı deneyin.",
    appsEmptyAllSubtitle = "Sistem paketlerini görmek için Sistem filtresini açın.",
    appsSearchPlaceholder = "Uygulama ara",
    cdClearSearch = "Aramayı temizle",

    settingsTitle = "Ayarlar",
    sectionDesyncEngine = "Desync Motoru",
    desyncComboLabel = "Kombo",
    desyncComboSummary = "4 kayıtlı TLS bölme + 11 aşamalı otomatik onarım",
    desyncTlsRecordLabel = "TLS Kaydı",
    desyncTlsRecordSummary = "ClientHello paketini iki RFC TLS kaydına böler",
    desyncFragmentLabel = "Parçalama",
    desyncFragmentSummary = "Tek dış TLS kaydını SNI sınırlarından dilimler",
    desyncSplitLabel = "Bölme",
    desyncSplitSummary = "İlk pakette bayt düzeyinde TCP bölme uygular",
    labelChunkSize = "Parça Boyutu",
    cdDecreaseChunkSize = "Parça boyutunu azalt",
    cdIncreaseChunkSize = "Parça boyutunu artır",
    footerDesyncEngine = "DPI denetimini aşmak için ilk TLS ClientHello paketlerini böler. Parça boyutu ilk dilim uzunluğunu belirler (1-64 bayt).",

    sectionDnsPrivacy = "DNS ve Gizlilik",
    placeholderCustomDns = "Özel DNS (IP veya https://...)",
    errorInvalidDns = "Geçerli bir IPv4, IPv6 veya https:// DoH adresi girin",
    labelDoh = "HTTPS Üzerinden DNS",
    subtitleDohRequired = "HTTPS DoH adresi için zorunlu",
    subtitleDohDefault = "DNS sorgularını otomatik yedeklemeyle şifreler",
    labelBlockQuic = "QUIC Engelle",
    subtitleBlockQuic = "Uygulamaların TCP TLS'e geçmesi için UDP/443 trafiğini keser",
    labelIpv4Only = "Yalnızca IPv4",
    subtitleIpv4Only = "AAAA sorgularını ve IPv6 tünel rotalarını atlar",
    footerDnsPrivacy = "QUIC engelleme, HTTP/3 trafiğini DPI desync uygulanan TCP'ye yönlendirir.",

    sectionBypassDomains = "İstisna Alan Adları",
    placeholderAddDomain = "Alan adı ekle (örn. example.com)",
    errorInvalidDomain = "Geçerli bir alan adı girin (örn. example.com veya *.example.com)",
    footerBypassDomains = "Eşleşen alan adları ve alt alan adları DPI desync olmadan doğrudan bağlanır. Yerel ağlar otomatik olarak hariç tutulur.",

    sectionAppearance = "Görünüm",
    themeSystem = "Sistem",
    themeDark = "Koyu",
    themeLight = "Açık",

    sectionLanguage = "Dil",
    languageSystem = "Sistem",
    languageEnglish = "English",
    languageTurkish = "Türkçe",

    sectionSystem = "Sistem",
    labelClearCache = "Motor Önbelleğini Temizle",
    subtitleClearCache = "Öğrenilen TLS aşamalarını ve DNS kayıtlarını sıfırlar",
    labelSystemVpn = "Sistem VPN Ayarları",
    subtitleSystemVpn = "Android ayarlarında Her Zaman Açık VPN'i yapılandırın",

    sectionBackupRestore = "Yedekle ve Geri Yükle",
    labelExportSettings = "Ayarları Dışa Aktar",
    subtitleExportSettings = "Yapılandırmayı JSON olarak kaydet",
    labelImportSettings = "Ayarları İçe Aktar",
    subtitleImportSettings = "Yapılandırmayı JSON dosyasından geri yükle",
    footerBackupRestore = "Desync, DNS, istisna alan adları, bölünmüş tünel, tema ve dil tercihlerini dışa aktarır.",

    sectionUpdates = "Güncellemeler",
    updateAvailable = "Güncelleme mevcut",
    updateAvailableTitle = "Güncelleme Mevcut",
    subtitleOpenRelease = "Sürümü GitHub'da aç",
    labelCheckForUpdates = "Güncellemeleri Denetle",
    updateUpToDate = "Güncel",
    updateCheckFailed = "Güncellemeler denetlenemedi",
    cdDismissUpdate = "Güncelleme bildirimini kapat",
    updateDownload = UpdateDownloadStrings(
        actionCancel = "İptal",
        actionRetry = "Tekrar Dene",
        actionInstall = "Yükle",
        actionAllowInstall = "İzin ver",
        actionOpenReleases = "Sürümleri Aç",
        subtitleDownloadVerifyApk = "APK dosyasını indir ve doğrula",
        subtitleOpenReleasesManual = "GitHub üzerinden manuel indir",
        updateDownloading = "İndiriliyor...",
        updateVerifying = "Doğrulanıyor...",
        updateReadyTitle = "Güncelleme hazır",
        updatePermissionTitle = "Yükleme izni gerekli",
        updatePermissionSubtitle = "vdpi uygulamasının güncelleme yüklemesine izin verin",
        updateFailedTitle = "Güncelleme başarısız",
        updateInstallLaunchFailed = "Android paket yükleyici açılamadı",
        updateErrorMissingAssets = "Uygulama içi güncelleme dosyaları bulunamadı",
        updateErrorUntrustedUrl = "Güvenilmeyen indirme adresi engellendi",
        updateErrorNetwork = "İndirme kesildi - bağlantıyı kontrol edin",
        updateErrorChecksumMissing = "Bu APK için SHA-256 doğrulama kodu eksik",
        updateErrorChecksumMismatch = "SHA-256 doğrulaması başarısız",
        updateErrorFileTooLarge = "Güncelleme dosyası boyut sınırını aşıyor",
        updateErrorStorage = "Güncelleme dosyası kaydedilemedi",
    ),
    autoProbe = AutoProbeStrings(
        stageMicroPacedSni = "Mikro SNI",
        stageRecordFloodOob = "Kayıt Akışı + OOB",
        stageTlsHeaderSplit = "TLS Başlık Bölme",
        stageHybridMax = "Hibrit Maks",
        sectionTitle = "5sn İSS Otomatik Tarama",
        actionRun = "5sn Otomatik Tarama",
        actionRerun = "Taramayı Tekrarla",
        runningMessage = "İSS ağınız için 1-11 arası aşamalar taranıyor (~5sn)...",
        idleMessage = "Mevcut ağınız için en hızlı çalışan desync aşamasını (1-11) algılar ve önbelleğe kaydeder.",
        emptyMessage = "Sunucu sonucu alınamadı. Yeniden denemek için Taramayı Tekrarla'ya dokunun.",
        footerHint = "Örnek sunucularda 5 saniyelik yerel çok aşamalı tarama yapar ve kazanan aşamayı önbelleğe kaydeder.",
        winningStageLabel = "Kazanan Aşama",
        directBlockedTag = "Doğrudan erişim DPI engelli",
        stageUnresolved = "Aşama yok",
        reportSectionHeader = "5sn İSS Otomatik Tarama",
        reportWinningStageLabel = "Kazanan Aşama",
        reportNoStage = "yok",
    ),

    sectionAbout = "Hakkında",
    labelGitHubRepo = "GitHub Deposu",

    feedbackVpnPermissionDenied = "VPN izni reddedildi",
    feedbackVpnPermissionRequired = "VPN izni gerekli",
    feedbackExportSerializeFailed = "Ayarlar serileştirilemedi",
    feedbackSettingsExported = "Ayarlar dışa aktarıldı",
    feedbackSettingsExportFailed = "Ayarlar dışa aktarılamadı",
    feedbackImportFileTooLarge = "Ayar dosyası çok büyük (en fazla 256 KB)",
    feedbackImportReadFailed = "Ayar dosyası okunamadı",
    feedbackImportFileEmpty = "Ayar dosyası boş",
    feedbackFilePickerUnavailable = "Dosya seçici kullanılamıyor",
    feedbackSystemVpnUnavailable = "Bu cihazda sistem VPN ayarları kullanılamıyor",
    feedbackCacheCleared = "Uyarlamalı önbellek temizlendi",
    feedbackCacheClearFailed = "Uyarlamalı önbellek temizlenemedi",
    importEmpty = "Ayar JSON dosyası boş",
    importTooLarge = "Ayar JSON dosyası en büyük boyutu aşıyor",
    importInvalidJson = "Geçersiz ayar JSON dosyası",
    importUnrecognizedFormat = "Tanınmayan ayar yedeği biçimi",
    importInvalidSchema = "Geçersiz yedek şema sürümü",
    importUnsupportedSchemaPrefix = "Desteklenmeyen yedek şema sürümü",
    importInvalidDesyncModePrefix = "Desteklenmeyen desync modu",
    importInvalidDnsPrefix = "Geçersiz DNS adresi",
    importInvalidSplitModePrefix = "Desteklenmeyen bölünmüş tünel modu",
    importInvalidThemePrefix = "Desteklenmeyen tema tercihi",
    importInvalidLanguagePrefix = "Desteklenmeyen dil tercihi",
    importSuccess = "Ayarlar içe aktarıldı",
    importSuccessReconnect = "Ayarlar içe aktarıldı \u00B7 uygulamak için yeniden bağlanın",

    notificationChannelName = "Tünel Durumu",
    notificationChannelDesc = "vdpi bağlıyken tünel durumunu gösterir",
    notificationActionDisconnect = "Bağlantıyı Kes",
    notificationActionReconnect = "Yeniden Bağlan",
    notificationTitleConnected = "vdpi Bağlı",
    notificationTitleConnecting = "vdpi Bağlanıyor",
    notificationSubtitleConnecting = "Yerel tünel başlatılıyor",
    notificationPermissionHint = "Bağlıyken vdpi durumunu görmek için bildirimlere izin verin",
    notificationSettingsAction = "Ayarlar",
    errorBackgroundStartBlocked = "Arka plan başlatma sistem tarafından engellendi",
    errorNativeEngineLoadFailed = "Yerel motor yüklenemedi",
    errorVpnInterfaceFailed = "VPN izni iptal edildi veya arayüz oluşturulamadı",
    errorEngineStartFailed = "Motor başlatılamadı",
    errorEngineExitedImmediately = "Motor başlatıldıktan hemen sonra kapandı",
    errorVpnBackgroundStart = "VPN servisi arka planda başlatılamadı",
    errorVpnReconnect = "VPN servisi yeniden bağlanamadı",
    tileStarting = "Başlatılıyor",
    tileOff = "Kapalı",
    widgetStatusConnected = "Korunuyor",
    widgetStatusConnecting = "Bağlanıyor...",
    widgetStatusOff = "Kapalı",
    widgetStatusError = "Dikkat gerekiyor",
    widgetActionConnect = "Bağlan",
    widgetActionDisconnect = "Kes",
)

val LocalVdpiStrings = staticCompositionLocalOf { EnglishStrings }
