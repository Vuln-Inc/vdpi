package com.vulninc.vdpi.engine

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.vulninc.vdpi.BuildConfig
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull

@Serializable
enum class DesyncMode(val wireName: String, val label: String, val summary: String) {
    @SerialName("combo")
    COMBO("combo", "Combo", "4-record TLS split + adaptive 7-stage auto-heal"),

    @SerialName("tls-record")
    TLS_RECORD("tls-record", "TLS Record", "Split ClientHello across two RFC TLS records"),

    @SerialName("fragment")
    FRAGMENT("fragment", "Fragment", "Single outer TLS record sliced at SNI boundaries"),

    @SerialName("split")
    SPLIT("split", "Split", "Initial chunk-byte TCP split on first flight"),
}

@Serializable
data class NativeEngineConfig(
    val mode: DesyncMode = DesyncMode.COMBO,
    @SerialName("chunk_size") val chunkSize: Int = 10,
    @SerialName("dns_addr") val dnsAddr: String = "1.1.1.1",
    @SerialName("enable_doh") val enableDoh: Boolean = true,
    @SerialName("ipv4_only") val ipv4Only: Boolean = false,
    @SerialName("block_quic") val blockQuic: Boolean = true,
    @SerialName("udp_desync_preburst") val udpDesyncPreburst: Boolean = true,
    @SerialName("timeout_ms") val timeoutMs: Long = 8000L,
    val mtu: Int = 1400,
    @SerialName("bypass_domains") val bypassDomains: List<String> = emptyList(),
    @SerialName("cache_path") val cachePath: String? = null,
)

typealias TunnelConfig = NativeEngineConfig

@Serializable
data class EngineEvent(
    val seq: Long = 0L,
    @SerialName("ts_ms") val tsMs: Long = 0L,
    val level: String = "info",
    val tag: String = "tun",
    val message: String = "",
)

@Serializable
data class TelemetrySnapshot(
    val running: Boolean = false,
    @SerialName("uptime_secs") val uptimeSecs: Long = 0L,
    @SerialName("active_connections") val activeConnections: Int = 0,
    @SerialName("total_connections") val totalConnections: Long = 0L,
    @SerialName("bytes_tx") val bytesTx: Long = 0L,
    @SerialName("bytes_rx") val bytesRx: Long = 0L,
    @SerialName("tls_handshakes") val tlsHandshakes: Long = 0L,
    @SerialName("auto_heal_escalations") val autoHealEscalations: Long = 0L,
    @SerialName("dns_queries") val dnsQueries: Long = 0L,
    @SerialName("quic_blocked") val quicBlocked: Long = 0L,
    @SerialName("udp_flows_active") val udpFlowsActive: Long = 0L,
    @SerialName("dropped_packets") val droppedPackets: Long = 0L,
    @SerialName("learned_hosts") val learnedHosts: Int = 0,
    @SerialName("stage_number") val stageNumber: Int = 1,
    @SerialName("stage_label") val stageLabel: String = "ComboMultiRecord",
    @SerialName("dns_addr") val dnsAddr: String = "1.1.1.1",
    @SerialName("doh_enabled") val dohEnabled: Boolean = true,
    val events: List<EngineEvent> = emptyList(),
)

@Serializable
data class DoctorCheck(
    val name: String = "",
    val target: String = "",
    val passed: Boolean = false,
    @SerialName("latency_ms") val latencyMs: Long = 0L,
    val detail: String = "",
)

@Serializable
data class DoctorReport(
    val ok: Boolean = false,
    val checks: List<DoctorCheck> = emptyList(),
)

@Serializable
data class AutoProbeHostResult(
    val host: String = "",
    val reachable: Boolean = false,
    @SerialName("winning_stage") val winningStage: Int? = null,
    @SerialName("stage_label") val stageLabel: String? = null,
    @SerialName("latency_ms") val latencyMs: Long = 0L,
    @SerialName("direct_blocked") val directBlocked: Boolean = false,
    val detail: String = "",
)

@Serializable
data class AutoProbeReport(
    val ok: Boolean = false,
    val hosts: List<AutoProbeHostResult> = emptyList(),
    @SerialName("recommended_mode") val recommendedMode: String = "tun",
    @SerialName("elapsed_ms") val elapsedMs: Long = 0L,
    @SerialName("winning_stage") val winningStage: Int? = null,
    @SerialName("stage_label") val stageLabel: String? = null,
    val detail: String = "",
)

object NativeEngine {
    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    @Volatile
    private var loaded = false

    private fun ensureLoaded() {
        if (!loaded) {
            synchronized(this) {
                if (!loaded) {
                    System.loadLibrary("vdpi_android")
                    loaded = true
                }
            }
        }
    }

    @JvmStatic
    private external fun nativeStart(tunFd: Int, configJson: String): String?

    @JvmStatic
    private external fun nativeStartWithProtector(
        tunFd: Int,
        configJson: String,
        vpnService: VpnService?,
    ): String?

    @JvmStatic
    private external fun nativeStop()

    @JvmStatic
    private external fun nativeSnapshotJson(): String

    @JvmStatic
    private external fun nativeConsoleText(): String

    @JvmStatic
    private external fun nativeRunDoctor(configJson: String): String

    @JvmStatic
    private external fun nativeAutoProbe(configJson: String): String

    @JvmStatic
    private external fun nativeClearCache()

    @JvmStatic
    private external fun nativeNotifyRouteChange()

    @JvmStatic
    private external fun nativeVersion(): String

    fun encodeConfig(config: NativeEngineConfig): String =
        json.encodeToString(NativeEngineConfig.serializer(), config)

    fun decodeSnapshot(raw: String): TelemetrySnapshot =
        runCatching { json.decodeFromString(TelemetrySnapshot.serializer(), raw) }
            .getOrDefault(TelemetrySnapshot())

    fun decodeDoctorReport(raw: String): DoctorReport =
        runCatching { json.decodeFromString(DoctorReport.serializer(), raw) }
            .getOrDefault(DoctorReport())

    private fun JsonObject.firstString(vararg keys: String): String? =
        keys.firstNotNullOfOrNull { key ->
            (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotBlank() }
        }

    private fun JsonObject.firstInt(vararg keys: String): Int? =
        keys.firstNotNullOfOrNull { key ->
            (this[key] as? JsonPrimitive)?.intOrNull
        }

    private fun JsonObject.firstLong(vararg keys: String): Long? =
        keys.firstNotNullOfOrNull { key ->
            (this[key] as? JsonPrimitive)?.longOrNull
        }

    private fun JsonObject.firstBoolean(vararg keys: String): Boolean? =
        keys.firstNotNullOfOrNull { key ->
            (this[key] as? JsonPrimitive)?.booleanOrNull
        }

    fun decodeAutoProbeReport(raw: String): AutoProbeReport {
        if (raw.isBlank()) return AutoProbeReport()
        return runCatching {
            val root = json.parseToJsonElement(raw) as? JsonObject ?: return@runCatching AutoProbeReport()
            val arrayElem = listOf("hosts", "results", "targets", "probes", "checks")
                .firstNotNullOfOrNull { key -> root[key] as? JsonArray }
            val parsedHosts = arrayElem?.mapNotNull { item ->
                val obj = item as? JsonObject ?: return@mapNotNull null
                val stageNum = obj.firstInt("winning_stage", "stage_number", "stage")
                    ?.takeIf { it in 1..11 }
                val hostStr = obj.firstString("host", "domain", "target", "name").orEmpty()
                val stageLabel = obj.firstString(
                    "stage_label",
                    "winning_stage_label",
                    "strategy_label",
                    "strategy",
                )
                val reachable = obj.firstBoolean("reachable", "passed", "ok", "succeeded")
                    ?: (stageNum != null)
                val directBlocked = obj.firstBoolean("direct_blocked") ?: false
                val latencyMs = obj.firstLong("latency_ms", "elapsed_ms", "duration_ms")
                    ?.coerceAtLeast(0L) ?: 0L
                val detail = obj.firstString("detail", "error", "message").orEmpty()
                AutoProbeHostResult(
                    host = hostStr,
                    reachable = reachable,
                    winningStage = stageNum,
                    stageLabel = stageLabel,
                    latencyMs = latencyMs,
                    directBlocked = directBlocked,
                    detail = detail,
                )
            }.orEmpty()

            val winningStage = root.firstInt(
                "winning_stage",
                "recommended_stage",
                "stage_number",
                "preferred_stage",
            )?.takeIf { it in 1..11 }
                ?: parsedHosts.firstOrNull { it.reachable && it.winningStage != null }?.winningStage

            val stageLabel = root.firstString(
                "stage_label",
                "winning_stage_label",
                "recommended_stage_label",
                "recommended_label",
                "preferred_stage_label",
                "strategy_label",
            ) ?: parsedHosts.firstOrNull {
                it.winningStage != null && it.winningStage == winningStage && !it.stageLabel.isNullOrBlank()
            }?.stageLabel

            val recommendedMode = root.firstString("recommended_mode") ?: "tun"
            val elapsedMs = root.firstLong("elapsed_ms", "duration_ms", "total_ms")
                ?.coerceAtLeast(0L)
                ?: parsedHosts.maxOfOrNull { it.latencyMs }
                ?: 0L

            val ok = root.firstBoolean("ok", "passed")
                ?: (winningStage != null || parsedHosts.any { it.reachable })
            val detail = root.firstString("detail", "error", "summary", "message").orEmpty()

            AutoProbeReport(
                ok = ok,
                hosts = parsedHosts,
                recommendedMode = recommendedMode,
                elapsedMs = elapsedMs,
                winningStage = winningStage,
                stageLabel = stageLabel,
                detail = detail,
            )
        }.getOrDefault(AutoProbeReport())
    }

    private fun closeUnownedFd(tunFd: Int) {
        if (tunFd > 2) {
            runCatching { ParcelFileDescriptor.adoptFd(tunFd).close() }
        }
    }

    fun prepareStart(config: NativeEngineConfig): Result<String> {
        return runCatching {
            ensureLoaded()
            encodeConfig(config)
        }
    }

    fun startWithEncoded(
        tunFd: Int,
        encodedConfig: String,
        vpnService: VpnService? = null,
    ): Result<Unit> {
        val err = try {
            ensureLoaded()
            if (vpnService != null) {
                nativeStartWithProtector(tunFd, encodedConfig, vpnService)
            } else {
                nativeStart(tunFd, encodedConfig)
            }
        } catch (t: Throwable) {
            // Native never took ownership of tunFd if library load or JNI symbol binding threw.
            closeUnownedFd(tunFd)
            return Result.failure(t)
        }
        return when {
            err == null -> Result.failure(IllegalStateException("Native engine failed to allocate status message"))
            err.isNotEmpty() -> Result.failure(IllegalStateException(err))
            else -> Result.success(Unit)
        }
    }

    fun start(
        tunFd: Int,
        config: NativeEngineConfig,
        vpnService: VpnService? = null,
    ): Result<Unit> {
        val err = try {
            ensureLoaded()
            val encoded = encodeConfig(config)
            if (vpnService != null) {
                nativeStartWithProtector(tunFd, encoded, vpnService)
            } else {
                nativeStart(tunFd, encoded)
            }
        } catch (t: Throwable) {
            // Native never took ownership of tunFd if load, encoding, or JNI symbol binding threw.
            closeUnownedFd(tunFd)
            return Result.failure(t)
        }
        return when {
            err == null -> Result.failure(IllegalStateException("Native engine failed to allocate status message"))
            err.isNotEmpty() -> Result.failure(IllegalStateException(err))
            else -> Result.success(Unit)
        }
    }

    fun stop() {
        if (!loaded) return
        runCatching { nativeStop() }
    }

    fun consoleText(): String = if (loaded) nativeConsoleText() else ""

    fun snapshot(): TelemetrySnapshot {
        if (!loaded) return TelemetrySnapshot()
        return runCatching { decodeSnapshot(nativeSnapshotJson()) }
            .getOrDefault(TelemetrySnapshot())
    }

    fun runDoctor(config: NativeEngineConfig): DoctorReport {
        return runCatching {
            ensureLoaded()
            decodeDoctorReport(nativeRunDoctor(encodeConfig(config)))
        }.getOrElse { err ->
            DoctorReport(
                ok = false,
                checks = listOf(
                    DoctorCheck(
                        name = "Native Library",
                        target = "libvdpi_android.so",
                        passed = false,
                        latencyMs = 0L,
                        detail = err.message ?: "failed to load native engine",
                    )
                )
            )
        }
    }

    fun runAutoProbe(config: NativeEngineConfig): AutoProbeReport {
        return runCatching {
            ensureLoaded()
            decodeAutoProbeReport(nativeAutoProbe(encodeConfig(config)))
        }.getOrElse { err ->
            AutoProbeReport(
                ok = false,
                hosts = listOf(
                    AutoProbeHostResult(
                        host = "libvdpi_android.so",
                        reachable = false,
                        winningStage = null,
                        stageLabel = null,
                        latencyMs = 0L,
                        directBlocked = false,
                        detail = err.message ?: "failed to load native engine",
                    )
                ),
                detail = err.message ?: "failed to load native engine",
            )
        }
    }

    fun clearCache(): Boolean {
        if (!loaded) return true
        return runCatching {
            nativeClearCache()
            true
        }.getOrDefault(false)
    }

    fun notifyRouteChange() {
        if (!loaded) return
        runCatching { nativeNotifyRouteChange() }
    }

    fun version(): String {
        return runCatching {
            ensureLoaded()
            nativeVersion()
        }.getOrDefault(BuildConfig.VERSION_NAME)
    }
}
