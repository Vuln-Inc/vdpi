package com.vulninc.vdpi.data

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Locale
import kotlin.coroutines.coroutineContext

@Serializable
data class ReleaseUpdateInfo(
    val latestVersion: String,
    val releaseUrl: String,
    val apkDownloadUrl: String?,
    val releaseNotes: String,
    val sha256SumsUrl: String? = null,
    val apkAssetName: String? = null,
)

enum class UpdateDownloadFailureReason {
    MISSING_ASSETS,
    UNTRUSTED_URL,
    NETWORK_ERROR,
    CHECKSUM_MISSING,
    CHECKSUM_MISMATCH,
    FILE_TOO_LARGE,
    STORAGE_ERROR,
}

class UpdateDownloadException(
    val reason: UpdateDownloadFailureReason,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

internal enum class RedirectTargetPolicy {
    GITHUB_API,
    GITHUB_DOWNLOAD,
}

@Serializable
private data class GitHubReleaseAsset(
    val name: String = "",
    @SerialName("browser_download_url") val browserDownloadUrl: String = "",
)

@Serializable
private data class GitHubLatestRelease(
    @SerialName("tag_name") val tagName: String = "",
    @SerialName("html_url") val htmlUrl: String = "",
    val body: String? = null,
    val draft: Boolean = false,
    val prerelease: Boolean = false,
    val assets: List<GitHubReleaseAsset> = emptyList(),
)

object UpdateChecker {
    private const val LATEST_RELEASE_API_URL =
        "https://api.github.com/repos/Vuln-Inc/vdpi/releases/latest"
    private const val FALLBACK_RELEASE_PAGE_URL =
        "https://github.com/Vuln-Inc/vdpi/releases/latest"
    private const val GITHUB_API_HOST = "api.github.com"
    private const val GITHUB_RELEASE_DOWNLOAD_PATH_PREFIX = "/Vuln-Inc/vdpi/releases/download/"
    private const val PREFERRED_APK_ASSET_NAME = "vdpi-android-universal.apk"
    private const val SHA256SUMS_ASSET_NAME = "SHA256SUMS.txt"
    private const val UPDATES_CACHE_SUBDIR = "updates"

    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 8_000
    private const val DOWNLOAD_CONNECT_TIMEOUT_MS = 10_000
    private const val DOWNLOAD_READ_TIMEOUT_MS = 30_000

    private const val MAX_RESPONSE_BYTES = 512 * 1024
    internal const val MAX_SUMS_BYTES = 256 * 1024
    internal const val MAX_APK_BYTES = 128L * 1024L * 1024L
    internal const val MAX_REDIRECT_HOPS = 5

    private const val APK_STREAM_BUFFER_BYTES = 32 * 1024
    private const val PROGRESS_EMIT_BYTES_INTERVAL = 64L * 1024L
    private const val PROGRESS_EMIT_TIME_INTERVAL_MS = 100L

    private val ALLOWED_GITHUB_DOWNLOAD_HOSTS = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "codeload.github.com",
    )

    private val REDIRECT_STATUS_CODES = setOf(301, 302, 303, 307, 308)
    private val STABLE_SEMVER_REGEX = Regex("^[vV]?(\\d+)\\.(\\d+)\\.(\\d+)$")
    private val SAFE_VERSION_FILE_REGEX = Regex("^[0-9A-Za-z._-]+$")
    private val HEX_CHARS = "0123456789abcdef".toCharArray()

    private val json = Json {
        ignoreUnknownKeys = true
    }

    private data class SemVer(
        val major: Long,
        val minor: Long,
        val patch: Long,
    ) : Comparable<SemVer> {
        override fun compareTo(other: SemVer): Int {
            if (major != other.major) return major.compareTo(other.major)
            if (minor != other.minor) return minor.compareTo(other.minor)
            return patch.compareTo(other.patch)
        }
    }

    private fun parseStableSemVer(raw: String, allowDebugSuffix: Boolean): SemVer? {
        var normalized = raw.trim()
        if (allowDebugSuffix && normalized.endsWith("-debug", ignoreCase = true)) {
            normalized = normalized.dropLast("-debug".length)
        }
        val match = STABLE_SEMVER_REGEX.matchEntire(normalized) ?: return null
        val major = match.groupValues[1].toLongOrNull() ?: return null
        val minor = match.groupValues[2].toLongOrNull() ?: return null
        val patch = match.groupValues[3].toLongOrNull() ?: return null
        return SemVer(major, minor, patch)
    }

    internal fun normalizeVersionTag(raw: String): String =
        raw.trim().removePrefix("v").removePrefix("V")

    fun isNewerVersion(latest: String, current: String): Boolean {
        val latestVer = parseStableSemVer(latest, allowDebugSuffix = false) ?: return false
        val currentVer = parseStableSemVer(current, allowDebugSuffix = true) ?: return false
        return latestVer > currentVer
    }

    internal fun validateGitHubApiUrl(rawUrl: String): Result<URI> =
        validateUrlWithPolicy(rawUrl, RedirectTargetPolicy.GITHUB_API)

    internal fun validateGitHubDownloadUrl(rawUrl: String): Result<URI> =
        validateUrlWithPolicy(rawUrl, RedirectTargetPolicy.GITHUB_DOWNLOAD)

    internal fun validateUrlWithPolicy(
        rawUrl: String,
        policy: RedirectTargetPolicy,
    ): Result<URI> {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "Download URL is empty",
                ),
            )
        }
        if (trimmed.any { it.isWhitespace() || it.code < 0x20 }) {
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "URL contains invalid whitespace or control characters",
                ),
            )
        }
        val uri = runCatching { URI(trimmed) }.getOrElse { err ->
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "Malformed URL",
                    err,
                ),
            )
        }
        if (uri.isOpaque) {
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "Opaque URL is not allowed",
                ),
            )
        }
        if (!"https".equals(uri.scheme, ignoreCase = true)) {
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "Non-HTTPS URL is not allowed",
                ),
            )
        }
        if (uri.rawUserInfo != null) {
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "URL with embedded credentials is not allowed",
                ),
            )
        }
        if (uri.port != -1 && uri.port != 443) {
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "Non-standard HTTPS port is not allowed",
                ),
            )
        }
        val host = uri.host?.takeIf { it.isNotBlank() }?.lowercase(Locale.ROOT)
            ?: return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "URL is missing a host",
                ),
            )

        when (policy) {
            RedirectTargetPolicy.GITHUB_API -> {
                if (host != GITHUB_API_HOST) {
                    return Result.failure(
                        UpdateDownloadException(
                            UpdateDownloadFailureReason.UNTRUSTED_URL,
                            "Untrusted API host: $host",
                        ),
                    )
                }
            }
            RedirectTargetPolicy.GITHUB_DOWNLOAD -> {
                if (host !in ALLOWED_GITHUB_DOWNLOAD_HOSTS) {
                    return Result.failure(
                        UpdateDownloadException(
                            UpdateDownloadFailureReason.UNTRUSTED_URL,
                            "Untrusted download host: $host",
                        ),
                    )
                }
                if (host == "github.com") {
                    val rawPath = uri.rawPath.orEmpty()
                    val decodedPath = uri.path.orEmpty()
                    val lowerRawPath = rawPath.lowercase(Locale.ROOT)
                    val invalidPath = !rawPath.startsWith(GITHUB_RELEASE_DOWNLOAD_PATH_PREFIX) ||
                        rawPath.length <= GITHUB_RELEASE_DOWNLOAD_PATH_PREFIX.length ||
                        rawPath.contains("..") ||
                        decodedPath.contains("..") ||
                        lowerRawPath.contains("%2e") ||
                        lowerRawPath.contains("%2f") ||
                        lowerRawPath.contains("%5c") ||
                        rawPath.contains('\\') ||
                        decodedPath.contains('\\')
                    if (invalidPath) {
                        return Result.failure(
                            UpdateDownloadException(
                                UpdateDownloadFailureReason.UNTRUSTED_URL,
                                "Untrusted github.com download path",
                            ),
                        )
                    }
                }
            }
        }
        return Result.success(uri)
    }

    internal fun resolveAndValidateRedirect(
        currentUri: URI,
        locationHeader: String?,
        policy: RedirectTargetPolicy,
        nextHopNumber: Int,
    ): Result<URI> {
        if (nextHopNumber > MAX_REDIRECT_HOPS) {
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.NETWORK_ERROR,
                    "Exceeded maximum redirect hops ($MAX_REDIRECT_HOPS)",
                ),
            )
        }
        val location = locationHeader?.trim().orEmpty()
        if (location.isEmpty()) {
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.NETWORK_ERROR,
                    "Redirect response missing Location header",
                ),
            )
        }
        val resolved = runCatching { currentUri.resolve(location) }.getOrElse { err ->
            return Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.UNTRUSTED_URL,
                    "Malformed redirect Location header",
                    err,
                ),
            )
        }
        return validateUrlWithPolicy(resolved.toASCIIString(), policy)
    }

    internal fun parseSha256SumForAsset(sumsText: String, assetName: String): String? {
        val expectedBasename = assetName
            .substringAfterLast('/')
            .substringAfterLast('\\')
        if (
            expectedBasename.isEmpty() ||
            expectedBasename == "." ||
            expectedBasename == ".." ||
            expectedBasename.any { it == '\u0000' || it == '\r' || it == '\n' || it == ':' }
        ) {
            return null
        }

        val cleanedText = sumsText.removePrefix("\uFEFF")
        var matchedHash: String? = null

        for (rawLine in cleanedText.lineSequence()) {
            val line = rawLine.trim { it == ' ' || it == '\t' || it == '\r' }
            if (line.isEmpty() || line.startsWith("#")) continue

            val splitIdx = line.indexOfFirst { it == ' ' || it == '\t' }
            if (splitIdx <= 0) continue

            val hash = line.substring(0, splitIdx)
            if (hash.length != 64 || !hash.all { isAsciiHexDigit(it) }) continue

            val filenamePart = line.substring(splitIdx).trimStart { it == ' ' || it == '\t' }
            val filenameClean = filenamePart.removePrefix("*")
            if (
                filenameClean.isEmpty() ||
                filenameClean.any { it == '\u0000' || it == '\r' || it == ':' } ||
                filenameClean.startsWith("/") ||
                filenameClean.startsWith("\\") ||
                filenameClean.split('/', '\\').any { it == ".." }
            ) {
                continue
            }

            val entryBasename = filenameClean
                .substringAfterLast('/')
                .substringAfterLast('\\')

            if (entryBasename == expectedBasename) {
                val normalizedHash = hash.lowercase(Locale.ROOT)
                val existing = matchedHash
                if (existing != null && existing != normalizedHash) {
                    return null
                }
                matchedHash = normalizedHash
            }
        }

        return matchedHash
    }

    internal fun safeVersionFileComponent(version: String): String {
        val normalized = normalizeVersionTag(version)
        return if (
            normalized.isNotEmpty() &&
            normalized != "." &&
            normalized != ".." &&
            !normalized.contains("..") &&
            SAFE_VERSION_FILE_REGEX.matches(normalized)
        ) {
            normalized
        } else {
            "latest"
        }
    }

    internal fun computeFileSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(APK_STREAM_BUFFER_BYTES)
        FileInputStream(file).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) {
                    digest.update(buffer, 0, read)
                }
            }
        }
        return bytesToHexLower(digest.digest())
    }

    fun sweepUpdateCache(cacheDir: File, keepFileName: String? = null) {
        val updatesDir = File(cacheDir, UPDATES_CACHE_SUBDIR)
        if (!updatesDir.isDirectory) return
        val files = runCatching { updatesDir.listFiles() }.getOrNull() ?: return
        for (entry in files) {
            if (keepFileName != null && entry.name == keepFileName) continue
            runCatching {
                if (entry.isDirectory) {
                    entry.deleteRecursively()
                } else {
                    entry.delete()
                }
            }
        }
    }

    suspend fun checkLatestRelease(currentVersion: String): ReleaseUpdateInfo? =
        fetchLatestReleaseResult(currentVersion).getOrNull()

    internal suspend fun fetchLatestReleaseResult(
        currentVersion: String,
    ): Result<ReleaseUpdateInfo?> = withContext(Dispatchers.IO) {
        try {
            val userAgent = "vdpi-android/${normalizeVersionTag(currentVersion).ifEmpty { "0.0.0" }}"
            val extraHeaders = mapOf(
                "Accept" to "application/vnd.github+json",
                "X-GitHub-Api-Version" to "2022-11-28",
            )
            val bodyText = withValidatedConnection(
                initialUrl = LATEST_RELEASE_API_URL,
                policy = RedirectTargetPolicy.GITHUB_API,
                userAgent = userAgent,
                connectTimeoutMs = CONNECT_TIMEOUT_MS,
                readTimeoutMs = READ_TIMEOUT_MS,
                extraHeaders = extraHeaders,
            ) { connection ->
                val statusCode = connection.responseCode
                if (statusCode !in 200..299) {
                    runCatching { connection.errorStream?.close() }
                    error("GitHub API returned HTTP $statusCode")
                }
                readBoundedUtf8Text(connection, MAX_RESPONSE_BYTES, "Release payload exceeded size limit")
            }

            val release = json.decodeFromString(GitHubLatestRelease.serializer(), bodyText)
            if (release.draft || release.prerelease) {
                return@withContext Result.success(null)
            }
            if (!isNewerVersion(release.tagName, currentVersion)) {
                return@withContext Result.success(null)
            }

            val latestVersion = normalizeVersionTag(release.tagName)
            val releaseUrl = release.htmlUrl.trim()
                .takeIf { it.startsWith("https://", ignoreCase = true) }
                ?: FALLBACK_RELEASE_PAGE_URL

            val validApkAssets = release.assets.filter { asset ->
                val name = asset.name.trim()
                name.lowercase(Locale.ROOT).endsWith(".apk") &&
                    validateGitHubDownloadUrl(asset.browserDownloadUrl.trim()).isSuccess
            }
            val apkAsset = validApkAssets.firstOrNull {
                it.name.trim().equals(PREFERRED_APK_ASSET_NAME, ignoreCase = true)
            } ?: validApkAssets.firstOrNull()

            val sumsAsset = release.assets.firstOrNull { asset ->
                asset.name.trim().equals(SHA256SUMS_ASSET_NAME, ignoreCase = true) &&
                    validateGitHubDownloadUrl(asset.browserDownloadUrl.trim()).isSuccess
            }

            Result.success(
                ReleaseUpdateInfo(
                    latestVersion = latestVersion,
                    releaseUrl = releaseUrl,
                    apkDownloadUrl = apkAsset?.browserDownloadUrl?.trim(),
                    releaseNotes = release.body?.trim().orEmpty(),
                    sha256SumsUrl = sumsAsset?.browserDownloadUrl?.trim(),
                    apkAssetName = apkAsset?.name?.trim(),
                ),
            )
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            coroutineContext.ensureActive()
            Result.failure(t)
        }
    }

    suspend fun downloadAndVerifyApk(
        cacheDir: File,
        update: ReleaseUpdateInfo,
        currentVersion: String,
        onVerifying: () -> Unit = {},
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit = { _, _ -> },
    ): Result<File> = withContext(Dispatchers.IO) {
        val apkUrl = update.apkDownloadUrl?.trim().orEmpty()
        val sumsUrl = update.sha256SumsUrl?.trim().orEmpty()
        val apkAssetName = update.apkAssetName?.trim().orEmpty()
        if (apkUrl.isEmpty() || sumsUrl.isEmpty() || apkAssetName.isEmpty()) {
            return@withContext Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.MISSING_ASSETS,
                    "Release is missing APK or SHA256SUMS.txt asset",
                ),
            )
        }

        validateGitHubDownloadUrl(sumsUrl).onFailure {
            return@withContext Result.failure(it)
        }
        validateGitHubDownloadUrl(apkUrl).onFailure {
            return@withContext Result.failure(it)
        }

        val updatesDir = File(cacheDir, UPDATES_CACHE_SUBDIR)
        if (!updatesDir.isDirectory && !updatesDir.mkdirs()) {
            return@withContext Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.STORAGE_ERROR,
                    "Failed to create updates cache directory",
                ),
            )
        }

        val safeVersion = safeVersionFileComponent(update.latestVersion)
        val finalFile = File(updatesDir, "vdpi-$safeVersion.apk")
        val tmpFile = File(updatesDir, "vdpi-$safeVersion.apk.tmp")
        val userAgent = "vdpi-android/${normalizeVersionTag(currentVersion).ifEmpty { "0.0.0" }}"

        var keepTmp = false
        try {
            coroutineContext.ensureActive()

            val sumsText = withValidatedConnection(
                initialUrl = sumsUrl,
                policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
                userAgent = userAgent,
                connectTimeoutMs = DOWNLOAD_CONNECT_TIMEOUT_MS,
                readTimeoutMs = DOWNLOAD_READ_TIMEOUT_MS,
            ) { connection ->
                val statusCode = connection.responseCode
                if (statusCode !in 200..299) {
                    runCatching { connection.errorStream?.close() }
                    throw UpdateDownloadException(
                        UpdateDownloadFailureReason.NETWORK_ERROR,
                        "SHA256SUMS.txt download returned HTTP $statusCode",
                    )
                }
                readBoundedUtf8Text(
                    connection = connection,
                    maxBytes = MAX_SUMS_BYTES,
                    tooLargeMessage = "SHA256SUMS.txt exceeded 256 KiB limit",
                )
            }

            val expectedSha256 = parseSha256SumForAsset(sumsText, apkAssetName)
                ?: throw UpdateDownloadException(
                    UpdateDownloadFailureReason.CHECKSUM_MISSING,
                    "No valid SHA-256 entry found for $apkAssetName",
                )

            // Reuse already-cached APK only if its on-disk SHA-256 matches the fresh manifest.
            if (finalFile.isFile && finalFile.length() in 1L..MAX_APK_BYTES) {
                coroutineContext.ensureActive()
                onVerifying()
                val cachedSha256 = runCatching { computeFileSha256(finalFile) }.getOrNull()
                if (cachedSha256 != null && constantTimeEqualsAscii(cachedSha256, expectedSha256)) {
                    sweepUpdateCache(cacheDir, keepFileName = finalFile.name)
                    return@withContext Result.success(finalFile)
                }
                runCatching { finalFile.delete() }
            }

            runCatching { tmpFile.delete() }

            val actualSha256 = withValidatedConnection(
                initialUrl = apkUrl,
                policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
                userAgent = userAgent,
                connectTimeoutMs = DOWNLOAD_CONNECT_TIMEOUT_MS,
                readTimeoutMs = DOWNLOAD_READ_TIMEOUT_MS,
            ) { connection ->
                val statusCode = connection.responseCode
                if (statusCode !in 200..299) {
                    runCatching { connection.errorStream?.close() }
                    throw UpdateDownloadException(
                        UpdateDownloadFailureReason.NETWORK_ERROR,
                        "APK download returned HTTP $statusCode",
                    )
                }

                val declaredLength = connection.contentLengthLong
                if (declaredLength > MAX_APK_BYTES) {
                    throw UpdateDownloadException(
                        UpdateDownloadFailureReason.FILE_TOO_LARGE,
                        "APK exceeds 128 MiB limit",
                    )
                }

                val digest = MessageDigest.getInstance("SHA-256")
                var totalRead = 0L
                var lastEmitBytes = 0L
                var lastEmitTimeMs = System.currentTimeMillis()
                onProgress(0L, declaredLength)

                BufferedInputStream(connection.inputStream, APK_STREAM_BUFFER_BYTES).use { input ->
                    FileOutputStream(tmpFile).use { output ->
                        val buffer = ByteArray(APK_STREAM_BUFFER_BYTES)
                        while (true) {
                            coroutineContext.ensureActive()
                            val read = input.read(buffer)
                            if (read < 0) break
                            if (read > 0) {
                                totalRead += read
                                if (totalRead > MAX_APK_BYTES) {
                                    throw UpdateDownloadException(
                                        UpdateDownloadFailureReason.FILE_TOO_LARGE,
                                        "APK exceeded 128 MiB limit",
                                    )
                                }
                                output.write(buffer, 0, read)
                                digest.update(buffer, 0, read)

                                val nowMs = System.currentTimeMillis()
                                if (
                                    totalRead - lastEmitBytes >= PROGRESS_EMIT_BYTES_INTERVAL ||
                                    nowMs - lastEmitTimeMs >= PROGRESS_EMIT_TIME_INTERVAL_MS
                                ) {
                                    lastEmitBytes = totalRead
                                    lastEmitTimeMs = nowMs
                                    onProgress(totalRead, declaredLength)
                                }
                            }
                        }
                        output.flush()
                    }
                }

                if (totalRead <= 0L) {
                    throw UpdateDownloadException(
                        UpdateDownloadFailureReason.NETWORK_ERROR,
                        "Downloaded APK is empty",
                    )
                }
                if (declaredLength > 0L && totalRead != declaredLength) {
                    throw UpdateDownloadException(
                        UpdateDownloadFailureReason.NETWORK_ERROR,
                        "Downloaded APK was truncated ($totalRead of $declaredLength bytes)",
                    )
                }

                onProgress(totalRead, declaredLength)
                onVerifying()
                bytesToHexLower(digest.digest())
            }

            coroutineContext.ensureActive()
            if (!constantTimeEqualsAscii(actualSha256, expectedSha256)) {
                throw UpdateDownloadException(
                    UpdateDownloadFailureReason.CHECKSUM_MISMATCH,
                    "APK SHA-256 mismatch",
                )
            }

            moveAtomically(tmpFile, finalFile)
            keepTmp = true
            sweepUpdateCache(cacheDir, keepFileName = finalFile.name)
            Result.success(finalFile)
        } catch (e: CancellationException) {
            throw e
        } catch (e: UpdateDownloadException) {
            coroutineContext.ensureActive()
            Result.failure(e)
        } catch (e: IOException) {
            coroutineContext.ensureActive()
            Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.NETWORK_ERROR,
                    e.message ?: "Network error during update download",
                    e,
                ),
            )
        } catch (t: Throwable) {
            coroutineContext.ensureActive()
            Result.failure(
                UpdateDownloadException(
                    UpdateDownloadFailureReason.NETWORK_ERROR,
                    t.message ?: "Unexpected update download failure",
                    t,
                ),
            )
        } finally {
            if (!keepTmp) {
                runCatching { tmpFile.delete() }
            }
        }
    }

    private suspend fun <T> withValidatedConnection(
        initialUrl: String,
        policy: RedirectTargetPolicy,
        userAgent: String,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        extraHeaders: Map<String, String> = emptyMap(),
        block: suspend (HttpURLConnection) -> T,
    ): T {
        var currentUri = validateUrlWithPolicy(initialUrl, policy).getOrThrow()
        var redirectHops = 0

        while (true) {
            coroutineContext.ensureActive()
            val connection = (URL(currentUri.toASCIIString()).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("User-Agent", userAgent)
                for ((key, value) in extraHeaders) {
                    setRequestProperty(key, value)
                }
            }

            val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
                if (cause != null) {
                    runCatching { connection.disconnect() }
                }
            }

            try {
                coroutineContext.ensureActive()
                val statusCode = connection.responseCode
                if (statusCode in REDIRECT_STATUS_CODES) {
                    val location = connection.getHeaderField("Location")
                    runCatching { connection.inputStream?.close() }
                    runCatching { connection.errorStream?.close() }
                    redirectHops += 1
                    currentUri = resolveAndValidateRedirect(
                        currentUri = currentUri,
                        locationHeader = location,
                        policy = policy,
                        nextHopNumber = redirectHops,
                    ).getOrThrow()
                    continue
                }
                return block(connection)
            } finally {
                cancelHandle?.dispose()
                runCatching { connection.disconnect() }
            }
        }
    }

    private suspend fun readBoundedUtf8Text(
        connection: HttpURLConnection,
        maxBytes: Int,
        tooLargeMessage: String,
    ): String {
        val declaredLength = connection.contentLengthLong
        if (declaredLength > maxBytes.toLong()) {
            throw UpdateDownloadException(
                UpdateDownloadFailureReason.FILE_TOO_LARGE,
                tooLargeMessage,
            )
        }
        return BufferedInputStream(connection.inputStream).use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            while (true) {
                coroutineContext.ensureActive()
                val read = input.read(buf)
                if (read < 0) break
                if (read > 0) {
                    total += read
                    if (total > maxBytes) {
                        throw UpdateDownloadException(
                            UpdateDownloadFailureReason.FILE_TOO_LARGE,
                            tooLargeMessage,
                        )
                    }
                    out.write(buf, 0, read)
                }
            }
            out.toString(Charsets.UTF_8.name())
        }
    }

    private fun moveAtomically(tmpFile: File, finalFile: File) {
        val moved = runCatching {
            Files.move(
                tmpFile.toPath(),
                finalFile.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
            true
        }.getOrElse {
            runCatching {
                Files.move(
                    tmpFile.toPath(),
                    finalFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
                true
            }.getOrElse {
                runCatching {
                    if (finalFile.exists()) finalFile.delete()
                    tmpFile.renameTo(finalFile)
                }.getOrDefault(false)
            }
        }
        if (!moved || !finalFile.isFile) {
            throw UpdateDownloadException(
                UpdateDownloadFailureReason.STORAGE_ERROR,
                "Failed to finalize downloaded APK file",
            )
        }
    }

    private fun isAsciiHexDigit(ch: Char): Boolean =
        ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F'

    private fun bytesToHexLower(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }

    private fun constantTimeEqualsAscii(a: String, b: String): Boolean =
        MessageDigest.isEqual(
            a.toByteArray(Charsets.US_ASCII),
            b.toByteArray(Charsets.US_ASCII),
        )
}
