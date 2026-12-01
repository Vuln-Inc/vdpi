package com.vulninc.vdpi.data

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.URI
import java.util.Locale

class UpdateCheckerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun parseSha256SumsHandlesBomBinaryPrefixCommentsAndCase() {
        val hashA = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
        val hashB = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val sums = "\uFEFF# Release checksums\n\n" +
            "$hashB  vdpi-linux-x86_64.tar.gz\n" +
            "$hashA *./vdpi-android-universal.apk\n"

        val parsed = UpdateChecker.parseSha256SumForAsset(sums, "vdpi-android-universal.apk")
        assertEquals(hashA.lowercase(Locale.ROOT), parsed)
    }

    @Test
    fun parseSha256SumsAcceptsIdenticalDuplicatesAndRejectsConflictingDuplicates() {
        val hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        val hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

        val identical = """
            $hashA  vdpi-android-universal.apk
            ${hashA.uppercase(Locale.ROOT)}  *vdpi-android-universal.apk
        """.trimIndent()
        assertEquals(hashA, UpdateChecker.parseSha256SumForAsset(identical, "vdpi-android-universal.apk"))

        val conflicting = """
            $hashA  vdpi-android-universal.apk
            $hashB  vdpi-android-universal.apk
        """.trimIndent()
        assertNull(UpdateChecker.parseSha256SumForAsset(conflicting, "vdpi-android-universal.apk"))
    }

    @Test
    fun parseSha256SumsRejectsMalformedHashesMissingAssetsAndTraversalPaths() {
        val validHash = "1111111111111111111111111111111111111111111111111111111111111111"
        val sums = """
            short_hash  vdpi-android-universal.apk
            zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  vdpi-android-universal.apk
            $validHash  ../vdpi-android-universal.apk
            $validHash  /absolute/vdpi-android-universal.apk
            $validHash  vdpi-other.apk
        """.trimIndent()

        assertNull(UpdateChecker.parseSha256SumForAsset(sums, "vdpi-android-universal.apk"))
        assertNull(UpdateChecker.parseSha256SumForAsset(sums, ""))
        assertNull(UpdateChecker.parseSha256SumForAsset(sums, ".."))
    }

    @Test
    fun validateGitHubDownloadUrlEnforcesHttpsHostAllowlistAndRepoPath() {
        val allowed = listOf(
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/SHA256SUMS.txt",
            "https://github.com:443/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345?sig=abc",
            "https://release-assets.githubusercontent.com/github-production-release-asset/12345",
            "https://codeload.github.com/Vuln-Inc/vdpi/zip/refs/tags/v0.6.7",
        )
        for (url in allowed) {
            assertTrue("Expected allowed URL: $url", UpdateChecker.validateGitHubDownloadUrl(url).isSuccess)
        }

        val rejected = listOf(
            "",
            "http://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            "http://objects.githubusercontent.com/asset/123",
            "https://evil.example/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            "https://github.com.evil.example/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            "https://raw.githubusercontent.com/Vuln-Inc/vdpi/main/vdpi-android-universal.apk",
            "https://api.github.com/repos/Vuln-Inc/vdpi/releases/latest",
            "https://user:pass@github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            "https://github.com:8443/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            "https://github.com/Other-Org/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            "https://github.com/Vuln-Inc/vdpi/releases/download/",
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/../../evil/vdpi.apk",
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/%2e%2e/vdpi.apk",
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/%2E%2E/vdpi.apk",
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/sub%2fvdpi.apk",
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/sub%5cvdpi.apk",
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/sub\\vdpi.apk",
        )
        for (url in rejected) {
            val result = UpdateChecker.validateGitHubDownloadUrl(url)
            assertTrue("Expected rejected URL: $url", result.isFailure)
            val err = result.exceptionOrNull() as? UpdateDownloadException
            assertNotNull("Expected UpdateDownloadException for $url", err)
            assertEquals(UpdateDownloadFailureReason.UNTRUSTED_URL, err?.reason)
        }
    }

    @Test
    fun resolveAndValidateRedirectEnforcesHopLimitAndHostPolicy() {
        val origin = URI("https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk")

        val validCrossHost = UpdateChecker.resolveAndValidateRedirect(
            currentUri = origin,
            locationHeader = "https://objects.githubusercontent.com/github-production-release-asset/999?token=ok",
            policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
            nextHopNumber = 1,
        )
        assertTrue(validCrossHost.isSuccess)

        val validMaxHop = UpdateChecker.resolveAndValidateRedirect(
            currentUri = origin,
            locationHeader = "https://release-assets.githubusercontent.com/asset/999",
            policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
            nextHopNumber = UpdateChecker.MAX_REDIRECT_HOPS,
        )
        assertTrue(validMaxHop.isSuccess)

        val exceededHops = UpdateChecker.resolveAndValidateRedirect(
            currentUri = origin,
            locationHeader = "https://objects.githubusercontent.com/asset/999",
            policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
            nextHopNumber = UpdateChecker.MAX_REDIRECT_HOPS + 1,
        )
        assertTrue(exceededHops.isFailure)

        val downgradeToHttp = UpdateChecker.resolveAndValidateRedirect(
            currentUri = origin,
            locationHeader = "http://objects.githubusercontent.com/asset/999",
            policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
            nextHopNumber = 1,
        )
        assertTrue(downgradeToHttp.isFailure)

        val untrustedHost = UpdateChecker.resolveAndValidateRedirect(
            currentUri = origin,
            locationHeader = "https://cdn.attacker.example/vdpi.apk",
            policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
            nextHopNumber = 1,
        )
        assertTrue(untrustedHost.isFailure)

        val relativeEscape = UpdateChecker.resolveAndValidateRedirect(
            currentUri = origin,
            locationHeader = "../../../../../Other-Org/evil/releases/download/v1.0.0/evil.apk",
            policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
            nextHopNumber = 1,
        )
        assertTrue(relativeEscape.isFailure)

        val missingLocation = UpdateChecker.resolveAndValidateRedirect(
            currentUri = origin,
            locationHeader = null,
            policy = RedirectTargetPolicy.GITHUB_DOWNLOAD,
            nextHopNumber = 1,
        )
        assertTrue(missingLocation.isFailure)

        val apiOrigin = URI("https://api.github.com/repos/Vuln-Inc/vdpi/releases/latest")
        val apiOffHost = UpdateChecker.resolveAndValidateRedirect(
            currentUri = apiOrigin,
            locationHeader = "https://github.com/Vuln-Inc/vdpi/releases/latest",
            policy = RedirectTargetPolicy.GITHUB_API,
            nextHopNumber = 1,
        )
        assertTrue(apiOffHost.isFailure)
    }

    @Test
    fun releaseUpdateInfoDecodesLegacyAndExtendedJsonCleanly() {
        val legacyJson = """
            {
              "latestVersion": "0.6.7",
              "releaseUrl": "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.6.7",
              "apkDownloadUrl": "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
              "releaseNotes": "Bug fixes"
            }
        """.trimIndent()

        val legacyDecoded = SettingsRepository.decodeCachedUpdate(legacyJson)
        assertNotNull(legacyDecoded)
        assertEquals("0.6.7", legacyDecoded?.latestVersion)
        assertEquals(
            "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            legacyDecoded?.apkDownloadUrl,
        )
        assertNull(legacyDecoded?.sha256SumsUrl)
        assertNull(legacyDecoded?.apkAssetName)

        val extended = ReleaseUpdateInfo(
            latestVersion = "0.6.7",
            releaseUrl = "https://github.com/Vuln-Inc/vdpi/releases/tag/v0.6.7",
            apkDownloadUrl = "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/vdpi-android-universal.apk",
            releaseNotes = "In-app updater",
            sha256SumsUrl = "https://github.com/Vuln-Inc/vdpi/releases/download/v0.6.7/SHA256SUMS.txt",
            apkAssetName = "vdpi-android-universal.apk",
        )
        val encoded = Json.encodeToString(ReleaseUpdateInfo.serializer(), extended)
        val decoded = SettingsRepository.decodeCachedUpdate(encoded)
        assertEquals(extended, decoded)
    }

    @Test
    fun computeFileSha256AndSweepUpdateCacheWorkCorrectly() {
        val cacheDir = tempFolder.newFolder("cache")
        val updatesDir = File(cacheDir, "updates").apply { mkdirs() }
        val keepApk = File(updatesDir, "vdpi-0.6.7.apk").apply {
            writeBytes("abc".toByteArray(Charsets.UTF_8))
        }
        val oldApk = File(updatesDir, "vdpi-0.6.6.apk").apply {
            writeBytes("old".toByteArray(Charsets.UTF_8))
        }
        val staleTmp = File(updatesDir, "vdpi-0.6.7.apk.tmp").apply {
            writeBytes("partial".toByteArray(Charsets.UTF_8))
        }

        // SHA-256("abc")
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            UpdateChecker.computeFileSha256(keepApk),
        )

        UpdateChecker.sweepUpdateCache(cacheDir, keepFileName = keepApk.name)
        assertTrue(keepApk.exists())
        assertFalse(oldApk.exists())
        assertFalse(staleTmp.exists())

        UpdateChecker.sweepUpdateCache(cacheDir, keepFileName = null)
        assertFalse(keepApk.exists())

        assertEquals("0.6.7", UpdateChecker.safeVersionFileComponent("v0.6.7"))
        assertEquals("latest", UpdateChecker.safeVersionFileComponent("../evil"))
        assertEquals("latest", UpdateChecker.safeVersionFileComponent("0.6.7/bad"))
    }

    @Test
    fun updateDownloadStringsAreLocalizedWithoutEmDashesOrExclamationMarks() {
        val en = com.vulninc.vdpi.ui.i18n.EnglishStrings
        val tr = com.vulninc.vdpi.ui.i18n.TurkishStrings
        val fields = com.vulninc.vdpi.ui.i18n.UpdateDownloadStrings::class.java.declaredFields.filter {
            !java.lang.reflect.Modifier.isStatic(it.modifiers) && it.type == String::class.java
        }
        assertTrue(fields.size >= 20)
        for (field in fields) {
            field.isAccessible = true
            val enVal = field.get(en.updateDownload) as String
            val trVal = field.get(tr.updateDownload) as String
            assertTrue("EN ${field.name} blank", enVal.isNotBlank())
            assertTrue("TR ${field.name} blank", trVal.isNotBlank())
            assertFalse("EN ${field.name} has em dash", enVal.contains('\u2014'))
            assertFalse("TR ${field.name} has em dash", trVal.contains('\u2014'))
            assertFalse("EN ${field.name} has exclamation", enVal.contains('!'))
            assertFalse("TR ${field.name} has exclamation", trVal.contains('!'))
        }
        assertEquals("Downloading 42%", en.updateDownloadingPercent(42))
        assertEquals("İndiriliyor %42", tr.updateDownloadingPercent(42))
        for (reason in UpdateDownloadFailureReason.entries) {
            assertTrue(en.updateDownloadFailureReason(reason).isNotBlank())
            assertTrue(tr.updateDownloadFailureReason(reason).isNotBlank())
        }
    }
}
