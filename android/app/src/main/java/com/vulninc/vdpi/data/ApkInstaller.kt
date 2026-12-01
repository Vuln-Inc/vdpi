package com.vulninc.vdpi.data

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.core.content.FileProvider
import java.io.File

enum class InstallLaunchResult {
    LAUNCHED_INSTALLER,
    NEEDS_UNKNOWN_SOURCES_PERMISSION,
    APK_MISSING,
    LAUNCH_FAILED,
}

object ApkInstaller {
    private const val APK_MIME_TYPE = "application/vnd.android.package-archive"

    fun canRequestPackageInstalls(context: Context): Boolean =
        runCatching { context.packageManager.canRequestPackageInstalls() }.getOrDefault(false)

    fun openUnknownSourcesSettings(context: Context): Boolean = runCatching {
        val intent = Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${context.packageName}"),
        ).apply {
            if (context !is Activity) {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }
        context.startActivity(intent)
        true
    }.getOrDefault(false)

    fun installApk(context: Context, apkFile: File): InstallLaunchResult {
        if (!apkFile.isFile || apkFile.length() <= 0L) {
            return InstallLaunchResult.APK_MISSING
        }

        if (!canRequestPackageInstalls(context)) {
            return if (openUnknownSourcesSettings(context)) {
                InstallLaunchResult.NEEDS_UNKNOWN_SOURCES_PERMISSION
            } else {
                InstallLaunchResult.LAUNCH_FAILED
            }
        }

        val apkUri = runCatching {
            FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                apkFile,
            )
        }.getOrElse {
            return InstallLaunchResult.LAUNCH_FAILED
        }

        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, APK_MIME_TYPE)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }

        return runCatching {
            context.startActivity(installIntent)
            InstallLaunchResult.LAUNCHED_INSTALLER
        }.getOrElse {
            InstallLaunchResult.LAUNCH_FAILED
        }
    }
}
