package dev.veilcord.manager

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build

object DiscordDetector {
    fun findInstalled(context: Context, packageName: String): InstalledAppInfo? {
        val pm = context.packageManager
        val pkgInfo: PackageInfo = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, 0)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }

        val appInfo = pkgInfo.applicationInfo ?: return null
        val paths = mutableListOf<String>()
        if (!appInfo.sourceDir.isNullOrBlank()) {
            paths.add(appInfo.sourceDir)
        }
        appInfo.splitSourceDirs?.forEach { split ->
            if (!split.isNullOrBlank()) paths.add(split)
        }
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.versionCode.toLong()
        }
        return InstalledAppInfo(
            packageName = packageName,
            versionName = pkgInfo.versionName,
            versionCode = versionCode,
            apkPaths = paths,
        )
    }
}
