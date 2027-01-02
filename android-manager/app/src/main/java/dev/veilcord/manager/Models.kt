package dev.veilcord.manager

data class PatcherInfo(
    val patcherVersion: String,
    val targetPackage: String,
    val hasVpnDex: Boolean,
    val vpnDexBytes: Int,
    val triedVersions: List<String>,
)

data class CheckPart(
    val name: String,
    val onlyPage: Boolean,
    val wrong: String?,
)

data class CheckDiscordResult(
    val ok: Boolean,
    val fits: Boolean,
    val hasPage: Boolean,
    val patcherReady: Boolean,
    val versionName: String?,
    val versionCode: Long?,
    val certificateSha256: String?,
    val certificateMatchesDiscord: Boolean,
    val doubt: String?,
    val hasVpnDex: Boolean,
    val apkCount: Int,
    val parts: List<CheckPart>,
    val error: String?,
)

data class PatchDiscordResult(
    val ok: Boolean,
    val targetPackage: String,
    val outApkPath: String?,
    val outSizeBytes: Long,
    val outSha256: String?,
    val newKey: Boolean,
    val hasVpnDex: Boolean,
    val elapsedMs: Long,
    val error: String?,
)

data class InstalledAppInfo(
    val packageName: String,
    val versionName: String?,
    val versionCode: Long,
    val apkPaths: List<String>,
)

data class DiscordSource(
    val label: String,
    val isFromInstalledApp: Boolean,
    val apkPaths: List<String>,
    val versionName: String? = null,
    val versionCode: Long? = null,
)

data class LoaderInfo(
    val path: String,
    val sha256: String,
    val sizeBytes: Long,
    val sourceLabel: String,
    val verified: Boolean,
)

enum class AppLanguage { AUTO, RU, EN }
enum class AppThemeMode { SYSTEM, DARK, LIGHT }

enum class PatchStage {
    IDLE,
    CHECKING_DISCORD,
    VERIFYING_LOADER,
    PATCHING_AND_SIGNING,
    INSTALLING,
    SUCCESS,
    ERROR,
}

data class LogLine(
    val timestamp: String,
    val message: String,
    val isError: Boolean = false,
)
