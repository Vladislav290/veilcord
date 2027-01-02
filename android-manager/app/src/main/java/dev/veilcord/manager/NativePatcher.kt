package dev.veilcord.manager

/**
 * JNI wrapper around `libveilcord_manager.so` (`crates/phoecord-android-manager-jni`),
 * which runs the exact Rust `phoecord-android-patcher` and `phoecord-android-check` crates.
 */
object NativePatcher {
    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var loadError: String? = null

    init {
        try {
            System.loadLibrary("veilcord_manager")
            loaded = true
        } catch (t: Throwable) {
            loadError = t.message ?: t.javaClass.simpleName
        }
    }

    fun isAvailable(): Boolean = loaded

    fun availabilityError(): String? = loadError

    private external fun nativePatcherInfo(): String
    private external fun nativeInspectApk(apkPath: String): String
    private external fun nativeCheckDiscord(apkPaths: Array<String>): String
    private external fun nativePatchDiscord(
        apkPaths: Array<String>,
        loaderPath: String,
        keystorePath: String,
        outApkPath: String,
    ): String

    fun patcherInfo(): PatcherInfo {
        if (!loaded) {
            return PatcherInfo(
                patcherVersion = "unavailable",
                targetPackage = VEILCORD_PACKAGE,
                hasVpnDex = false,
                vpnDexBytes = 0,
                triedVersions = emptyList(),
            )
        }
        return PatcherJsonParser.parsePatcherInfo(nativePatcherInfo())
    }

    fun checkDiscord(apkPaths: List<String>): CheckDiscordResult {
        if (!loaded) {
            return CheckDiscordResult(
                ok = false,
                fits = false,
                hasPage = false,
                patcherReady = false,
                versionName = null,
                versionCode = null,
                certificateSha256 = null,
                certificateMatchesDiscord = false,
                doubt = null,
                hasVpnDex = false,
                apkCount = apkPaths.size,
                parts = emptyList(),
                error = "Native patcher library failed to load: ${loadError ?: "unknown"}",
            )
        }
        return PatcherJsonParser.parseCheckDiscord(nativeCheckDiscord(apkPaths.toTypedArray()))
    }

    fun patchDiscord(
        apkPaths: List<String>,
        loaderPath: String,
        keystorePath: String,
        outApkPath: String,
    ): PatchDiscordResult {
        if (!loaded) {
            return PatchDiscordResult(
                ok = false,
                targetPackage = VEILCORD_PACKAGE,
                outApkPath = null,
                outSizeBytes = 0L,
                outSha256 = null,
                newKey = false,
                hasVpnDex = false,
                elapsedMs = 0L,
                error = "Native patcher library failed to load: ${loadError ?: "unknown"}",
            )
        }
        val raw = nativePatchDiscord(apkPaths.toTypedArray(), loaderPath, keystorePath, outApkPath)
        return PatcherJsonParser.parsePatchDiscord(raw)
    }

    const val DISCORD_PACKAGE = "com.discord"
    const val VEILCORD_PACKAGE = "dev.veilcord.discord"
}
