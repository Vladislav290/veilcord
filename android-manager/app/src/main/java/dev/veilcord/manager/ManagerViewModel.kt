package dev.veilcord.manager

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class ManagerUiState(
    val language: AppLanguage = AppLanguage.AUTO,
    val themeMode: AppThemeMode = AppThemeMode.DARK,
    val patcherInfo: PatcherInfo? = null,
    val veilcordInstalled: InstalledAppInfo? = null,
    val discordSource: DiscordSource? = null,
    val discordCheck: CheckDiscordResult? = null,
    val checkingDiscord: Boolean = false,
    val loaderInfo: LoaderInfo? = null,
    val checkingGithub: Boolean = false,
    val canInstallPackages: Boolean = true,
    val keystoreExists: Boolean = false,
    val stage: PatchStage = PatchStage.IDLE,
    val statusDetail: String? = null,
    val logs: List<LogLine> = emptyList(),
    val pendingConfirmIntent: Intent? = null,
)

class ManagerViewModel(application: Application) : AndroidViewModel(application) {
    private val _state = MutableStateFlow(ManagerUiState())
    val state: StateFlow<ManagerUiState> = _state.asStateFlow()

    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    private val keystoreFile: File
        get() = File(File(getApplication<Application>().filesDir, "keystore"), "android-signing.jks")

    private val outApkFile: File
        get() = File(File(getApplication<Application>().cacheDir, "patched"), "veilcord-patched.apk")

    init {
        viewModelScope.launch {
            InstallEventBus.events.collect { event ->
                when (event) {
                    is InstallEvent.PendingUserAction -> {
                        log("Android requested installation confirmation")
                        _state.update { it.copy(pendingConfirmIntent = event.confirmIntent) }
                    }
                    is InstallEvent.Success -> {
                        log("Veilcord installed successfully")
                        _state.update {
                            it.copy(
                                stage = PatchStage.SUCCESS,
                                statusDetail = null,
                                pendingConfirmIntent = null,
                            )
                        }
                        refreshInstalledApps()
                    }
                    is InstallEvent.Failure -> {
                        log("Install failed (code ${event.status}): ${event.message}", isError = true)
                        _state.update {
                            it.copy(
                                stage = PatchStage.ERROR,
                                statusDetail = event.message,
                                pendingConfirmIntent = null,
                            )
                        }
                    }
                }
            }
        }
        refreshAll()
    }

    fun consumePendingConfirmIntent() {
        _state.update { it.copy(pendingConfirmIntent = null) }
    }

    fun setLanguage(lang: AppLanguage) {
        _state.update { it.copy(language = lang) }
    }

    fun cycleLanguage() {
        val next = when (_state.value.language) {
            AppLanguage.AUTO -> AppLanguage.RU
            AppLanguage.RU -> AppLanguage.EN
            AppLanguage.EN -> AppLanguage.AUTO
        }
        setLanguage(next)
    }

    fun cycleTheme() {
        val next = when (_state.value.themeMode) {
            AppThemeMode.DARK -> AppThemeMode.LIGHT
            AppThemeMode.LIGHT -> AppThemeMode.SYSTEM
            AppThemeMode.SYSTEM -> AppThemeMode.DARK
        }
        _state.update { it.copy(themeMode = next) }
    }

    fun clearLogs() {
        _state.update { it.copy(logs = emptyList()) }
    }

    fun formatLogsText(): String =
        _state.value.logs.joinToString("\n") { "[${it.timestamp}] ${it.message}" }

    fun refreshAll() {
        val ctx = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            val info = NativePatcher.patcherInfo()
            val canInstall = PackageInstallHelper.canInstallPackages(ctx)
            val ksExists = keystoreFile.isFile
            _state.update {
                it.copy(
                    patcherInfo = info,
                    canInstallPackages = canInstall,
                    keystoreExists = ksExists,
                )
            }
            if (!NativePatcher.isAvailable()) {
                log("Native patcher unavailable: ${NativePatcher.availabilityError()}", isError = true)
            } else {
                log("Native patcher v${info.patcherVersion} ready (VPN DEX: ${info.hasVpnDex}, ${info.vpnDexBytes} B)")
            }

            try {
                val loader = LoaderManager.prepareBundledLoader(ctx)
                _state.update { it.copy(loaderInfo = loader) }
                log("Verified bundled libpcl.so (${loader.sha256.take(12)}..., ${loader.sizeBytes / 1024} KB)")
            } catch (t: Throwable) {
                log("Bundled loader check failed: ${t.message}", isError = true)
            }

            refreshInstalledApps()
        }
    }

    fun refreshInstalledApps() {
        val ctx = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            val veilcord = DiscordDetector.findInstalled(ctx, NativePatcher.VEILCORD_PACKAGE)
            val discord = DiscordDetector.findInstalled(ctx, NativePatcher.DISCORD_PACKAGE)
            val canInstall = PackageInstallHelper.canInstallPackages(ctx)
            val ksExists = keystoreFile.isFile

            val currentSource = _state.value.discordSource
            val newSource = if (currentSource != null && !currentSource.isFromInstalledApp) {
                currentSource
            } else if (discord != null && discord.apkPaths.isNotEmpty()) {
                DiscordSource(
                    label = "com.discord",
                    isFromInstalledApp = true,
                    apkPaths = discord.apkPaths,
                    versionName = discord.versionName,
                    versionCode = discord.versionCode,
                )
            } else {
                null
            }

            _state.update {
                it.copy(
                    veilcordInstalled = veilcord,
                    discordSource = newSource,
                    canInstallPackages = canInstall,
                    keystoreExists = ksExists,
                )
            }

            if (veilcord != null) {
                log("Found installed Veilcord ${veilcord.versionName ?: veilcord.versionCode}")
            }
            if (newSource != null) {
                runCompatibilityCheck(newSource)
            } else {
                _state.update { it.copy(discordCheck = null, checkingDiscord = false) }
                log("Stock Discord (com.discord) not found on device")
            }
        }
    }

    fun importDiscordFile(uri: Uri) {
        val ctx = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            _state.update { it.copy(checkingDiscord = true) }
            try {
                val name = queryDisplayName(uri) ?: "imported.apk"
                log("Importing $name...")
                val importDir = File(ctx.cacheDir, "imported-discord")
                val input = ctx.contentResolver.openInputStream(uri)
                    ?: throw IllegalStateException("Cannot open selected file")
                val apks = ApkArchiveExtractor.extractOrCopy(input, name, importDir)
                if (apks.isEmpty()) {
                    throw IllegalStateException("No .apk files found inside $name")
                }
                val source = DiscordSource(
                    label = name,
                    isFromInstalledApp = false,
                    apkPaths = apks.map { it.absolutePath },
                )
                _state.update { it.copy(discordSource = source) }
                log("Imported ${apks.size} APK file(s) from $name")
                runCompatibilityCheck(source)
            } catch (t: Throwable) {
                log("Import failed: ${t.message}", isError = true)
                _state.update {
                    it.copy(
                        checkingDiscord = false,
                        stage = PatchStage.ERROR,
                        statusDetail = t.message,
                    )
                }
            }
        }
    }

    fun checkGithubLoader() {
        val ctx = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            _state.update { it.copy(checkingGithub = true) }
            log("Checking GitHub Releases for latest libpcl.so...")
            try {
                val res = LoaderManager.downloadLatestFromGitHub(ctx)
                _state.update { it.copy(loaderInfo = res.loader, checkingGithub = false) }
                log("Downloaded & verified libpcl.so from ${res.tagName} (${res.loader.sha256.take(12)}...)")
            } catch (t: Throwable) {
                log("GitHub release check failed: ${t.message}", isError = true)
                _state.update { it.copy(checkingGithub = false) }
            }
        }
    }

    fun startPatchAndInstall() {
        val ctx = getApplication<Application>()
        val source = _state.value.discordSource
        if (source == null || source.apkPaths.isEmpty()) {
            log("Cannot patch: no Discord source selected", isError = true)
            _state.update { it.copy(stage = PatchStage.ERROR, statusDetail = "No Discord APK selected") }
            return
        }

        if (!PackageInstallHelper.canInstallPackages(ctx)) {
            _state.update { it.copy(canInstallPackages = false) }
            log("Missing REQUEST_INSTALL_PACKAGES permission", isError = true)
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            try {
                _state.update { it.copy(stage = PatchStage.CHECKING_DISCORD, statusDetail = null) }
                log("Step 1/4: Checking Discord APKs (${source.apkPaths.size} file(s))...")
                val check = NativePatcher.checkDiscord(source.apkPaths)
                _state.update { it.copy(discordCheck = check) }
                if (!check.ok || !check.patcherReady) {
                    val reason = check.error ?: "Discord APK is not patchable"
                    throw IllegalStateException(reason)
                }
                if (!check.fits) {
                    val missing = check.parts.filter { !it.onlyPage && it.wrong != null }
                        .joinToString("; ") { "${it.name}: ${it.wrong}" }
                    log("Warning: compatibility check reported issues: $missing", isError = true)
                }

                _state.update { it.copy(stage = PatchStage.VERIFYING_LOADER) }
                log("Step 2/4: Verifying libpcl.so SHA-256...")
                val loader = _state.value.loaderInfo ?: LoaderManager.prepareBundledLoader(ctx)
                val loaderFile = File(loader.path)
                val actualHash = Sha256Utils.sha256(loaderFile)
                if (actualHash != loader.sha256) {
                    throw SecurityException("libpcl.so hash changed on disk")
                }
                log("Loader verified: ${actualHash.take(16)}...")

                _state.update { it.copy(stage = PatchStage.PATCHING_AND_SIGNING) }
                log("Step 3/4: Patching & signing Veilcord APK (package: ${NativePatcher.VEILCORD_PACKAGE})...")
                val result = NativePatcher.patchDiscord(
                    apkPaths = source.apkPaths,
                    loaderPath = loader.path,
                    keystorePath = keystoreFile.absolutePath,
                    outApkPath = outApkFile.absolutePath,
                )
                if (!result.ok || result.outApkPath == null) {
                    throw IllegalStateException(result.error ?: "Native patcher failed")
                }
                _state.update { it.copy(keystoreExists = keystoreFile.isFile) }
                if (result.newKey) {
                    log("Generated new per-device signing keystore in private storage")
                }
                val sizeMb = String.format(Locale.US, "%.1f", result.outSizeBytes / (1024.0 * 1024.0))
                val sec = String.format(Locale.US, "%.2f", result.elapsedMs / 1000.0)
                log("Patched APK ready in ${sec}s (${result.elapsedMs} ms): $sizeMb MB, SHA-256 ${result.outSha256?.take(16)}..., VPN DEX=${result.hasVpnDex}")

                _state.update { it.copy(stage = PatchStage.INSTALLING) }
                log("Step 4/4: Starting Android PackageInstaller session...")
                PackageInstallHelper.installApks(ctx, listOf(File(result.outApkPath)))
            } catch (t: Throwable) {
                log("Error: ${t.message ?: t.javaClass.simpleName}", isError = true)
                _state.update {
                    it.copy(
                        stage = PatchStage.ERROR,
                        statusDetail = t.message ?: t.javaClass.simpleName,
                    )
                }
            }
        }
    }

    private fun runCompatibilityCheck(source: DiscordSource) {
        _state.update { it.copy(checkingDiscord = true) }
        val check = NativePatcher.checkDiscord(source.apkPaths)
        _state.update {
            it.copy(
                discordCheck = check,
                checkingDiscord = false,
                discordSource = source.copy(
                    versionName = check.versionName ?: source.versionName,
                    versionCode = check.versionCode ?: source.versionCode,
                ),
            )
        }
        if (check.ok) {
            val ver = check.versionName ?: check.versionCode?.toString() ?: "unknown"
            log("Checked Discord $ver (${check.apkCount} APK): fits=${check.fits}, page=${check.hasPage}, officialSig=${check.certificateMatchesDiscord}")
        } else {
            log("Discord check error: ${check.error}", isError = true)
        }
    }

    private fun queryDisplayName(uri: Uri): String? {
        val resolver = getApplication<Application>().contentResolver
        return resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }

    private fun log(message: String, isError: Boolean = false) {
        val ts = synchronized(timeFmt) { timeFmt.format(Date()) }
        _state.update { state ->
            val updated = (state.logs + LogLine(ts, message, isError)).takeLast(200)
            state.copy(logs = updated)
        }
    }
}
