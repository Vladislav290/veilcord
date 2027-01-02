package dev.veilcord.manager

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import dev.veilcord.manager.ui.ManagerScreen
import dev.veilcord.manager.ui.VeilcordManagerTheme

class MainActivity : ComponentActivity() {
    private val viewModel: ManagerViewModel by viewModels()

    private val pickApkLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.importDiscordFile(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val state by viewModel.state.collectAsState()

            LaunchedEffect(state.pendingConfirmIntent) {
                val confirm = state.pendingConfirmIntent
                if (confirm != null) {
                    viewModel.consumePendingConfirmIntent()
                    startActivity(confirm)
                }
            }

            VeilcordManagerTheme(mode = state.themeMode) {
                ManagerScreen(
                    state = state,
                    onCycleLanguage = { viewModel.cycleLanguage() },
                    onCycleTheme = { viewModel.cycleTheme() },
                    onRefresh = { viewModel.refreshAll() },
                    onImportApk = {
                        pickApkLauncher.launch(
                            arrayOf(
                                "application/vnd.android.package-archive",
                                "application/zip",
                                "application/octet-stream",
                                "*/*",
                            )
                        )
                    },
                    onCheckGithub = { viewModel.checkGithubLoader() },
                    onPatchAndInstall = { viewModel.startPatchAndInstall() },
                    onOpenVeilcord = {
                        PackageInstallHelper.launchAppIntent(this, NativePatcher.VEILCORD_PACKAGE)
                            ?.let { startActivity(it) }
                    },
                    onUninstallVeilcord = {
                        startActivity(PackageInstallHelper.uninstallIntent(NativePatcher.VEILCORD_PACKAGE))
                    },
                    onGrantInstallPermission = {
                        startActivity(PackageInstallHelper.unknownSourcesSettingsIntent(this))
                    },
                    onClearLogs = { viewModel.clearLogs() },
                    logsTextProvider = { viewModel.formatLogsText() },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshInstalledApps()
    }
}
