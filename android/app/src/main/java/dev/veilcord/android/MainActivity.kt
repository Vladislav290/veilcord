package dev.veilcord.android

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.webkit.ValueCallback
import android.webkit.WebView
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import dev.veilcord.android.core.NativeCore
import dev.veilcord.android.core.SettingsStore
import dev.veilcord.android.core.TorRunState
import dev.veilcord.android.core.TorStatus
import dev.veilcord.android.core.UpdateCheckResult
import dev.veilcord.android.core.Updater
import dev.veilcord.android.core.VeilSettings
import dev.veilcord.android.ui.DiscordWebView
import dev.veilcord.android.ui.SettingsSheet
import dev.veilcord.android.ui.VeilTopBar
import dev.veilcord.android.ui.VeilcordTheme
import dev.veilcord.android.ui.stringsFor
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private var activeWebView: WebView? = null
    private var pendingFileCallback: ValueCallback<Array<Uri>>? = null

    private val fileChooserLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val uris = if (result.resultCode == RESULT_OK) {
            val data = result.data
            when {
                data?.clipData != null -> {
                    val clip = data.clipData!!
                    Array(clip.itemCount) { idx -> clip.getItemAt(idx).uri }
                }
                data?.data != null -> arrayOf(data.data!!)
                else -> emptyArray()
            }
        } else {
            emptyArray()
        }
        pendingFileCallback?.onReceiveValue(uris)
        pendingFileCallback = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    val wv = activeWebView
                    if (wv != null && wv.canGoBack()) {
                        wv.goBack()
                    } else {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                    }
                }
            },
        )

        val store = SettingsStore(this)
        val proxySupported = WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)

        setContent {
            var settings by remember { mutableStateOf(store.load()) }
            var torStatus by remember { mutableStateOf(TorStatus()) }
            var showSettings by remember { mutableStateOf(false) }
            var reloadToken by remember { mutableIntStateOf(0) }
            var checkingUpdates by remember { mutableStateOf(false) }
            var updateResult by remember { mutableStateOf<UpdateCheckResult?>(null) }
            val scope = rememberCoroutineScope()

            // Sync Privacy Guard to Rust core
            LaunchedEffect(settings.privacyGuard) {
                NativeCore.setPrivacyGuard(settings.privacyGuard)
            }

            // Manage embedded Arti Tor + WebView ProxyController lifecycle
            LaunchedEffect(settings.torEnabled) {
                if (settings.torEnabled && proxySupported) {
                    val port = NativeCore.startTor(this@MainActivity, settings.privacyGuard)
                    if (port > 0) {
                        val proxyConfig = ProxyConfig.Builder()
                            .addProxyRule("http://127.0.0.1:$port")
                            .build()
                        ProxyController.getInstance().setProxyOverride(
                            proxyConfig,
                            { it.run() },
                            {},
                        )
                        var reloadedOnReady = false
                        while (true) {
                            val st = NativeCore.getTorStatus()
                            torStatus = st
                            if (st.state == TorRunState.READY && !reloadedOnReady) {
                                reloadedOnReady = true
                                reloadToken++
                            }
                            if (st.state == TorRunState.ERROR) {
                                break
                            }
                            delay(if (st.state == TorRunState.READY) 2500L else 500L)
                        }
                    } else {
                        torStatus = NativeCore.getTorStatus()
                    }
                } else {
                    if (proxySupported) {
                        ProxyController.getInstance().clearProxyOverride({ it.run() }, {})
                    }
                    NativeCore.stopTor()
                    torStatus = TorStatus()
                }
            }

            val strings = remember(settings.language) { stringsFor(settings.language) }

            VeilcordTheme(theme = settings.theme, darkMode = settings.darkMode) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    Column(modifier = Modifier.fillMaxSize()) {
                        VeilTopBar(
                            strings = strings,
                            torEnabled = settings.torEnabled,
                            torStatus = torStatus,
                            onTorChipClick = { showSettings = true },
                            onReloadClick = { reloadToken++ },
                            onSettingsClick = { showSettings = true },
                        )

                        DiscordWebView(
                            settings = settings,
                            reloadToken = reloadToken,
                            onWebViewReady = { activeWebView = it },
                            onFileChooser = { cb, intent ->
                                pendingFileCallback?.onReceiveValue(null)
                                pendingFileCallback = cb
                                fileChooserLauncher.launch(intent)
                            },
                            modifier = Modifier.weight(1f),
                        )
                    }

                    if (showSettings) {
                        SettingsSheet(
                            strings = strings,
                            settings = settings,
                            torStatus = torStatus,
                            proxySupported = proxySupported,
                            checkingUpdates = checkingUpdates,
                            updateResult = updateResult,
                            onDismiss = { showSettings = false },
                            onSettingsChange = { updated: VeilSettings ->
                                settings = updated
                                store.save(updated)
                            },
                            onCheckUpdates = {
                                scope.launch {
                                    checkingUpdates = true
                                    updateResult = Updater.checkLatestRelease(BuildConfig.VERSION_NAME)
                                    checkingUpdates = false
                                }
                            },
                            onOpenUrl = { url ->
                                runCatching {
                                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                                }
                            },
                        )
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        if (isFinishing) {
            NativeCore.stopTor()
        }
    }
}
