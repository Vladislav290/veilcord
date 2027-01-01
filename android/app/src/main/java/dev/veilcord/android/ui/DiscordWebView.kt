package dev.veilcord.android.ui

import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import dev.veilcord.android.core.NativeCore
import dev.veilcord.android.core.PrivacyFilter
import dev.veilcord.android.core.VeilSettings
import java.io.ByteArrayInputStream

const val DISCORD_APP_URL = "https://discord.com/app"

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun DiscordWebView(
    settings: VeilSettings,
    reloadToken: Int,
    onWebViewReady: (WebView) -> Unit,
    onFileChooser: (ValueCallback<Array<Uri>>, Intent) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val settingsHolder = remember { arrayOf(settings) }
    settingsHolder[0] = settings

    val webView = remember {
        WebView(context).apply {
            setBackgroundColor(android.graphics.Color.parseColor("#1C172E"))
            this.settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                databaseEnabled = true
                mediaPlaybackRequiresUserGesture = false
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                allowFileAccess = false
                allowContentAccess = true
                // Remove embedded "; wv" token so Discord web renders full mobile web UI
                userAgentString = userAgentString.replace("; wv", "")
            }

            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?,
                ): Boolean {
                    if (filePathCallback == null || fileChooserParams == null) return false
                    return try {
                        onFileChooser(filePathCallback, fileChooserParams.createIntent())
                        true
                    } catch (_: Exception) {
                        false
                    }
                }
            }

            webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(
                    view: WebView?,
                    request: WebResourceRequest?,
                ): WebResourceResponse? {
                    val uri = request?.url ?: return null
                    val host = uri.host ?: return null
                    val path = uri.encodedPath ?: "/"
                    val cur = settingsHolder[0]
                    if (NativeCore.shouldBlockUrl(host, path, cur.torEnabled, cur.privacyGuard)) {
                        return WebResourceResponse(
                            "text/plain",
                            "utf-8",
                            204,
                            "No Content",
                            emptyMap(),
                            ByteArrayInputStream(ByteArray(0)),
                        )
                    }
                    return null
                }

                override fun shouldOverrideUrlLoading(
                    view: WebView?,
                    request: WebResourceRequest?,
                ): Boolean {
                    val uri = request?.url ?: return false
                    val host = uri.host?.lowercase() ?: return false
                    val keepInApp = host == "discord.com" ||
                        host.endsWith(".discord.com") ||
                        host == "discordapp.com" ||
                        host.endsWith(".discordapp.com") ||
                        host == "hcaptcha.com" ||
                        host.endsWith(".hcaptcha.com") ||
                        host == "challenges.cloudflare.com"
                    if (keepInApp) return false

                    runCatching {
                        context.startActivity(Intent(Intent.ACTION_VIEW, uri))
                    }
                    return true
                }

                override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                    super.onPageStarted(view, url, favicon)
                    injectProtection(view, settingsHolder[0])
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    injectProtection(view, settingsHolder[0])
                }
            }

            onWebViewReady(this)
            loadUrl(DISCORD_APP_URL)
        }
    }

    LaunchedEffect(settings.torEnabled, settings.fakeMute, settings.fakeDeafen) {
        injectProtection(webView, settings)
    }

    LaunchedEffect(reloadToken) {
        if (reloadToken > 0) {
            webView.reload()
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            webView.stopLoading()
            webView.destroy()
        }
    }

    AndroidView(
        factory = { webView },
        modifier = modifier.fillMaxSize(),
    )
}

private fun injectProtection(view: WebView?, settings: VeilSettings) {
    if (view == null) return
    val js = PrivacyFilter.buildInjectionScript(
        torMode = settings.torEnabled,
        fakeMute = settings.fakeMute,
        fakeDeafen = settings.fakeDeafen,
    )
    view.evaluateJavascript(js, null)
}
