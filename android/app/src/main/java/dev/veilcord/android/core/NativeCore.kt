package dev.veilcord.android.core

import android.content.Context
import java.io.File

/**
 * JNI bridge to the embedded Rust core (libveilcord_core.so) powered by Arti Tor.
 */
object NativeCore {
    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var loadError: String? = null

    fun ensureLoaded(): Boolean {
        if (loaded) return true
        return synchronized(this) {
            if (loaded) return true
            try {
                System.loadLibrary("veilcord_core")
                loaded = true
                loadError = null
                true
            } catch (t: Throwable) {
                loadError = t.message ?: t.javaClass.simpleName
                false
            }
        }
    }

    fun isAvailable(): Boolean = ensureLoaded()

    fun startTor(context: Context, privacyGuard: Boolean): Int {
        if (!ensureLoaded()) return -1
        val stateDir = File(context.filesDir, "arti-state").apply { mkdirs() }
        val cacheDir = File(context.cacheDir, "arti-cache").apply { mkdirs() }
        return nativeStartTor(stateDir.absolutePath, cacheDir.absolutePath, privacyGuard)
    }

    fun stopTor() {
        if (!ensureLoaded()) return
        nativeStopTor()
    }

    fun getTorStatus(): TorStatus {
        if (!ensureLoaded()) {
            return TorStatus(
                state = TorRunState.ERROR,
                message = "Native Rust core unavailable: ${loadError ?: "unknown"}",
            )
        }
        return TorStatus.fromJson(nativeGetTorStatusJson())
    }

    fun setPrivacyGuard(enabled: Boolean) {
        if (!ensureLoaded()) return
        nativeSetPrivacyGuard(enabled)
    }

    fun shouldBlockUrl(host: String, path: String, torMode: Boolean, privacyGuard: Boolean): Boolean {
        if (!ensureLoaded()) {
            return PrivacyFilter.shouldBlock(host, path, torMode, privacyGuard)
        }
        return nativeShouldBlockUrl(host, path, torMode, privacyGuard)
    }

    private external fun nativeStartTor(stateDir: String, cacheDir: String, privacyGuard: Boolean): Int
    private external fun nativeStopTor()
    private external fun nativeGetTorStatusJson(): String
    private external fun nativeSetPrivacyGuard(enabled: Boolean)
    private external fun nativeShouldBlockUrl(
        host: String,
        path: String,
        torMode: Boolean,
        privacyGuard: Boolean,
    ): Boolean
}
