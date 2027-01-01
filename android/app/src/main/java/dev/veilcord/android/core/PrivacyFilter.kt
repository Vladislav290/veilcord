package dev.veilcord.android.core

import java.util.Locale

/**
 * Pure Kotlin URL filter and JS protection scripts mirroring the Rust core rules.
 * Used in WebView's shouldInterceptRequest and unit tests.
 */
object PrivacyFilter {

    fun isWebRtcLeakHost(host: String): Boolean {
        val h = host.trim().trimEnd('.').lowercase(Locale.US)
        if (h.isEmpty()) return false
        return h == "discord.media" ||
            h.endsWith(".discord.media") ||
            h.startsWith("stun.") ||
            h.startsWith("turn.") ||
            h.contains(".stun.") ||
            h.contains(".turn.") ||
            h == "stun" ||
            h == "turn"
    }

    fun isTelemetryTarget(host: String, path: String?): Boolean {
        val h = host.trim().trimEnd('.').lowercase(Locale.US)
        if (h == "sentry.io" || h.endsWith(".sentry.io")) return true
        if (path == null) return false

        val isDiscordHost = h == "discord.com" ||
            h.endsWith(".discord.com") ||
            h == "discordapp.com" ||
            h.endsWith(".discordapp.com")
        if (!isDiscordHost) return false

        val cleanPath = path.substringBefore('?').lowercase(Locale.US)
        if (!cleanPath.startsWith("/api/")) return false

        val rest = cleanPath.removePrefix("/api/")
        val afterVer = if (rest.startsWith("v")) {
            val slash = rest.indexOf('/')
            if (slash > 1 && rest.substring(1, slash).all { it.isDigit() }) {
                rest.substring(slash + 1)
            } else {
                rest
            }
        } else {
            rest
        }

        return afterVer == "science" ||
            afterVer.startsWith("science/") ||
            afterVer == "track" ||
            afterVer.startsWith("track/") ||
            afterVer == "metrics" ||
            afterVer.startsWith("metrics/")
    }

    fun shouldBlock(host: String, path: String?, torMode: Boolean, privacyGuard: Boolean): Boolean {
        if (torMode && isWebRtcLeakHost(host)) return true
        if (privacyGuard && isTelemetryTarget(host, path)) return true
        return false
    }

    /**
     * JavaScript injected into the Discord web client to:
     * 1. Completely disable WebRTC (RTCPeerConnection + getUserMedia) when Tor mode is on,
     *    preventing UDP/STUN/TURN IP leaks.
     * 2. Optionally apply Fake Mute / Fake Deafen by intercepting Discord Gateway WebSocket
     *    VOICE_STATE_UPDATE (op 4) JSON frames when Tor mode is off.
     */
    fun buildInjectionScript(
        torMode: Boolean,
        fakeMute: Boolean,
        fakeDeafen: Boolean,
    ): String {
        val effectiveFakeMute = !torMode && (fakeMute || fakeDeafen)
        val effectiveFakeDeafen = !torMode && fakeDeafen

        return """
            (function() {
              'use strict';
              window.__veilcordConfig = {
                torMode: $torMode,
                fakeMute: $effectiveFakeMute,
                fakeDeafen: $effectiveFakeDeafen
              };

              if ($torMode) {
                var blockedRtc = function() {
                  throw new DOMException('WebRTC is disabled in Veilcord Tor mode to prevent IP leaks.', 'NotAllowedError');
                };
                try {
                  Object.defineProperty(window, 'RTCPeerConnection', { value: blockedRtc, configurable: true, writable: false });
                  Object.defineProperty(window, 'webkitRTCPeerConnection', { value: blockedRtc, configurable: true, writable: false });
                  Object.defineProperty(window, 'mozRTCPeerConnection', { value: blockedRtc, configurable: true, writable: false });
                } catch (e) {}
                if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
                  try {
                    navigator.mediaDevices.getUserMedia = function() {
                      return Promise.reject(new DOMException('Voice/media is disabled in Veilcord Tor mode.', 'NotAllowedError'));
                    };
                  } catch (e) {}
                }
              }

              if (!window.__veilcordWsHooked) {
                window.__veilcordWsHooked = true;
                var origSend = WebSocket.prototype.send;
                WebSocket.prototype.send = function(data) {
                  try {
                    var cfg = window.__veilcordConfig;
                    if (cfg && !cfg.torMode && (cfg.fakeMute || cfg.fakeDeafen) && typeof data === 'string' && data.indexOf('"op":4') !== -1) {
                      var parsed = JSON.parse(data);
                      if (parsed && parsed.op === 4 && parsed.d) {
                        if (cfg.fakeMute) parsed.d.self_mute = true;
                        if (cfg.fakeDeafen) {
                          parsed.d.self_deaf = true;
                          parsed.d.self_mute = true;
                        }
                        return origSend.call(this, JSON.stringify(parsed));
                      }
                    }
                  } catch (e) {}
                  return origSend.call(this, data);
                };
              }
            })();
        """.trimIndent()
    }
}
