package dev.veilcord.android

import dev.veilcord.android.core.PrivacyFilter
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacyFilterTest {

    @Test
    fun blocksWebRtcHostsInTorModeOnly() {
        assertTrue(PrivacyFilter.shouldBlock("us-east12.discord.media", "/", torMode = true, privacyGuard = false))
        assertTrue(PrivacyFilter.shouldBlock("stun.l.google.com", "/", torMode = true, privacyGuard = false))
        assertTrue(PrivacyFilter.shouldBlock("turn.discord.gg", "/", torMode = true, privacyGuard = false))
        assertFalse(PrivacyFilter.shouldBlock("us-east12.discord.media", "/", torMode = false, privacyGuard = true))
        assertFalse(PrivacyFilter.shouldBlock("discord.com", "/app", torMode = true, privacyGuard = true))
    }

    @Test
    fun blocksTelemetryWhenPrivacyGuardEnabled() {
        assertTrue(PrivacyFilter.shouldBlock("discord.com", "/api/v9/science", torMode = false, privacyGuard = true))
        assertTrue(PrivacyFilter.shouldBlock("discord.com", "/api/v10/track?a=1", torMode = false, privacyGuard = true))
        assertTrue(PrivacyFilter.shouldBlock("o12345.ingest.sentry.io", "/api/1/envelope/", torMode = false, privacyGuard = true))
        assertFalse(PrivacyFilter.shouldBlock("discord.com", "/api/v9/science", torMode = false, privacyGuard = false))
        assertFalse(PrivacyFilter.shouldBlock("discord.com", "/api/v9/users/@me", torMode = false, privacyGuard = true))
    }

    @Test
    fun injectionScriptDisablesWebRtcInTorModeAndDisablesFakeVoice() {
        val torScript = PrivacyFilter.buildInjectionScript(
            torMode = true,
            fakeMute = true,
            fakeDeafen = true,
        )
        assertTrue(torScript.contains("RTCPeerConnection"))
        assertTrue(torScript.contains("torMode: true"))
        assertTrue(torScript.contains("fakeMute: false"))
        assertTrue(torScript.contains("fakeDeafen: false"))

        val normalScript = PrivacyFilter.buildInjectionScript(
            torMode = false,
            fakeMute = true,
            fakeDeafen = false,
        )
        assertTrue(normalScript.contains("fakeMute: true"))
        assertTrue(normalScript.contains("fakeDeafen: false"))
    }
}
