package dev.veilcord.manager

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PatcherJsonParserTest {
    @Test
    fun parsesPatcherInfo() {
        val raw = """
            {
              "patcherVersion": "1.6.4",
              "targetPackage": "dev.veilcord.discord",
              "hasVpnDex": true,
              "vpnDexBytes": 4292,
              "triedVersions": ["359.24"]
            }
        """.trimIndent()
        val info = PatcherJsonParser.parsePatcherInfo(raw)
        assertEquals("1.6.4", info.patcherVersion)
        assertEquals("dev.veilcord.discord", info.targetPackage)
        assertTrue(info.hasVpnDex)
        assertEquals(4292, info.vpnDexBytes)
        assertEquals(listOf("359.24"), info.triedVersions)
    }

    @Test
    fun parsesCheckDiscordSuccess() {
        val raw = """
            {
              "ok": true,
              "fits": true,
              "hasPage": true,
              "patcherReady": true,
              "versionName": "359.24",
              "versionCode": 359204,
              "certificateSha256": "abcd",
              "certificateMatchesDiscord": true,
              "doubt": null,
              "hasVpnDex": true,
              "apkCount": 3,
              "parts": [
                {"name": "libapp.so", "onlyPage": false, "wrong": null}
              ],
              "error": null
            }
        """.trimIndent()
        val res = PatcherJsonParser.parseCheckDiscord(raw)
        assertTrue(res.ok)
        assertTrue(res.fits)
        assertTrue(res.hasPage)
        assertEquals("359.24", res.versionName)
        assertEquals(359204L, res.versionCode)
        assertEquals(1, res.parts.size)
        assertNull(res.error)
    }

    @Test
    fun parsesPatchDiscordError() {
        val raw = """
            {
              "ok": false,
              "targetPackage": "dev.veilcord.discord",
              "outApkPath": null,
              "outSizeBytes": 0,
              "outSha256": null,
              "newKey": false,
              "hasVpnDex": true,
              "elapsedMs": 1420,
              "error": "missing libapp.so"
            }
        """.trimIndent()
        val res = PatcherJsonParser.parsePatchDiscord(raw)
        assertFalse(res.ok)
        assertEquals("missing libapp.so", res.error)
        assertEquals(1420L, res.elapsedMs)
        assertNull(res.outApkPath)
    }
}
