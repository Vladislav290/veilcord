package dev.veilcord.android

import dev.veilcord.android.core.Updater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdaterTest {

    @Test
    fun parsesSha256SumsForAndroidApk() {
        val sample = """
            # Veilcord checksums
            0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  veilcord-windows-x64.zip
            fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *veilcord-android-arm64.apk
        """.trimIndent()

        assertEquals(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            Updater.parseSha256Sums(sample),
        )
        assertNull(Updater.parseSha256Sums("not-a-valid-line"))
    }

    @Test
    fun comparesSemanticVersions() {
        assertTrue(Updater.isNewerVersion("1.0.0", "v1.0.1"))
        assertTrue(Updater.isNewerVersion("1.0.0", "1.2.0"))
        assertFalse(Updater.isNewerVersion("1.0.0", "v1.0.0"))
        assertFalse(Updater.isNewerVersion("1.2.0", "v1.1.9"))
    }

    @Test
    fun computesSha256Hex() {
        assertEquals(
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            Updater.sha256Hex("hello".toByteArray()),
        )
    }
}
