package dev.veilcord.manager

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayInputStream

class Sha256UtilsTest {
    @Test
    fun computesKnownSha256() {
        val hash = Sha256Utils.sha256(ByteArrayInputStream("hello".toByteArray()))
        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", hash)
    }

    @Test
    fun parsesSha256SumsFile() {
        val text = """
            # comment
            2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  libpcl.so
            AABBCCDD00112233445566778899AABBCCDD00112233445566778899AABBCCDD *veilcord-vpn.dex
            badline
        """.trimIndent()
        val map = Sha256Utils.parseSha256Sums(text)
        assertEquals(2, map.size)
        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", map["libpcl.so"])
        assertEquals("aabbccdd00112233445566778899aabbccdd00112233445566778899aabbccdd", map["veilcord-vpn.dex"])
    }

    @Test
    fun rejectsMalformedSingleHash() {
        assertNull(Sha256Utils.parseSingleHash("not-a-hash"))
        assertEquals(
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            Sha256Utils.parseSingleHash("2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824  libpcl.so\n"),
        )
    }
}
