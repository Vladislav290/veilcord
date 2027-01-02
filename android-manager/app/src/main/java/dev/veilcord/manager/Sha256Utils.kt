package dev.veilcord.manager

import java.io.File
import java.io.InputStream
import java.security.MessageDigest

object Sha256Utils {
    private val HEX = "0123456789abcdef".toCharArray()

    fun sha256(file: File): String = file.inputStream().use { sha256(it) }

    fun sha256(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            digest.update(buf, 0, n)
        }
        return toHex(digest.digest())
    }

    fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX[v ushr 4]
            out[i * 2 + 1] = HEX[v and 0x0F]
        }
        return String(out)
    }

    /**
     * Parses a standard `sha256sum` file (`<64-hex>  <filename>` or `<64-hex> *<filename>`).
     */
    fun parseSha256Sums(text: String): Map<String, String> {
        val out = linkedMapOf<String, String>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(Regex("\\s+"), limit = 2)
            if (parts.size != 2) continue
            val hash = parts[0].lowercase()
            if (hash.length != 64 || !hash.all { it in '0'..'9' || it in 'a'..'f' }) continue
            val name = parts[1].trimStart('*').trim()
            if (name.isNotEmpty()) {
                out[name] = hash
            }
        }
        return out
    }

    fun parseSingleHash(text: String): String? {
        val token = text.trim().split(Regex("\\s+")).firstOrNull()?.lowercase() ?: return null
        if (token.length != 64 || !token.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return token
    }
}
