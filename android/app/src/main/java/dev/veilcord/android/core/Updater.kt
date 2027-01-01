package dev.veilcord.android.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class UpdateCheckResult(
    val currentVersion: String,
    val latestVersion: String?,
    val releaseUrl: String,
    val apkSha256FromSums: String?,
    val hasUpdate: Boolean,
    val error: String? = null,
)

/**
 * Button-only updater: checks GitHub Releases on user request and parses SHA256SUMS.txt.
 * Never auto-downloads or auto-installs APKs.
 */
object Updater {
    const val RELEASES_PAGE_URL = "https://github.com/Vladislav290/veilcord/releases"
    private const val LATEST_API_URL = "https://api.github.com/repos/Vladislav290/veilcord/releases/latest"

    fun parseSha256Sums(content: String, artifactHint: String = "veilcord-android-arm64.apk"): String? {
        for (rawLine in content.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(Regex("\\s+"), limit = 2)
            if (parts.size == 2) {
                val hash = parts[0].lowercase()
                val name = parts[1].removePrefix("*").trim()
                if (hash.length == 64 && hash.all { it in '0'..'9' || it in 'a'..'f' } &&
                    name.contains(artifactHint, ignoreCase = true)
                ) {
                    return hash
                }
            }
        }
        return null
    }

    fun isNewerVersion(current: String, latest: String): Boolean {
        val cParts = normalizeVersion(current)
        val lParts = normalizeVersion(latest)
        val maxLen = maxOf(cParts.size, lParts.size)
        for (i in 0 until maxLen) {
            val c = cParts.getOrElse(i) { 0 }
            val l = lParts.getOrElse(i) { 0 }
            if (l != c) return l > c
        }
        return false
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun normalizeVersion(v: String): List<Int> {
        return v.trim()
            .removePrefix("v")
            .removePrefix("V")
            .substringBefore('-')
            .split('.')
            .mapNotNull { it.toIntOrNull() }
    }

    suspend fun checkLatestRelease(currentVersion: String): UpdateCheckResult = withContext(Dispatchers.IO) {
        try {
            val body = httpGetText(LATEST_API_URL)
            val json = JSONObject(body)
            val tag = json.optString("tag_name", "").ifBlank { null }
            val htmlUrl = json.optString("html_url", RELEASES_PAGE_URL).ifBlank { RELEASES_PAGE_URL }

            var sha256: String? = null
            val assets = json.optJSONArray("assets")
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.optJSONObject(i) ?: continue
                    val name = asset.optString("name", "")
                    if (name.equals("SHA256SUMS.txt", ignoreCase = true)) {
                        val dlUrl = asset.optString("browser_download_url", "")
                        if (dlUrl.startsWith("https://")) {
                            runCatching {
                                sha256 = parseSha256Sums(httpGetText(dlUrl))
                            }
                        }
                        break
                    }
                }
            }

            val hasUpdate = tag != null && isNewerVersion(currentVersion, tag)
            UpdateCheckResult(
                currentVersion = currentVersion,
                latestVersion = tag,
                releaseUrl = htmlUrl,
                apkSha256FromSums = sha256,
                hasUpdate = hasUpdate,
            )
        } catch (e: Exception) {
            UpdateCheckResult(
                currentVersion = currentVersion,
                latestVersion = null,
                releaseUrl = RELEASES_PAGE_URL,
                apkSha256FromSums = null,
                hasUpdate = false,
                error = e.message ?: e.javaClass.simpleName,
            )
        }
    }

    private fun httpGetText(urlStr: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 8000
            readTimeout = 8000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "Veilcord-Android")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            return BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }
}
