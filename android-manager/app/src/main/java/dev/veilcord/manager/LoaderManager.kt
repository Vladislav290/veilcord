package dev.veilcord.manager

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Manages `libpcl.so`: verifies the bundled copy in APK assets against `libpcl.so.sha256`,
 * and optionally downloads a newer release from GitHub Releases with SHA-256 verification
 * against `SHA256SUMS.txt`.
 */
object LoaderManager {
    private const val ASSET_LOADER = "libpcl.so"
    private const val ASSET_SHA256 = "libpcl.so.sha256"
    private const val LATEST_RELEASE_API = "https://api.github.com/repos/Vladislav290/veilcord/releases/latest"

    fun prepareBundledLoader(context: Context): LoaderInfo {
        val dir = File(context.filesDir, "loader")
        dir.mkdirs()
        val outFile = File(dir, "libpcl-bundled.so")

        val expectedHash = context.assets.open(ASSET_SHA256).bufferedReader().use {
            Sha256Utils.parseSingleHash(it.readText())
        } ?: throw IllegalStateException("Bundled libpcl.so.sha256 is missing or malformed")

        if (!outFile.isFile || Sha256Utils.sha256(outFile) != expectedHash) {
            context.assets.open(ASSET_LOADER).use { src ->
                outFile.outputStream().use { dst -> src.copyTo(dst, 64 * 1024) }
            }
        }

        val actualHash = Sha256Utils.sha256(outFile)
        if (actualHash != expectedHash) {
            outFile.delete()
            throw SecurityException(
                "Bundled libpcl.so SHA-256 mismatch: expected $expectedHash, got $actualHash"
            )
        }

        return LoaderInfo(
            path = outFile.absolutePath,
            sha256 = actualHash,
            sizeBytes = outFile.length(),
            sourceLabel = "Bundled (v${BuildConfig.VERSION_NAME})",
            verified = true,
        )
    }

    data class ReleaseLoaderResult(
        val tagName: String,
        val loader: LoaderInfo,
    )

    fun downloadLatestFromGitHub(context: Context): ReleaseLoaderResult {
        val releaseJson = httpGetText(LATEST_RELEASE_API)
        val obj = JSONObject(releaseJson)
        val tag = obj.optString("tag_name", "latest")
        val assets = obj.optJSONArray("assets")
            ?: throw IllegalStateException("Release $tag has no assets")

        var libpclUrl: String? = null
        var sumsUrl: String? = null
        for (i in 0 until assets.length()) {
            val a = assets.optJSONObject(i) ?: continue
            when (a.optString("name")) {
                "libpcl.so" -> libpclUrl = a.optString("browser_download_url")
                "SHA256SUMS.txt" -> sumsUrl = a.optString("browser_download_url")
            }
        }
        if (libpclUrl.isNullOrBlank() || sumsUrl.isNullOrBlank()) {
            throw IllegalStateException("Release $tag is missing libpcl.so or SHA256SUMS.txt")
        }

        val sums = Sha256Utils.parseSha256Sums(httpGetText(sumsUrl))
        val expectedHash = sums["libpcl.so"]
            ?: throw IllegalStateException("SHA256SUMS.txt in $tag has no entry for libpcl.so")

        val dir = File(context.filesDir, "loader")
        dir.mkdirs()
        val tmpFile = File(dir, "libpcl-download.tmp")
        val finalFile = File(dir, "libpcl-release.so")

        httpDownloadFile(libpclUrl, tmpFile)
        val actualHash = Sha256Utils.sha256(tmpFile)
        if (actualHash != expectedHash) {
            tmpFile.delete()
            throw SecurityException(
                "Downloaded libpcl.so SHA-256 mismatch: expected $expectedHash, got $actualHash"
            )
        }
        if (finalFile.exists()) finalFile.delete()
        if (!tmpFile.renameTo(finalFile)) {
            tmpFile.copyTo(finalFile, overwrite = true)
            tmpFile.delete()
        }

        return ReleaseLoaderResult(
            tagName = tag,
            loader = LoaderInfo(
                path = finalFile.absolutePath,
                sha256 = actualHash,
                sizeBytes = finalFile.length(),
                sourceLabel = "GitHub $tag",
                verified = true,
            ),
        )
    }

    private fun httpGetText(url: String): String {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 30_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "Veilcord-Manager/${BuildConfig.VERSION_NAME}")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code from $url")
            }
            return conn.inputStream.bufferedReader().use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun httpDownloadFile(url: String, dest: File) {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 60_000
            setRequestProperty("User-Agent", "Veilcord-Manager/${BuildConfig.VERSION_NAME}")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code downloading $url")
            }
            conn.inputStream.use { src ->
                dest.outputStream().use { dst -> src.copyTo(dst, 64 * 1024) }
            }
        } finally {
            conn.disconnect()
        }
    }
}
