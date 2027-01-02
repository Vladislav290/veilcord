package dev.veilcord.manager

import java.io.File
import java.io.InputStream
import java.util.zip.ZipInputStream

/**
 * Extracts Discord `.apk` files from a split bundle (`.apks`, `.xapk`, `.apkm`)
 * or copies a single `.apk` into a clean working directory with Zip-Slip protection.
 */
object ApkArchiveExtractor {
    fun extractOrCopy(input: InputStream, displayName: String, destDir: File): List<File> {
        if (destDir.exists()) {
            destDir.deleteRecursively()
        }
        destDir.mkdirs()

        val lower = displayName.lowercase()
        if (lower.endsWith(".apk")) {
            val target = File(destDir, "base.apk")
            input.use { src ->
                target.outputStream().use { dst -> src.copyTo(dst, 64 * 1024) }
            }
            return listOf(target)
        }

        // Split bundle (.apks / .xapk / .apkm / .zip): extract top-level or nested *.apk files safely.
        val extracted = mutableListOf<File>()
        val canonicalDest = destDir.canonicalPath
        ZipInputStream(input).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                try {
                    if (entry.isDirectory) continue
                    val entryName = entry.name
                    if (!entryName.lowercase().endsWith(".apk")) continue
                    val safeName = File(entryName).name
                    if (safeName.isBlank() || safeName.contains("..")) continue
                    val outFile = File(destDir, safeName)
                    if (!outFile.canonicalPath.startsWith(canonicalDest + File.separator)) {
                        throw SecurityException("Blocked zip-slip entry: $entryName")
                    }
                    outFile.outputStream().use { dst -> zis.copyTo(dst, 64 * 1024) }
                    extracted.add(outFile)
                } finally {
                    zis.closeEntry()
                }
            }
        }
        return extracted.sortedBy { if (it.name == "base.apk") "" else it.name }
    }
}
