package dev.veilcord.manager

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkArchiveExtractorTest {
    @Test
    fun copiesSingleApk() {
        val dir = Files.createTempDirectory("veilcord-single").toFile()
        try {
            val out = ApkArchiveExtractor.extractOrCopy(
                ByteArrayInputStream("PKtest".toByteArray()),
                "discord.apk",
                dir,
            )
            assertEquals(1, out.size)
            assertEquals("base.apk", out[0].name)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun extractsSplitApksFromBundle() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("manifest.json"))
            zos.write("{}".toByteArray())
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("splits/split_config.arm64_v8a.apk"))
            zos.write("arm64".toByteArray())
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("splits/base.apk"))
            zos.write("base".toByteArray())
            zos.closeEntry()
        }

        val dir = Files.createTempDirectory("veilcord-bundle").toFile()
        try {
            val out = ApkArchiveExtractor.extractOrCopy(
                ByteArrayInputStream(baos.toByteArray()),
                "discord.apks",
                dir,
            )
            assertEquals(listOf("base.apk", "split_config.arm64_v8a.apk"), out.map { it.name })
        } finally {
            dir.deleteRecursively()
        }
    }
}
