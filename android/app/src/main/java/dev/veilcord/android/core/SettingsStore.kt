package dev.veilcord.android.core

import android.content.Context
import java.util.Locale

enum class VeilTheme(val id: String) {
    VIOLET("violet"),
    PITCH_BLACK("pitch_black"),
    MIDNIGHT_SLATE("midnight_slate");

    companion object {
        fun fromId(id: String?): VeilTheme =
            entries.firstOrNull { it.id == id } ?: VIOLET
    }
}

enum class AppLanguage(val code: String) {
    RU("ru"),
    EN("en");

    companion object {
        fun defaultForDevice(): AppLanguage {
            val lang = Locale.getDefault().language.lowercase(Locale.US)
            return if (lang == "ru") RU else EN
        }

        fun fromCode(code: String?): AppLanguage =
            entries.firstOrNull { it.code == code } ?: defaultForDevice()
    }
}

data class VeilSettings(
    val torEnabled: Boolean = false,
    val privacyGuard: Boolean = true,
    val theme: VeilTheme = VeilTheme.VIOLET,
    val darkMode: Boolean = true,
    val language: AppLanguage = AppLanguage.defaultForDevice(),
    val fakeMute: Boolean = false,
    val fakeDeafen: Boolean = false,
)

class SettingsStore(context: Context) {
    private val prefs = context.getSharedPreferences("veilcord_prefs", Context.MODE_PRIVATE)

    fun load(): VeilSettings = VeilSettings(
        torEnabled = prefs.getBoolean("tor_enabled", false),
        privacyGuard = prefs.getBoolean("privacy_guard", true),
        theme = VeilTheme.fromId(prefs.getString("theme", null)),
        darkMode = prefs.getBoolean("dark_mode", true),
        language = AppLanguage.fromCode(prefs.getString("language", null)),
        fakeMute = prefs.getBoolean("fake_mute", false),
        fakeDeafen = prefs.getBoolean("fake_deafen", false),
    )

    fun save(settings: VeilSettings) {
        prefs.edit()
            .putBoolean("tor_enabled", settings.torEnabled)
            .putBoolean("privacy_guard", settings.privacyGuard)
            .putString("theme", settings.theme.id)
            .putBoolean("dark_mode", settings.darkMode)
            .putString("language", settings.language.code)
            .putBoolean("fake_mute", settings.fakeMute)
            .putBoolean("fake_deafen", settings.fakeDeafen)
            .apply()
    }
}
