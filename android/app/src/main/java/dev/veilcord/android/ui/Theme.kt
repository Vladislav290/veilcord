package dev.veilcord.android.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import dev.veilcord.android.core.VeilTheme

private val VioletDark = darkColorScheme(
    primary = Color(0xFF5B3DF0),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF34209E),
    onPrimaryContainer = Color(0xFFE4DCFF),
    secondary = Color(0xFF8B6CFF),
    onSecondary = Color(0xFF140E26),
    background = Color(0xFF1C172E),
    onBackground = Color(0xFFCFC6F5),
    surface = Color(0xFF1C172E),
    onSurface = Color(0xFFCFC6F5),
    surfaceVariant = Color(0xFF282142),
    onSurfaceVariant = Color(0xFFA99ED6),
    surfaceContainer = Color(0xFF231D3A),
    surfaceContainerHigh = Color(0xFF2B2446),
    outline = Color(0xFF42386B),
)

private val VioletLight = lightColorScheme(
    primary = Color(0xFF5B3DF0),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE8E1FF),
    onPrimaryContainer = Color(0xFF201066),
    secondary = Color(0xFF7B5BF2),
    onSecondary = Color(0xFFFFFFFF),
    background = Color(0xFFF6F4FC),
    onBackground = Color(0xFF1C172E),
    surface = Color(0xFFF6F4FC),
    onSurface = Color(0xFF1C172E),
    surfaceVariant = Color(0xFFEBE6FA),
    onSurfaceVariant = Color(0xFF4C436E),
    surfaceContainer = Color(0xFFEEEAF9),
    surfaceContainerHigh = Color(0xFFE4DEF5),
    outline = Color(0xFFC3B8E8),
)

private val PitchBlackDark = darkColorScheme(
    primary = Color(0xFF6B4EFF),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF2B1D7A),
    onPrimaryContainer = Color(0xFFE4DCFF),
    secondary = Color(0xFF8B6CFF),
    onSecondary = Color(0xFF0A0A0D),
    background = Color(0xFF050507),
    onBackground = Color(0xFFE2DDF7),
    surface = Color(0xFF050507),
    onSurface = Color(0xFFE2DDF7),
    surfaceVariant = Color(0xFF14141B),
    onSurfaceVariant = Color(0xFFA09AB8),
    surfaceContainer = Color(0xFF0E0E14),
    surfaceContainerHigh = Color(0xFF171720),
    outline = Color(0xFF2B2B3A),
)

private val PitchBlackLight = lightColorScheme(
    primary = Color(0xFF5B3DF0),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE6E1FF),
    onPrimaryContainer = Color(0xFF180C52),
    secondary = Color(0xFF7A5CF5),
    onSecondary = Color(0xFFFFFFFF),
    background = Color(0xFFFAFAFC),
    onBackground = Color(0xFF111118),
    surface = Color(0xFFFAFAFC),
    onSurface = Color(0xFF111118),
    surfaceVariant = Color(0xFFECECF2),
    onSurfaceVariant = Color(0xFF4D4D61),
    surfaceContainer = Color(0xFFF1F1F6),
    surfaceContainerHigh = Color(0xFFE7E7F0),
    outline = Color(0xFFCCCCDA),
)

private val MidnightSlateDark = darkColorScheme(
    primary = Color(0xFF5B3DF0),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF2D256E),
    onPrimaryContainer = Color(0xFFE0DCFF),
    secondary = Color(0xFF8B6CFF),
    onSecondary = Color(0xFF0F172A),
    background = Color(0xFF0F172A),
    onBackground = Color(0xFFD6DCF2),
    surface = Color(0xFF0F172A),
    onSurface = Color(0xFFD6DCF2),
    surfaceVariant = Color(0xFF1E293B),
    onSurfaceVariant = Color(0xFF94A3B8),
    surfaceContainer = Color(0xFF162033),
    surfaceContainerHigh = Color(0xFF1E293B),
    outline = Color(0xFF334155),
)

private val MidnightSlateLight = lightColorScheme(
    primary = Color(0xFF5B3DF0),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE4E0FF),
    onPrimaryContainer = Color(0xFF1E165C),
    secondary = Color(0xFF7456F1),
    onSecondary = Color(0xFFFFFFFF),
    background = Color(0xFFF3F6FB),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFF3F6FB),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE2E8F0),
    onSurfaceVariant = Color(0xFF475569),
    surfaceContainer = Color(0xFFE9EFF8),
    surfaceContainerHigh = Color(0xFFDFE7F3),
    outline = Color(0xFFCBD5E1),
)

@Composable
fun VeilcordTheme(
    theme: VeilTheme,
    darkMode: Boolean,
    content: @Composable () -> Unit,
) {
    val scheme = when (theme) {
        VeilTheme.VIOLET -> if (darkMode) VioletDark else VioletLight
        VeilTheme.PITCH_BLACK -> if (darkMode) PitchBlackDark else PitchBlackLight
        VeilTheme.MIDNIGHT_SLATE -> if (darkMode) MidnightSlateDark else MidnightSlateLight
    }

    MaterialTheme(
        colorScheme = scheme,
        content = content,
    )
}
