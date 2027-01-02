package dev.veilcord.manager.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import dev.veilcord.manager.AppThemeMode

val VeilBgDark = Color(0xFF1C172E)
val VeilSurfaceDark = Color(0xFF251F3D)
val VeilSurfaceVariantDark = Color(0xFF30284F)
val VeilPrimary = Color(0xFF5B3DF0)
val VeilAccent = Color(0xFF8B6CFF)
val VeilSoftText = Color(0xFFCFC6F5)
val VeilError = Color(0xFFFF6B81)
val VeilSuccess = Color(0xFF4ADE80)
val VeilWarning = Color(0xFFFBBF24)

private val VeilDarkColors = darkColorScheme(
    primary = VeilPrimary,
    onPrimary = Color.White,
    primaryContainer = Color(0xFF38268F),
    onPrimaryContainer = VeilSoftText,
    secondary = VeilAccent,
    onSecondary = Color(0xFF160F29),
    secondaryContainer = VeilSurfaceVariantDark,
    onSecondaryContainer = VeilSoftText,
    background = VeilBgDark,
    onBackground = Color(0xFFF4F1FF),
    surface = VeilSurfaceDark,
    onSurface = Color(0xFFF4F1FF),
    surfaceVariant = VeilSurfaceVariantDark,
    onSurfaceVariant = VeilSoftText,
    outline = Color(0xFF493D73),
    error = VeilError,
)

private val VeilLightColors = lightColorScheme(
    primary = VeilPrimary,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE7E0FF),
    onPrimaryContainer = Color(0xFF23136B),
    secondary = VeilAccent,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFF0ECFF),
    onSecondaryContainer = Color(0xFF2D2257),
    background = Color(0xFFF7F5FF),
    onBackground = VeilBgDark,
    surface = Color.White,
    onSurface = VeilBgDark,
    surfaceVariant = Color(0xFFECE7FF),
    onSurfaceVariant = Color(0xFF4B4270),
    outline = Color(0xFFC8BDF2),
    error = Color(0xFFD93654),
)

@Composable
fun VeilcordManagerTheme(
    mode: AppThemeMode,
    content: @Composable () -> Unit,
) {
    val dark = when (mode) {
        AppThemeMode.DARK -> true
        AppThemeMode.LIGHT -> false
        AppThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    MaterialTheme(
        colorScheme = if (dark) VeilDarkColors else VeilLightColors,
        content = content,
    )
}
