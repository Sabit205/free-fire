package com.ffni.inspector.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

val FFNIBackground = Color(0xFF070B07)
val FFNISurface = Color(0xFF0D140D)
val FFNISurfaceVariant = Color(0xFF132013)
val FFNIBorder = Color(0xFF1E3A1E)
val FFNIPrimary = Color(0xFF4ADE80)
val FFNISecondary = Color(0xFF86EFAC)
val FFNITertiary = Color(0xFF67E8F9)
val FFNIWarning = Color(0xFFFBBF24)
val FFNIError = Color(0xFFF87171)
val FFNIText = Color(0xFFDCFCE7)
val FFNIMuted = Color(0xFF86A786)
val FFNIBlue = Color(0xFF93C5FD)

private val TerminalColors = darkColorScheme(
    primary = FFNIPrimary,
    onPrimary = Color(0xFF05210F),
    primaryContainer = Color(0xFF0F3320),
    onPrimaryContainer = FFNISecondary,
    secondary = FFNISecondary,
    onSecondary = Color(0xFF05210F),
    tertiary = FFNITertiary,
    onTertiary = Color(0xFF04212B),
    error = FFNIError,
    onError = Color(0xFF2A0707),
    background = FFNIBackground,
    onBackground = FFNIText,
    surface = FFNISurface,
    onSurface = FFNIText,
    surfaceVariant = FFNISurfaceVariant,
    onSurfaceVariant = FFNIMuted,
    outline = FFNIBorder,
    outlineVariant = Color(0xFF162716)
)

private val Mono = FontFamily.Monospace

val TerminalTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = Mono,
        fontWeight = FontWeight.Bold,
        fontSize = 24.sp,
        letterSpacing = 0.5.sp
    ),
    headlineSmall = TextStyle(
        fontFamily = Mono,
        fontWeight = FontWeight.Bold,
        fontSize = 18.sp
    ),
    titleLarge = TextStyle(
        fontFamily = Mono,
        fontWeight = FontWeight.Bold,
        fontSize = 16.sp
    ),
    titleMedium = TextStyle(
        fontFamily = Mono,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp
    ),
    titleSmall = TextStyle(
        fontFamily = Mono,
        fontWeight = FontWeight.SemiBold,
        fontSize = 12.sp
    ),
    bodyLarge = TextStyle(fontFamily = Mono, fontSize = 14.sp),
    bodyMedium = TextStyle(fontFamily = Mono, fontSize = 12.sp),
    bodySmall = TextStyle(fontFamily = Mono, fontSize = 11.sp),
    labelLarge = TextStyle(
        fontFamily = Mono,
        fontWeight = FontWeight.SemiBold,
        fontSize = 12.sp
    ),
    labelMedium = TextStyle(fontFamily = Mono, fontSize = 11.sp),
    labelSmall = TextStyle(fontFamily = Mono, fontSize = 10.sp)
)

@Composable
fun FFNITheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = TerminalColors,
        typography = TerminalTypography,
        content = content
    )
}
