package com.airlinesvpn.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

@Immutable
data class AirlinesColors(
    val isDark: Boolean,
    val bg: Color,
    val surface: Color,
    val surface2: Color,
    val tint: Color,
    val tint2: Color,
    val warm: Color,
    val warmBorder: Color,
    val warmInk: Color,
    val navy: Color,
    val navy2: Color,
    val btnInk: Color,
    val blue: Color,
    val blueSoft: Color,
    val mint: Color,
    val mint2: Color,
    val mintBg: Color,
    val purple: Color,
    val purpleBg: Color,
    val danger: Color,
    val dangerBg: Color,
    val ink: Color,
    val ink2: Color,
    val muted: Color,
    val line: Color,
    val lineStrong: Color,
    val logBg: Color,
    val logInk: Color
)

val PorcelainLight = AirlinesColors(
    isDark = false,
    bg = Color(0xFFFAFBFD),
    surface = Color(0xFFFFFFFF),
    surface2 = Color(0xFFF3F7FC),
    tint = Color(0xFFEFF5FC),
    tint2 = Color(0xFFE4EEF9),
    warm = Color(0xFFFFF4E4),
    warmBorder = Color(0xFFF2D7AE),
    warmInk = Color(0xFF6B420E),
    navy = Color(0xFF0B1D42),
    navy2 = Color(0xFF152E63),
    btnInk = Color(0xFFFFFFFF),
    blue = Color(0xFF0D63F3),
    blueSoft = Color(0x1A0D63F3),
    mint = Color(0xFF0C9B7F),
    mint2 = Color(0xFF097A64),
    mintBg = Color(0x1F0C9B7F),
    purple = Color(0xFF6D4AFF),
    purpleBg = Color(0x1F6D4AFF),
    danger = Color(0xFFD92D4B),
    dangerBg = Color(0x1AD92D4B),
    ink = Color(0xFF162238),
    ink2 = Color(0xFF4A5975),
    muted = Color(0xFF70809E),
    line = Color(0x140B1D42),
    lineStrong = Color(0x260B1D42),
    logBg = Color(0xFF0B1D42),
    logInk = Color(0xFFD7E6FF)
)

val CockpitNight = AirlinesColors(
    isDark = true,
    bg = Color(0xFF081226),
    surface = Color(0xFF0F1E3B),
    surface2 = Color(0xFF14274A),
    tint = Color(0xFF162B52),
    tint2 = Color(0xFF1E3868),
    warm = Color(0x24F59E0B),
    warmBorder = Color(0x4DF59E0B),
    warmInk = Color(0xFFFCD38D),
    navy = Color(0xFFF0F6FF),
    navy2 = Color(0xFFDCEBFF),
    btnInk = Color(0xFF081226),
    blue = Color(0xFF3B8BFF),
    blueSoft = Color(0x2E3B8BFF),
    mint = Color(0xFF16C7A3),
    mint2 = Color(0xFF3FE0BE),
    mintBg = Color(0x2916C7A3),
    purple = Color(0xFFA78BFA),
    purpleBg = Color(0x2EA78BFA),
    danger = Color(0xFFFF5C77),
    dangerBg = Color(0x29FF5C77),
    ink = Color(0xFFE6EFFD),
    ink2 = Color(0xFF9BB2D6),
    muted = Color(0xFF6E87AF),
    line = Color(0x1CA3CAFF),
    lineStrong = Color(0x38A3CAFF),
    logBg = Color(0xFF050C1B),
    logInk = Color(0xFFC5DBFF)
)

val LocalAirlinesColors = staticCompositionLocalOf { PorcelainLight }

/**
 * Calm RF-calibrated ping color palette matching Desktop v2.1.2:
 * <= 210 ms -> mint green | <= 420 ms -> neutral ink2 | <= 600 ms -> warm amber | > 600 ms -> red
 */
fun pingColorFor(ms: Int?, colors: AirlinesColors): Color {
    if (ms == null || ms <= 0) return colors.muted
    return when {
        ms <= 210 -> colors.mint2
        ms <= 420 -> colors.ink2
        ms <= 600 -> if (colors.isDark) Color(0xFFF5B942) else Color(0xFFB4690E)
        else -> colors.danger
    }
}

@Composable
fun AirlinesTheme(
    darkTheme: Boolean = false,
    content: @Composable () -> Unit
) {
    val palette = if (darkTheme) CockpitNight else PorcelainLight
    val m3Scheme = if (darkTheme) {
        darkColorScheme(
            primary = palette.blue,
            secondary = palette.mint,
            background = palette.bg,
            surface = palette.surface,
            onPrimary = Color.White,
            onBackground = palette.ink,
            onSurface = palette.ink,
            error = palette.danger
        )
    } else {
        lightColorScheme(
            primary = palette.blue,
            secondary = palette.mint,
            background = palette.bg,
            surface = palette.surface,
            onPrimary = Color.White,
            onBackground = palette.ink,
            onSurface = palette.ink,
            error = palette.danger
        )
    }

    CompositionLocalProvider(LocalAirlinesColors provides palette) {
        MaterialTheme(
            colorScheme = m3Scheme,
            content = content
        )
    }
}
