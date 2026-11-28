package com.airlinesvpn.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors

/**
 * Crisp 100% offline vector flag & special category badges (AI / LTE / AUTO) matching Desktop v2.1.2.
 */
@Composable
fun FlagBadge(
    geoCode: String,
    modifier: Modifier = Modifier,
    width: Dp = 32.dp,
    height: Dp = 22.dp
) {
    val c = LocalAirlinesColors.current
    val shape = RoundedCornerShape(6.dp)
    val code = geoCode.uppercase()

    when (code) {
        "AI" -> {
            Box(
                modifier = modifier
                    .size(width, height)
                    .clip(shape)
                    .background(Brush.linearGradient(listOf(Color(0xFF6D4AFF), Color(0xFF9333EA)))),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.AutoAwesome,
                    contentDescription = "AI",
                    tint = Color.White,
                    modifier = Modifier.size(13.dp)
                )
            }
        }
        "LTE" -> {
            Box(
                modifier = modifier
                    .size(width, height)
                    .clip(shape)
                    .background(c.mintBg)
                    .border(1.dp, c.mint.copy(alpha = 0.30f), shape),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "LTE",
                    color = c.mint2,
                    fontSize = 9.sp,
                    fontWeight = FontWeight.ExtraBold,
                    letterSpacing = 0.4.sp
                )
            }
        }
        "AUTO" -> {
            Box(
                modifier = modifier
                    .size(width, height)
                    .clip(shape)
                    .background(c.blueSoft)
                    .border(1.dp, c.blue.copy(alpha = 0.25f), shape),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.Bolt,
                    contentDescription = "Auto",
                    tint = c.blue,
                    modifier = Modifier.size(14.dp)
                )
            }
        }
        else -> {
            val borderCol = if (c.isDark) Color.White.copy(alpha = 0.18f) else Color(0xFF0B1D42).copy(alpha = 0.14f)
            Box(
                modifier = modifier
                    .size(width, height)
                    .clip(shape)
                    .border(1.dp, borderCol, shape),
                contentAlignment = Alignment.Center
            ) {
                VectorFlagCanvas(code = code, modifier = Modifier.size(width, height))
            }
        }
    }
}

@Composable
private fun VectorFlagCanvas(code: String, modifier: Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height

        fun h3(c1: Color, c2: Color, c3: Color) {
            drawRect(c1, Offset(0f, 0f), Size(w, h / 3f))
            drawRect(c2, Offset(0f, h / 3f), Size(w, h / 3f))
            drawRect(c3, Offset(0f, h * 2f / 3f), Size(w, h / 3f + 1f))
        }

        fun h2(c1: Color, c2: Color) {
            drawRect(c1, Offset(0f, 0f), Size(w, h / 2f))
            drawRect(c2, Offset(0f, h / 2f), Size(w, h / 2f + 1f))
        }

        fun v3(c1: Color, c2: Color, c3: Color) {
            drawRect(c1, Offset(0f, 0f), Size(w / 3f, h))
            drawRect(c2, Offset(w / 3f, 0f), Size(w / 3f, h))
            drawRect(c3, Offset(w * 2f / 3f, 0f), Size(w / 3f + 1f, h))
        }

        fun nordic(bg: Color, cross: Color, inner: Color? = null) {
            drawRect(bg, Offset.Zero, size)
            drawRect(cross, Offset(w * 0.27f, 0f), Size(w * 0.16f, h))
            drawRect(cross, Offset(0f, h * 0.40f), Size(w, h * 0.20f))
            if (inner != null) {
                drawRect(inner, Offset(w * 0.31f, 0f), Size(w * 0.08f, h))
                drawRect(inner, Offset(0f, h * 0.44f), Size(w, h * 0.12f))
            }
        }

        when (code) {
            "DE" -> h3(Color(0xFF111111), Color(0xFFDD0000), Color(0xFFFFCE00))
            "NL" -> h3(Color(0xFFAE1C28), Color.White, Color(0xFF21468B))
            "RU" -> h3(Color.White, Color(0xFF0039A6), Color(0xFFD52B1E))
            "LT" -> h3(Color(0xFFFDB913), Color(0xFF006A44), Color(0xFFC1272D))
            "AT" -> h3(Color(0xFFED2939), Color.White, Color(0xFFED2939))
            "EE" -> h3(Color(0xFF0072CE), Color(0xFF111111), Color.White)
            "BG" -> h3(Color.White, Color(0xFF00966E), Color(0xFFD62612))
            "HU" -> h3(Color(0xFFCD2A3E), Color.White, Color(0xFF436F4D))
            "LU" -> h3(Color(0xFFED2939), Color.White, Color(0xFF00A1DE))
            "AM" -> h3(Color(0xFFD90012), Color(0xFF0033A0), Color(0xFFF2A800))
            "ES" -> {
                drawRect(Color(0xFFAA151B), Offset.Zero, size)
                drawRect(Color(0xFFF1BF00), Offset(0f, h * 0.25f), Size(w, h * 0.50f))
            }
            "LV" -> {
                drawRect(Color(0xFF9E3039), Offset.Zero, size)
                drawRect(Color.White, Offset(0f, h * 0.40f), Size(w, h * 0.20f))
            }
            "PL" -> h2(Color.White, Color(0xFFDC143C))
            "UA" -> h2(Color(0xFF0057B7), Color(0xFFFFDD00))
            "ID" -> h2(Color(0xFFCE1126), Color.White)
            "SG" -> {
                h2(Color(0xFFEF3340), Color.White)
                drawCircle(Color.White, radius = h * 0.16f, center = Offset(w * 0.24f, h * 0.25f))
                drawCircle(Color(0xFFEF3340), radius = h * 0.13f, center = Offset(w * 0.28f, h * 0.25f))
            }
            "FR" -> v3(Color(0xFF002395), Color.White, Color(0xFFED2939))
            "IT" -> v3(Color(0xFF009246), Color.White, Color(0xFFCE2B37))
            "BE" -> v3(Color(0xFF111111), Color(0xFFFDDA24), Color(0xFFEF3340))
            "IE" -> v3(Color(0xFF169B62), Color.White, Color(0xFFFF883E))
            "RO" -> v3(Color(0xFF002B7F), Color(0xFFFCD116), Color(0xFFCE1126))
            "MD" -> v3(Color(0xFF0046AE), Color(0xFFFFD200), Color(0xFFCC092F))
            "CA" -> {
                v3(Color(0xFFFF0000), Color.White, Color(0xFFFF0000))
                drawCircle(Color(0xFFFF0000), radius = h * 0.18f, center = Offset(w * 0.5f, h * 0.5f))
            }
            "PT" -> {
                drawRect(Color(0xFF006600), Offset(0f, 0f), Size(w * 0.40f, h))
                drawRect(Color(0xFFFF0000), Offset(w * 0.40f, 0f), Size(w * 0.60f, h))
                drawCircle(Color(0xFFFFCC00), radius = h * 0.18f, center = Offset(w * 0.40f, h * 0.50f))
            }
            "FI" -> nordic(Color.White, Color(0xFF003580))
            "SE" -> nordic(Color(0xFF006AA7), Color(0xFFFECC00))
            "DK" -> nordic(Color(0xFFC60C30), Color.White)
            "NO" -> nordic(Color(0xFFBA0C2F), Color.White, Color(0xFF00205B))
            "CH" -> {
                drawRect(Color(0xFFFF0000), Offset.Zero, size)
                drawRect(Color.White, Offset(w * 0.42f, h * 0.22f), Size(w * 0.16f, h * 0.56f))
                drawRect(Color.White, Offset(w * 0.30f, h * 0.40f), Size(w * 0.40f, h * 0.20f))
            }
            "CZ" -> {
                h2(Color.White, Color(0xFFD7141A))
                val tri = Path().apply {
                    moveTo(0f, 0f)
                    lineTo(w * 0.48f, h * 0.5f)
                    lineTo(0f, h)
                    close()
                }
                drawPath(tri, Color(0xFF11457E))
            }
            "JP" -> {
                drawRect(Color.White, Offset.Zero, size)
                drawCircle(Color(0xFFBC002D), radius = h * 0.28f, center = Offset(w * 0.5f, h * 0.5f))
            }
            "TR" -> {
                drawRect(Color(0xFFE30A17), Offset.Zero, size)
                drawCircle(Color.White, radius = h * 0.24f, center = Offset(w * 0.39f, h * 0.5f))
                drawCircle(Color(0xFFE30A17), radius = h * 0.19f, center = Offset(w * 0.44f, h * 0.5f))
                drawCircle(Color.White, radius = h * 0.07f, center = Offset(w * 0.62f, h * 0.5f))
            }
            "US" -> {
                val stripeH = h / 7f
                for (i in 0..6) {
                    drawRect(
                        if (i % 2 == 0) Color(0xFFB22234) else Color.White,
                        Offset(0f, i * stripeH),
                        Size(w, stripeH + 1f)
                    )
                }
                drawRect(Color(0xFF3C3B6E), Offset.Zero, Size(w * 0.44f, h * 0.54f))
            }
            "GB" -> {
                drawRect(Color(0xFF012169), Offset.Zero, size)
                drawLine(Color.White, Offset(0f, 0f), Offset(w, h), strokeWidth = h * 0.18f)
                drawLine(Color.White, Offset(w, 0f), Offset(0f, h), strokeWidth = h * 0.18f)
                drawLine(Color(0xFFC8102E), Offset(0f, 0f), Offset(w, h), strokeWidth = h * 0.08f)
                drawLine(Color(0xFFC8102E), Offset(w, 0f), Offset(0f, h), strokeWidth = h * 0.08f)
                drawRect(Color.White, Offset(w * 0.40f, 0f), Size(w * 0.20f, h))
                drawRect(Color.White, Offset(0f, h * 0.36f), Size(w, h * 0.28f))
                drawRect(Color(0xFFC8102E), Offset(w * 0.44f, 0f), Size(w * 0.12f, h))
                drawRect(Color(0xFFC8102E), Offset(0f, h * 0.42f), Size(w, h * 0.16f))
            }
            "KZ" -> {
                drawRect(Color(0xFF00AFCA), Offset.Zero, size)
                drawCircle(Color(0xFFFEC50C), radius = h * 0.20f, center = Offset(w * 0.52f, h * 0.48f))
            }
            "AE" -> {
                h3(Color(0xFF00732F), Color.White, Color(0xFF111111))
                drawRect(Color(0xFFFF0000), Offset.Zero, Size(w * 0.26f, h))
            }
            "IL" -> {
                drawRect(Color.White, Offset.Zero, size)
                drawRect(Color(0xFF0038B8), Offset(0f, h * 0.14f), Size(w, h * 0.14f))
                drawRect(Color(0xFF0038B8), Offset(0f, h * 0.72f), Size(w, h * 0.14f))
                drawCircle(Color(0xFF0038B8), radius = h * 0.13f, center = Offset(w * 0.5f, h * 0.5f))
            }
            "GE" -> {
                drawRect(Color.White, Offset.Zero, size)
                drawRect(Color(0xFFFF0000), Offset(w * 0.43f, 0f), Size(w * 0.14f, h))
                drawRect(Color(0xFFFF0000), Offset(0f, h * 0.40f), Size(w, h * 0.20f))
            }
            "BR" -> {
                drawRect(Color(0xFF009C3B), Offset.Zero, size)
                val diamond = Path().apply {
                    moveTo(w * 0.5f, h * 0.12f)
                    lineTo(w * 0.86f, h * 0.5f)
                    lineTo(w * 0.5f, h * 0.88f)
                    lineTo(w * 0.14f, h * 0.5f)
                    close()
                }
                drawPath(diamond, Color(0xFFFFDF00))
                drawCircle(Color(0xFF002776), radius = h * 0.18f, center = Offset(w * 0.5f, h * 0.5f))
            }
            "AU" -> {
                drawRect(Color(0xFF00008B), Offset.Zero, size)
                drawRect(Color.White, Offset(0f, h * 0.18f), Size(w * 0.46f, h * 0.12f))
                drawRect(Color.White, Offset(w * 0.18f, 0f), Size(w * 0.10f, h * 0.48f))
                drawRect(Color(0xFFFF0000), Offset(0f, h * 0.21f), Size(w * 0.46f, h * 0.06f))
                drawRect(Color(0xFFFF0000), Offset(w * 0.20f, 0f), Size(w * 0.06f, h * 0.48f))
                drawCircle(Color.White, radius = h * 0.07f, center = Offset(w * 0.75f, h * 0.65f))
            }
            "KR" -> {
                drawRect(Color.White, Offset.Zero, size)
                drawCircle(Color(0xFFCD2E3A), radius = h * 0.24f, center = Offset(w * 0.5f, h * 0.46f))
                drawCircle(Color(0xFF0047A0), radius = h * 0.16f, center = Offset(w * 0.5f, h * 0.58f))
            }
            "IN" -> {
                h3(Color(0xFFFF9933), Color.White, Color(0xFF138808))
                drawCircle(Color(0xFF000080), radius = h * 0.11f, center = Offset(w * 0.5f, h * 0.5f))
            }
            "HK" -> {
                drawRect(Color(0xFFDE2910), Offset.Zero, size)
                drawCircle(Color.White, radius = h * 0.20f, center = Offset(w * 0.5f, h * 0.5f))
            }
            else -> {
                // Crisp European sky-blue fallback badge
                drawRect(Color(0xFF003399), Offset.Zero, size)
                drawCircle(Color(0xFFFFCC00), radius = h * 0.07f, center = Offset(w * 0.5f, h * 0.24f))
                drawCircle(Color(0xFFFFCC00), radius = h * 0.07f, center = Offset(w * 0.5f, h * 0.76f))
                drawCircle(Color(0xFFFFCC00), radius = h * 0.07f, center = Offset(w * 0.28f, h * 0.50f))
                drawCircle(Color(0xFFFFCC00), radius = h * 0.07f, center = Offset(w * 0.72f, h * 0.50f))
            }
        }
    }
}
