package com.airlinesvpn.android.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ColorMatrix
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airlinesvpn.android.R
import com.airlinesvpn.android.core.VpnStatus
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors

/**
 * Signature AirlinesVPN centerpiece matching Desktop v2.1.2:
 * - Ultra-flat minimalist circle with dashed orbit ring (solid spinning arc when connecting)
 * - Exact brand shield crest (desaturated grey when idle -> vivid blue when connected)
 * - Status dot inside bottom rim ("Отключено" / "Подключено" / "Подключение...")
 * - Calm cobalt #0D63F3 "Подключить" pill button below
 */
@Composable
fun CrestHero(
    status: VpnStatus,
    subtitle: String,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier
) {
    val c = LocalAirlinesColors.current

    val discBorder by animateColorAsState(
        targetValue = when (status) {
            VpnStatus.CONNECTED -> c.mint
            VpnStatus.CONNECTING -> c.blue
            VpnStatus.ERROR -> c.danger
            VpnStatus.DISCONNECTED -> c.lineStrong
        },
        animationSpec = tween(250),
        label = "discBorder"
    )

    val haloColor by animateColorAsState(
        targetValue = when (status) {
            VpnStatus.CONNECTED -> c.mintBg
            VpnStatus.CONNECTING -> c.blueSoft
            VpnStatus.ERROR -> c.dangerBg
            VpnStatus.DISCONNECTED -> Color.Transparent
        },
        animationSpec = tween(250),
        label = "haloColor"
    )

    val crestSat by animateFloatAsState(
        targetValue = when (status) {
            VpnStatus.CONNECTED, VpnStatus.CONNECTING -> 1.05f
            else -> 0.22f
        },
        animationSpec = tween(260),
        label = "crestSat"
    )

    val crestAlpha by animateFloatAsState(
        targetValue = when (status) {
            VpnStatus.CONNECTED, VpnStatus.CONNECTING -> 1f
            else -> 0.78f
        },
        animationSpec = tween(260),
        label = "crestAlpha"
    )

    val crestScale by animateFloatAsState(
        targetValue = if (status == VpnStatus.CONNECTED) 1.04f else 1f,
        animationSpec = tween(260),
        label = "crestScale"
    )

    val infinite = rememberInfiniteTransition(label = "orbit")
    val spinDeg by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(950, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "spinDeg"
    )

    val statusDotColor = when (status) {
        VpnStatus.CONNECTED -> c.mint
        VpnStatus.CONNECTING -> c.blue
        VpnStatus.ERROR -> c.danger
        VpnStatus.DISCONNECTED -> c.muted
    }

    val statusLabel = when (status) {
        VpnStatus.CONNECTED -> "Подключено"
        VpnStatus.CONNECTING -> "Подключение..."
        VpnStatus.ERROR -> "Ошибка"
        VpnStatus.DISCONNECTED -> "Отключено"
    }

    val statusTextColor = when (status) {
        VpnStatus.CONNECTED -> c.mint2
        VpnStatus.CONNECTING -> c.blue
        VpnStatus.ERROR -> c.danger
        VpnStatus.DISCONNECTED -> c.muted
    }

    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Ultra-flat circular crest button + dashed orbit ring
        Box(
            modifier = Modifier
                .size(196.dp)
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    onClick = onToggle
                ),
            contentAlignment = Alignment.Center
        ) {
            Canvas(modifier = Modifier.size(196.dp)) {
                val strokePx = 1.5.dp.toPx()
                val inset = strokePx + 2.dp.toPx()
                if (status == VpnStatus.CONNECTING) {
                    rotate(spinDeg) {
                        drawArc(
                            color = c.blue,
                            startAngle = 0f,
                            sweepAngle = 275f,
                            useCenter = false,
                            style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round)
                        )
                    }
                } else {
                    val ringCol = when (status) {
                        VpnStatus.CONNECTED -> c.mint.copy(alpha = 0.55f)
                        VpnStatus.ERROR -> c.danger.copy(alpha = 0.55f)
                        else -> c.lineStrong.copy(alpha = 0.65f)
                    }
                    drawCircle(
                        color = ringCol,
                        radius = (size.minDimension / 2f) - inset,
                        style = Stroke(
                            width = strokePx,
                            pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 10f), 0f)
                        )
                    )
                }
            }

            // Soft active halo (only visible when connected / connecting / error)
            Box(
                modifier = Modifier
                    .size(182.dp)
                    .clip(CircleShape)
                    .background(haloColor),
                contentAlignment = Alignment.Center
            ) {
                // Main flat disc (168dp matching desktop proportions)
                Box(
                    modifier = Modifier
                        .size(168.dp)
                        .clip(CircleShape)
                        .background(c.surface)
                        .border(1.5.dp, discBorder, CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    val matrix = remember(crestSat) { ColorMatrix().apply { setToSaturation(crestSat) } }
                    Image(
                        painter = painterResource(id = R.drawable.brand_crest),
                        contentDescription = "AirlinesVPN",
                        colorFilter = ColorFilter.colorMatrix(matrix),
                        alpha = crestAlpha,
                        modifier = Modifier
                            .padding(bottom = 16.dp)
                            .size(78.dp)
                            .scale(crestScale)
                    )

                    Row(
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .padding(bottom = 17.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.5.dp)
                                .clip(CircleShape)
                                .background(statusDotColor)
                        )
                        Text(
                            text = statusLabel,
                            color = statusTextColor,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Calm cobalt #0D63F3 pill connect button (switches cleanly when connected)
        val btnBg = when (status) {
            VpnStatus.CONNECTED -> c.surface2
            VpnStatus.CONNECTING -> c.blue.copy(alpha = 0.85f)
            else -> c.blue
        }
        val btnFg = when (status) {
            VpnStatus.CONNECTED -> c.navy
            else -> Color.White
        }
        val btnText = when (status) {
            VpnStatus.CONNECTED -> "Отключить"
            VpnStatus.CONNECTING -> "Отменить"
            else -> "Подключить"
        }

        Button(
            onClick = onToggle,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = btnBg, contentColor = btnFg),
            elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp, pressedElevation = 0.dp),
            modifier = Modifier
                .widthIn(min = 212.dp)
                .height(46.dp)
                .then(
                    if (status == VpnStatus.CONNECTED) {
                        Modifier.border(1.dp, c.lineStrong, RoundedCornerShape(999.dp))
                    } else Modifier
                )
        ) {
            Icon(
                imageVector = Icons.Rounded.PowerSettingsNew,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.size(8.dp))
            Text(
                text = btnText,
                fontSize = 14.5.sp,
                fontWeight = FontWeight.Bold
            )
        }

        Spacer(modifier = Modifier.height(7.dp))

        Text(
            text = subtitle,
            color = c.muted,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium
        )
    }
}
