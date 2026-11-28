package com.airlinesvpn.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airlinesvpn.android.core.UpdatePhase
import com.airlinesvpn.android.core.UpdateState
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors

@Composable
fun TopUpdatePill(
    state: UpdateState,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val visible = state.phase in setOf(UpdatePhase.AVAILABLE, UpdatePhase.DOWNLOADING, UpdatePhase.READY)
    if (!visible) return

    val c = LocalAirlinesColors.current
    val bg = if (state.mandatory) c.dangerBg else c.blueSoft
    val fg = if (state.mandatory) c.danger else c.blue
    val label = when (state.phase) {
        UpdatePhase.DOWNLOADING -> "${state.percent}%"
        UpdatePhase.READY -> "Установить"
        else -> "v${state.version}"
    }

    Row(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(bg)
            .border(1.dp, fg.copy(alpha = 0.28f), RoundedCornerShape(999.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 9.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Icon(
            imageVector = Icons.Rounded.ArrowUpward,
            contentDescription = "Обновление",
            tint = fg,
            modifier = Modifier.size(13.dp)
        )
        Text(
            text = label,
            color = fg,
            fontSize = 11.sp,
            fontWeight = FontWeight.ExtraBold
        )
    }
}

@Composable
fun UpdateBanner(
    state: UpdateState,
    onDownload: () -> Unit,
    onInstall: () -> Unit,
    modifier: Modifier = Modifier
) {
    val show = state.phase in setOf(UpdatePhase.AVAILABLE, UpdatePhase.DOWNLOADING, UpdatePhase.READY)
    if (!show) return

    val c = LocalAirlinesColors.current
    val bg = if (state.mandatory) c.dangerBg else c.blueSoft
    val bd = if (state.mandatory) c.danger.copy(alpha = 0.30f) else c.blue.copy(alpha = 0.25f)
    val titleColor = if (state.mandatory) c.danger else c.navy

    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(bg)
            .border(1.dp, bd, RoundedCornerShape(14.dp))
            .padding(horizontal = 13.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Column(modifier = Modifier.weight(1f)) {
            val title = when (state.phase) {
                UpdatePhase.DOWNLOADING -> "Скачивание v${state.version} (${state.percent}%)..."
                UpdatePhase.READY -> "Обновление v${state.version} готово"
                else -> if (state.mandatory) "Обязательное обновление v${state.version}" else "Доступна версия v${state.version}"
            }
            Text(
                text = title,
                color = titleColor,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.ExtraBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            val sub = state.notes.firstOrNull().orEmpty().ifBlank { "Проверено подписью Ed25519 · SHA-256" }
            Text(
                text = sub,
                color = c.ink2,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (state.phase == UpdatePhase.DOWNLOADING) {
                Spacer(modifier = Modifier.height(6.dp))
                LinearProgressIndicator(
                    progress = { (state.percent / 100f).coerceIn(0f, 1f) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp)
                        .clip(RoundedCornerShape(999.dp)),
                    color = c.blue,
                    trackColor = c.line
                )
            }
        }

        if (state.phase == UpdatePhase.AVAILABLE) {
            Button(
                onClick = onDownload,
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = c.blue, contentColor = Color.White),
                elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text("Обновить", fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        } else if (state.phase == UpdatePhase.READY) {
            Button(
                onClick = onInstall,
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = c.mint, contentColor = Color.White),
                elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text("Установить", fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}
