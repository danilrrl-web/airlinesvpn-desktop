package com.airlinesvpn.android.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airlinesvpn.android.core.AppSettings
import com.airlinesvpn.android.core.VpnProfile
import com.airlinesvpn.android.core.VpnRuntimeState
import com.airlinesvpn.android.core.VpnStatus
import com.airlinesvpn.android.ui.components.CrestHero
import com.airlinesvpn.android.ui.components.FlagBadge
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors
import com.airlinesvpn.android.ui.theme.pingColorFor
import kotlinx.coroutines.delay
import java.util.Locale

@Composable
fun FlightScreen(
    vpnState: VpnRuntimeState,
    selectedProfile: VpnProfile?,
    selectedPingMs: Int?,
    settings: AppSettings,
    stubWarning: String,
    onToggleVpn: () -> Unit,
    onOpenRoutes: () -> Unit,
    onOpenAppsBypass: () -> Unit,
    onToggleSplitRu: (Boolean) -> Unit,
    onToggleAntiDpi: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onCopyExitIp: (String) -> Unit
) {
    val c = LocalAirlinesColors.current

    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(vpnState.status, vpnState.connectedAtMs) {
        if (vpnState.status == VpnStatus.CONNECTED && vpnState.connectedAtMs > 0L) {
            while (true) {
                nowMs = System.currentTimeMillis()
                delay(1000L)
            }
        }
    }

    val heroSubtitle = when (vpnState.status) {
        VpnStatus.CONNECTED -> {
            val sec = ((nowMs - vpnState.connectedAtMs).coerceAtLeast(0L)) / 1000L
            val h = sec / 3600L
            val m = (sec % 3600L) / 60L
            val s = sec % 60L
            String.format(Locale.US, "%02d:%02d:%02d · Защищённый TUN", h, m, s)
        }
        VpnStatus.CONNECTING -> "Установка шифрованного туннеля..."
        VpnStatus.ERROR -> vpnState.lastError.ifBlank { "Не удалось подключиться" }
        VpnStatus.DISCONNECTED -> "Готов к подключению"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (stubWarning.isNotBlank()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(13.dp))
                    .background(c.warm)
                    .border(1.dp, c.warmBorder, RoundedCornerShape(13.dp))
                    .padding(horizontal = 12.dp, vertical = 9.dp)
            ) {
                Text(
                    text = stubWarning,
                    color = c.warmInk,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        if (vpnState.status == VpnStatus.ERROR && vpnState.lastError.isNotBlank()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(13.dp))
                    .background(c.dangerBg)
                    .border(1.dp, c.danger.copy(alpha = 0.28f), RoundedCornerShape(13.dp))
                    .padding(horizontal = 12.dp, vertical = 9.dp)
            ) {
                Text(
                    text = vpnState.lastError,
                    color = c.danger,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        // Main focal Porcelain card (mirrors Desktop right canvas)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(22.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(22.dp))
                .padding(horizontal = 16.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            // Optional compact Exit IP pill when connected
            val exit = vpnState.exitInfo
            if (vpnState.status == VpnStatus.CONNECTED && exit != null) {
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(c.surface2)
                        .border(1.dp, c.line, RoundedCornerShape(999.dp))
                        .clickable { onCopyExitIp(exit.ip) }
                        .padding(horizontal = 11.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text("IP", color = c.muted, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                    Text(exit.ip, color = c.blue, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                    if (exit.countryCode.isNotBlank()) {
                        Text("· ${exit.countryCode}", color = c.ink2, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    }
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = "Скопировать IP",
                        tint = c.muted,
                        modifier = Modifier.size(12.dp)
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
            }

            CrestHero(
                status = vpnState.status,
                subtitle = heroSubtitle,
                onToggle = onToggleVpn
            )

            Spacer(modifier = Modifier.height(14.dp))

            // Minimalist Ping / Down / Up telemetry strip + sparkline
            val displayPing = vpnState.activePingMs ?: selectedPingMs
            val downMbps = (vpnState.traffic.downBps * 8f) / 1_000_000f
            val upMbps = (vpnState.traffic.upBps * 8f) / 1_000_000f

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(c.surface2)
                    .border(1.dp, c.line, RoundedCornerShape(14.dp))
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                TelemetryMetric(
                    label = "Пинг",
                    value = if (displayPing != null) "$displayPing мс" else "—",
                    valueColor = pingColorFor(displayPing, c)
                )
                TelemetryMetric(
                    label = "Загрузка",
                    value = String.format(Locale.US, "↓ %.1f Мбит", downMbps),
                    valueColor = c.navy
                )
                TelemetryMetric(
                    label = "Отдача",
                    value = String.format(Locale.US, "↑ %.1f Мбит", upMbps),
                    valueColor = c.ink2
                )
            }

            if (vpnState.status == VpnStatus.CONNECTED && vpnState.traffic.historyDownMbps.size >= 2) {
                Spacer(modifier = Modifier.height(8.dp))
                SpeedSparkline(
                    points = vpnState.traffic.historyDownMbps,
                    strokeColor = c.mint,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(26.dp)
                        .padding(horizontal = 4.dp)
                )
            }
        }

        // Selected Route Card (tap to change server)
        if (selectedProfile != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(c.surface)
                    .border(1.dp, c.line, RoundedCornerShape(16.dp))
                    .clickable(onClick = onOpenRoutes)
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                FlagBadge(geoCode = selectedProfile.geoCode, width = 36.dp, height = 24.dp)
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = selectedProfile.displayTitle(),
                        color = c.navy,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.ExtraBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = selectedProfile.shortSubtitle(),
                        color = c.muted,
                        fontSize = 11.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                val pingVal = vpnState.activePingMs ?: selectedPingMs
                if (pingVal != null) {
                    Text(
                        text = "$pingVal мс",
                        color = pingColorFor(pingVal, c),
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
                Icon(
                    imageVector = Icons.Rounded.ChevronRight,
                    contentDescription = "Выбрать маршрут",
                    tint = c.muted,
                    modifier = Modifier.size(20.dp)
                )
            }
        }

        // Quick Protection 2x2 Grid (matches Desktop v2.1.2)
        Text(
            text = "БЫСТРАЯ ЗАЩИТА",
            color = c.muted,
            fontSize = 10.5.sp,
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = 0.7.sp,
            modifier = Modifier.padding(start = 4.dp, top = 2.dp)
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            QuickToggleTile(
                title = "РФ напрямую",
                subtitle = "Госуслуги, банки",
                checked = settings.splitRu,
                onCheckedChange = onToggleSplitRu,
                modifier = Modifier.weight(1f)
            )
            QuickToggleTile(
                title = "Анти-DPI",
                subtitle = if (settings.antiDpi == "off") "Отключён" else "Фрагментация",
                checked = settings.antiDpi != "off",
                onCheckedChange = onToggleAntiDpi,
                modifier = Modifier.weight(1f)
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            QuickToggleTile(
                title = "AdBlock DNS",
                subtitle = "Без рекламы",
                checked = settings.blockAds,
                onCheckedChange = onToggleAdBlock,
                modifier = Modifier.weight(1f)
            )
            // 4th tile: Per-App Bypass shortcut
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(14.dp))
                    .background(c.surface)
                    .border(1.dp, c.line, RoundedCornerShape(14.dp))
                    .clickable(onClick = onOpenAppsBypass)
                    .padding(horizontal = 12.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Приложения",
                        color = c.navy,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1
                    )
                    Text(
                        text = "Напрямую: ${settings.bypassedPackages.size}",
                        color = c.blue,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1
                    )
                }
                Icon(
                    imageVector = Icons.Rounded.ChevronRight,
                    contentDescription = null,
                    tint = c.muted,
                    modifier = Modifier.size(18.dp)
                )
            }
        }

        Spacer(modifier = Modifier.height(6.dp))
    }
}

@Composable
private fun TelemetryMetric(label: String, value: String, valueColor: Color) {
    val c = LocalAirlinesColors.current
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(text = label, color = c.muted, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
        Spacer(modifier = Modifier.height(2.dp))
        Text(text = value, color = valueColor, fontSize = 12.5.sp, fontWeight = FontWeight.ExtraBold)
    }
}

@Composable
private fun QuickToggleTile(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val c = LocalAirlinesColors.current
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(c.surface)
            .border(1.dp, c.line, RoundedCornerShape(14.dp))
            .clickable { onCheckedChange(!checked) }
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 6.dp)) {
            Text(
                text = title,
                color = c.navy,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = subtitle,
                color = c.muted,
                fontSize = 10.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = c.blue,
                uncheckedThumbColor = Color.White,
                uncheckedTrackColor = c.lineStrong,
                uncheckedBorderColor = Color.Transparent
            )
        )
    }
}

@Composable
private fun SpeedSparkline(
    points: List<Float>,
    strokeColor: Color,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier) {
        if (points.size < 2) return@Canvas
        val maxVal = (points.maxOrNull() ?: 1f).coerceAtLeast(1f)
        val stepX = size.width / (points.size - 1).coerceAtLeast(1)
        val path = Path()
        points.forEachIndexed { idx, v ->
            val x = idx * stepX
            val y = size.height - ((v / maxVal).coerceIn(0f, 1f) * (size.height - 4f)) - 2f
            if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        drawPath(
            path = path,
            color = strokeColor,
            style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
    }
}
