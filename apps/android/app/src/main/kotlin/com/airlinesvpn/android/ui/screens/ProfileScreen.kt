package com.airlinesvpn.android.ui.screens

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
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airlinesvpn.android.BuildConfig
import com.airlinesvpn.android.core.AppSettings
import com.airlinesvpn.android.core.DiagnosticsReport
import com.airlinesvpn.android.core.SubscriptionData
import com.airlinesvpn.android.core.UpdatePhase
import com.airlinesvpn.android.core.UpdateState
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors

@Composable
fun ProfileScreen(
    sub: SubscriptionData,
    settings: AppSettings,
    updateState: UpdateState,
    diagnostics: DiagnosticsReport?,
    isRunningDiag: Boolean,
    logs: List<String>,
    onRefreshSubscription: () -> Unit,
    onLogout: () -> Unit,
    onUpdateSettings: (AppSettings) -> Unit,
    onOpenAlwaysOnSettings: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadUpdate: () -> Unit,
    onInstallUpdate: () -> Unit,
    onRunDiagnostics: () -> Unit,
    onCopySupportReport: () -> Unit,
    onClearLogs: () -> Unit,
    onOpenUrl: (String) -> Unit
) {
    val c = LocalAirlinesColors.current
    var confirmLogout by remember { mutableStateOf(false) }
    var showLogs by remember { mutableStateOf(false) }

    val daysLeft = sub.userinfo.daysLeft()
    val statusText = when {
        daysLeft == null -> "Активна"
        daysLeft == 0 -> "Истекла"
        else -> "Активна · $daysLeft дн."
    }
    val progress = when {
        daysLeft == null -> 1f
        daysLeft <= 0 -> 0.04f
        else -> (daysLeft / 365f).coerceIn(0.08f, 1f)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Boarding-pass subscription card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(20.dp))
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text(sub.title, color = c.navy, fontSize = 16.sp, fontWeight = FontWeight.ExtraBold)
                    Text("Маршрутов в подписке: ${sub.profiles.size}", color = c.muted, fontSize = 11.5.sp)
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(if (daysLeft == 0) c.dangerBg else c.mintBg)
                        .padding(horizontal = 10.dp, vertical = 5.dp)
                ) {
                    Text(
                        text = statusText,
                        color = if (daysLeft == 0) c.danger else c.mint2,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                }
            }

            LinearProgressIndicator(
                progress = { progress },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(999.dp)),
                color = c.blue,
                trackColor = c.line
            )

            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                SecurityTag(if (sub.ed25519Verified) "Ed25519 ✓" else "HTTPS ✓", c.mint2, c.mintBg)
                SecurityTag("HWID ✓", c.blue, c.blueSoft)
                SecurityTag("Xray v26.11.9", c.ink2, c.tint)
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { onOpenUrl("https://t.me/AirlinesVPNbot") },
                    shape = RoundedCornerShape(11.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = c.blue, contentColor = Color.White),
                    elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp),
                    modifier = Modifier.weight(1f).height(40.dp)
                ) {
                    Text("Продлить", fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                }
                OutlinedButton(
                    onClick = { onOpenUrl("https://airlinesvpn.com/cabinet") },
                    shape = RoundedCornerShape(11.dp),
                    modifier = Modifier.weight(1f).height(40.dp)
                ) {
                    Text("Кабинет", color = c.navy, fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = onRefreshSubscription,
                    shape = RoundedCornerShape(11.dp),
                    modifier = Modifier.weight(1f).height(38.dp)
                ) {
                    Text("Обновить список", color = c.ink2, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
                OutlinedButton(
                    onClick = {
                        if (confirmLogout) {
                            confirmLogout = false
                            onLogout()
                        } else {
                            confirmLogout = true
                        }
                    },
                    shape = RoundedCornerShape(11.dp),
                    modifier = Modifier.weight(1f).height(38.dp)
                ) {
                    Text(
                        text = if (confirmLogout) "Точно выйти?" else "Выйти",
                        color = c.danger,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }

        // Settings & Android Security Card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(18.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("Настройки и система", color = c.navy, fontSize = 13.5.sp, fontWeight = FontWeight.ExtraBold)

            SettingSwitchRow(
                title = "Тёмная тема «Ночной полёт»",
                subtitle = "Контрастная авиационная палитра",
                checked = settings.darkTheme,
                onCheckedChange = { onUpdateSettings(settings.copy(darkTheme = it)) }
            )

            SettingSwitchRow(
                title = "Автозапуск при включении",
                subtitle = "Подключать VPN после перезагрузки",
                checked = settings.autoConnectOnBoot,
                onCheckedChange = { onUpdateSettings(settings.copy(autoConnectOnBoot = it)) }
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(c.surface2)
                    .clickable(onClick = onOpenAlwaysOnSettings)
                    .padding(horizontal = 12.dp, vertical = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Security, contentDescription = null, tint = c.blue, modifier = Modifier.size(19.dp))
                    Column {
                        Text("Always-On VPN и Kill Switch", color = c.navy, fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                        Text("Системная защита от утечек в настройках Android", color = c.muted, fontSize = 10.5.sp)
                    }
                }
                Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = c.muted, modifier = Modifier.size(18.dp))
            }
        }

        // App Updates Card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(18.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text("Обновления приложения", color = c.navy, fontSize = 13.5.sp, fontWeight = FontWeight.ExtraBold)
                    val stText = when (updateState.phase) {
                        UpdatePhase.CHECKING -> "Проверяем обновления..."
                        UpdatePhase.AVAILABLE -> "Доступна версия v${updateState.version}"
                        UpdatePhase.DOWNLOADING -> "Скачивание ${updateState.percent}%..."
                        UpdatePhase.READY -> "v${updateState.version} готова к установке"
                        UpdatePhase.UP_TO_DATE -> "Установлена актуальная версия v${BuildConfig.VERSION_NAME}"
                        UpdatePhase.ERROR -> updateState.error.ifBlank { "Ошибка проверки" }
                        UpdatePhase.IDLE -> "Текущая версия v${BuildConfig.VERSION_NAME}"
                    }
                    Text(stText, color = c.muted, fontSize = 11.5.sp)
                }

                when (updateState.phase) {
                    UpdatePhase.AVAILABLE -> {
                        Button(
                            onClick = onDownloadUpdate,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = c.blue, contentColor = Color.White),
                            elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp)
                        ) {
                            Text("Скачать", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                    UpdatePhase.READY -> {
                        Button(
                            onClick = onInstallUpdate,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = c.mint, contentColor = Color.White),
                            elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp)
                        ) {
                            Text("Установить", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                    else -> {
                        OutlinedButton(
                            onClick = onCheckUpdates,
                            enabled = updateState.phase != UpdatePhase.CHECKING && updateState.phase != UpdatePhase.DOWNLOADING,
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("Проверить", color = c.navy, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }

        // Diagnostics & Redacted Logs Card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(18.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text("Диагностика и журнал", color = c.navy, fontSize = 13.5.sp, fontWeight = FontWeight.ExtraBold)
                Button(
                    onClick = onRunDiagnostics,
                    enabled = !isRunningDiag,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = c.blueSoft, contentColor = c.blue),
                    elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp)
                ) {
                    if (isRunningDiag) {
                        CircularProgressIndicator(color = c.blue, strokeWidth = 2.dp, modifier = Modifier.size(14.dp))
                    } else {
                        Text("Проверить связь", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }

            if (diagnostics != null) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    diagnostics.checks.forEach { chk ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(c.surface2)
                                .padding(horizontal = 10.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                Icon(
                                    imageVector = if (chk.ok) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                                    contentDescription = null,
                                    tint = if (chk.ok) c.mint else c.danger,
                                    modifier = Modifier.size(16.dp)
                                )
                                Text(chk.label, color = c.ink, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                            Text(chk.detail, color = if (chk.ok) c.mint2 else c.danger, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { showLogs = !showLogs },
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f).height(36.dp)
                ) {
                    Text(if (showLogs) "Скрыть логи" else "Показать логи (${logs.size})", color = c.ink2, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                }
                OutlinedButton(
                    onClick = onCopySupportReport,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f).height(36.dp)
                ) {
                    Text("Отчёт поддержке", color = c.navy, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                }
            }

            if (showLogs) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(c.logBg)
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(3.dp)
                ) {
                    val tail = logs.takeLast(35)
                    if (tail.isEmpty()) {
                        Text("Журнал пуст", color = c.logInk.copy(alpha = 0.7f), fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    } else {
                        tail.forEach { line ->
                            Text(line, color = c.logInk, fontSize = 10.5.sp, fontFamily = FontFamily.Monospace, lineHeight = 14.sp)
                        }
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Очистить журнал",
                        color = c.blue,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.clickable(onClick = onClearLogs)
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
private fun SecurityTag(text: String, fg: Color, bg: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(7.dp))
            .background(bg)
            .padding(horizontal = 8.dp, vertical = 4.dp)
    ) {
        Text(text = text, color = fg, fontSize = 10.5.sp, fontWeight = FontWeight.ExtraBold)
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    val c = LocalAirlinesColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, color = c.navy, fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
            Text(subtitle, color = c.muted, fontSize = 10.5.sp)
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
