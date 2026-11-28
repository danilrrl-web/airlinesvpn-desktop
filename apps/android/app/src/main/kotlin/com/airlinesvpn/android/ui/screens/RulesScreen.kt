package com.airlinesvpn.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airlinesvpn.android.core.AppSettings
import com.airlinesvpn.android.core.InstalledAppItem
import com.airlinesvpn.android.core.XrayConfigBuilder
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors

@Composable
fun RulesScreen(
    settings: AppSettings,
    installedApps: List<InstalledAppItem>,
    onUpdateSettings: (AppSettings) -> Unit
) {
    val c = LocalAirlinesColors.current
    var subTab by remember { mutableStateOf("apps") } // apps | domains | dns

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Sub-tab switcher
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(c.surface2)
                .border(1.dp, c.line, RoundedCornerShape(12.dp))
                .padding(3.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            SubTabBtn("Приложения", subTab == "apps", Modifier.weight(1f)) { subTab = "apps" }
            SubTabBtn("Домены", subTab == "domains", Modifier.weight(1f)) { subTab = "domains" }
            SubTabBtn("DNS и DPI", subTab == "dns", Modifier.weight(1f)) { subTab = "dns" }
        }

        when (subTab) {
            "apps" -> PerAppBypassPane(
                settings = settings,
                installedApps = installedApps,
                onUpdateSettings = onUpdateSettings
            )
            "domains" -> CustomDomainsPane(
                settings = settings,
                onUpdateSettings = onUpdateSettings
            )
            else -> DnsAndDpiPane(
                settings = settings,
                onUpdateSettings = onUpdateSettings
            )
        }
    }
}

@Composable
private fun SubTabBtn(label: String, active: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val c = LocalAirlinesColors.current
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(9.dp))
            .background(if (active) c.surface else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(vertical = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = if (active) c.navy else c.muted,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold
        )
    }
}

@Composable
private fun PerAppBypassPane(
    settings: AppSettings,
    installedApps: List<InstalledAppItem>,
    onUpdateSettings: (AppSettings) -> Unit
) {
    val c = LocalAirlinesColors.current
    var search by remember { mutableStateOf("") }

    val filtered = remember(installedApps, search, settings.bypassedPackages) {
        val q = search.trim().lowercase()
        installedApps
            .filter { q.isEmpty() || it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
            .sortedWith(
                compareByDescending<InstalledAppItem> { it.packageName in settings.bypassedPackages }
                    .thenByDescending { it.isRuPreset }
                    .thenBy { it.label.lowercase() }
            )
    }

    Column(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = "Отмеченные приложения идут напрямую мимо VPN (банки, Госуслуги, маркетплейсы). Изменения применяются при переподключении.",
            color = c.muted,
            fontSize = 11.5.sp
        )

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = {
                    val merged = settings.bypassedPackages + AppSettings.DEFAULT_RU_BYPASS_PACKAGES
                    onUpdateSettings(settings.copy(bypassedPackages = merged))
                },
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = c.blueSoft, contentColor = c.blue),
                elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp),
                modifier = Modifier.weight(1f).height(38.dp)
            ) {
                Text("Банки и сервисы РФ", fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
            OutlinedButton(
                onClick = { onUpdateSettings(settings.copy(bypassedPackages = emptySet())) },
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.height(38.dp)
            ) {
                Text("Сбросить", color = c.ink2, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        }

        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            placeholder = { Text("Найти приложение...", fontSize = 13.sp, color = c.muted) },
            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = c.muted, modifier = Modifier.size(18.dp)) },
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = c.blue,
                unfocusedBorderColor = c.line,
                focusedContainerColor = c.surface,
                unfocusedContainerColor = c.surface,
                focusedTextColor = c.ink,
                unfocusedTextColor = c.ink
            ),
            modifier = Modifier.fillMaxWidth()
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(6.dp),
            contentPadding = PaddingValues(bottom = 12.dp)
        ) {
            items(filtered, key = { it.packageName }) { app ->
                val bypassed = app.packageName in settings.bypassedPackages
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(13.dp))
                        .background(c.surface)
                        .border(1.dp, if (bypassed) c.mint.copy(alpha = 0.35f) else c.line, RoundedCornerShape(13.dp))
                        .clickable {
                            val next = if (bypassed) settings.bypassedPackages - app.packageName else settings.bypassedPackages + app.packageName
                            onUpdateSettings(settings.copy(bypassedPackages = next))
                        }
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = app.label,
                            color = c.navy,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = if (bypassed) "Напрямую без VPN" else "Через VPN · ${app.packageName}",
                            color = if (bypassed) c.mint2 else c.muted,
                            fontSize = 10.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Switch(
                        checked = bypassed,
                        onCheckedChange = { on ->
                            val next = if (on) settings.bypassedPackages + app.packageName else settings.bypassedPackages - app.packageName
                            onUpdateSettings(settings.copy(bypassedPackages = next))
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = c.mint,
                            uncheckedThumbColor = Color.White,
                            uncheckedTrackColor = c.lineStrong,
                            uncheckedBorderColor = Color.Transparent
                        )
                    )
                }
            }
        }
    }
}

@Composable
private fun CustomDomainsPane(
    settings: AppSettings,
    onUpdateSettings: (AppSettings) -> Unit
) {
    val c = LocalAirlinesColors.current
    var input by remember { mutableStateOf("") }
    var target by remember { mutableStateOf("proxy") } // proxy | direct | block

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(16.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("Добавить домен или IP", color = c.navy, fontSize = 13.sp, fontWeight = FontWeight.Bold)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                SmallChoicePill("Через VPN", target == "proxy") { target = "proxy" }
                SmallChoicePill("Напрямую", target == "direct") { target = "direct" }
                SmallChoicePill("Блок", target == "block") { target = "block" }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = input,
                    onValueChange = { input = it },
                    placeholder = { Text("example.com или 1.2.3.4", fontSize = 12.5.sp, color = c.muted) },
                    singleLine = true,
                    shape = RoundedCornerShape(11.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = c.blue,
                        unfocusedBorderColor = c.lineStrong,
                        focusedContainerColor = c.surface2,
                        unfocusedContainerColor = c.surface2,
                        focusedTextColor = c.ink,
                        unfocusedTextColor = c.ink
                    ),
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = {
                        val v = input.trim().lowercase()
                        if (v.isNotEmpty()) {
                            val next = when (target) {
                                "direct" -> settings.copy(customDirect = (settings.customDirect + v).distinct())
                                "block" -> settings.copy(customBlock = (settings.customBlock + v).distinct())
                                else -> settings.copy(customProxy = (settings.customProxy + v).distinct())
                            }
                            onUpdateSettings(next)
                            input = ""
                        }
                    },
                    shape = RoundedCornerShape(11.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = c.blue, contentColor = Color.White),
                    modifier = Modifier.height(50.dp)
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = "Добавить")
                }
            }
        }

        RuleGroupCard("Всегда через VPN", settings.customProxy, c.blue) { item ->
            onUpdateSettings(settings.copy(customProxy = settings.customProxy - item))
        }
        RuleGroupCard("Всегда напрямую", settings.customDirect, c.mint2) { item ->
            onUpdateSettings(settings.copy(customDirect = settings.customDirect - item))
        }
        RuleGroupCard("Блокировать", settings.customBlock, c.danger) { item ->
            onUpdateSettings(settings.copy(customBlock = settings.customBlock - item))
        }
    }
}

@Composable
private fun RuleGroupCard(
    title: String,
    items: List<String>,
    accent: Color,
    onRemove: (String) -> Unit
) {
    val c = LocalAirlinesColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(15.dp))
            .background(c.surface)
            .border(1.dp, c.line, RoundedCornerShape(15.dp))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text("$title (${items.size})", color = accent, fontSize = 12.5.sp, fontWeight = FontWeight.ExtraBold)
        if (items.isEmpty()) {
            Text("Список пуст", color = c.muted, fontSize = 12.sp)
        } else {
            items.forEach { entry ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(c.surface2)
                        .padding(horizontal = 10.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(entry, color = c.ink, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
                    Icon(
                        imageVector = Icons.Rounded.Close,
                        contentDescription = "Удалить",
                        tint = c.muted,
                        modifier = Modifier
                            .size(18.dp)
                            .clickable { onRemove(entry) }
                    )
                }
            }
        }
    }
}

@Composable
private fun DnsAndDpiPane(
    settings: AppSettings,
    onUpdateSettings: (AppSettings) -> Unit
) {
    val c = LocalAirlinesColors.current
    var customDnsText by remember(settings.customDns) { mutableStateOf(settings.customDns) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // DNS presets card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(16.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("DNS-сервер внутри туннеля", color = c.navy, fontSize = 13.5.sp, fontWeight = FontWeight.Bold)
            val presets = listOf(
                "auto" to "Авто · Cloudflare (1.1.1.1)",
                "adguard" to "AdGuard DoH (блокировка рекламы)",
                "cloudflare-doh" to "Cloudflare DoH (шифрованный)",
                "google" to "Google DoH (8.8.8.8)",
                "quad9" to "Quad9 DoH (безопасность)",
                "custom" to "Свой DNS (IPv4 или https://...)"
            )
            presets.forEach { (id, label) ->
                val selected = settings.dnsPreset == id
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(11.dp))
                        .background(if (selected) c.blueSoft else c.surface2)
                        .border(1.dp, if (selected) c.blue.copy(alpha = 0.4f) else c.line, RoundedCornerShape(11.dp))
                        .clickable { onUpdateSettings(settings.copy(dnsPreset = id)) }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = label,
                        color = if (selected) c.blue else c.ink,
                        fontSize = 12.5.sp,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium
                    )
                    if (selected) {
                        Text("✓", color = c.blue, fontSize = 13.sp, fontWeight = FontWeight.ExtraBold)
                    }
                }
            }

            if (settings.dnsPreset == "custom") {
                val isValid = customDnsText.isBlank() || XrayConfigBuilder.isValidCustomDns(customDnsText)
                OutlinedTextField(
                    value = customDnsText,
                    onValueChange = {
                        customDnsText = it
                        if (XrayConfigBuilder.isValidCustomDns(it)) {
                            onUpdateSettings(settings.copy(customDns = it.trim()))
                        }
                    },
                    placeholder = { Text("https://dns.quad9.net/dns-query", fontSize = 12.sp, color = c.muted) },
                    isError = !isValid,
                    singleLine = true,
                    shape = RoundedCornerShape(11.dp),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        // Anti-DPI selector card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(16.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("Анти-DPI (обход ТСПУ)", color = c.navy, fontSize = 13.5.sp, fontWeight = FontWeight.Bold)
            Text(
                text = "Фрагментация TLS/Reality ClientHello (Xray finalmask) для стабильного обхода блокировок.",
                color = c.muted,
                fontSize = 11.5.sp
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SmallChoicePill("Авто", settings.antiDpi == "auto", Modifier.weight(1f)) {
                    onUpdateSettings(settings.copy(antiDpi = "auto"))
                }
                SmallChoicePill("Всегда", settings.antiDpi == "fragment", Modifier.weight(1f)) {
                    onUpdateSettings(settings.copy(antiDpi = "fragment"))
                }
                SmallChoicePill("Выкл", settings.antiDpi == "off", Modifier.weight(1f)) {
                    onUpdateSettings(settings.copy(antiDpi = "off"))
                }
            }
        }
    }
}

@Composable
private fun SmallChoicePill(label: String, active: Boolean, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val c = LocalAirlinesColors.current
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(9.dp))
            .background(if (active) c.blue else c.surface2)
            .border(1.dp, if (active) Color.Transparent else c.line, RoundedCornerShape(9.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = if (active) Color.White else c.ink2,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold
        )
    }
}
