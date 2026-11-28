package com.airlinesvpn.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.StarOutline
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import com.airlinesvpn.android.core.VpnProfile
import com.airlinesvpn.android.ui.components.FlagBadge
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors
import com.airlinesvpn.android.ui.theme.pingColorFor

@Composable
fun RoutesScreen(
    profiles: List<VpnProfile>,
    selectedRemark: String,
    activeRemark: String,
    isConnected: Boolean,
    favorites: Set<String>,
    pings: Map<String, Int?>,
    isRefreshing: Boolean,
    isTesting: Boolean,
    onSelectAndConnect: (VpnProfile) -> Unit,
    onToggleFavorite: (String) -> Unit,
    onRefreshSubscription: () -> Unit,
    onRunPingTest: () -> Unit
) {
    val c = LocalAirlinesColors.current
    var filter by remember { mutableStateOf("all") } // all | best | lte | ai
    var query by remember { mutableStateOf("") }

    val filtered = remember(profiles, filter, query, favorites, pings) {
        val q = query.trim().lowercase()
        val base = profiles.filter { p ->
            val matchesQuery = q.isEmpty() ||
                p.remark.lowercase().contains(q) ||
                p.desc.lowercase().contains(q) ||
                p.geoCode.lowercase().contains(q)
            val matchesFilter = when (filter) {
                "lte" -> p.category == "lte" || p.geoCode == "LTE"
                "ai" -> p.geoCode == "AI"
                else -> true
            }
            matchesQuery && matchesFilter
        }

        if (filter == "best") {
            base.sortedWith(
                compareBy<VpnProfile> { pings[it.remark] == null }
                    .thenBy { pings[it.remark] ?: Int.MAX_VALUE }
            )
        } else {
            base.sortedByDescending { it.remark in favorites }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Toolbar matching Desktop v2.1.2: filter pills + icon-only Refresh + compact Bolt Test
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilterChipPill("Все", filter == "all") { filter = "all" }
                FilterChipPill("Лучшие", filter == "best") { filter = "best" }
                FilterChipPill("LTE", filter == "lte") { filter = "lte" }
                FilterChipPill("AI", filter == "ai") { filter = "ai" }
            }

            // Icon-only Refresh button
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(c.surface)
                    .border(1.dp, c.line, RoundedCornerShape(10.dp))
                    .clickable(enabled = !isRefreshing, onClick = onRefreshSubscription),
                contentAlignment = Alignment.Center
            ) {
                if (isRefreshing) {
                    CircularProgressIndicator(color = c.blue, strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                } else {
                    Icon(
                        imageVector = Icons.Rounded.Refresh,
                        contentDescription = "Обновить подписку",
                        tint = c.navy,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }

            // Compact Bolt Ping Test button
            Row(
                modifier = Modifier
                    .height(34.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (isTesting) c.blueSoft else c.surface)
                    .border(1.dp, if (isTesting) c.blue.copy(alpha = 0.35f) else c.line, RoundedCornerShape(10.dp))
                    .clickable(enabled = !isTesting, onClick = onRunPingTest)
                    .padding(horizontal = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (isTesting) {
                    CircularProgressIndicator(color = c.blue, strokeWidth = 2.dp, modifier = Modifier.size(13.dp))
                } else {
                    Icon(
                        imageVector = Icons.Rounded.Bolt,
                        contentDescription = null,
                        tint = c.blue,
                        modifier = Modifier.size(15.dp)
                    )
                }
                Text(
                    text = "Тест",
                    color = if (isTesting) c.blue else c.navy,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        // Compact search bar
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Поиск страны или маршрута...", fontSize = 13.sp, color = c.muted) },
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

        // Server list
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            contentPadding = PaddingValues(bottom = 12.dp)
        ) {
            items(filtered, key = { it.remark }) { profile ->
                val isSelected = profile.remark == selectedRemark
                val isActiveNow = isConnected && profile.remark == activeRemark
                val isFav = profile.remark in favorites
                val pingMs = pings[profile.remark]

                val borderCol = when {
                    isActiveNow -> c.mint
                    isSelected -> c.blue
                    else -> c.line
                }
                val bgCol = when {
                    isActiveNow -> c.mintBg.copy(alpha = 0.45f)
                    isSelected -> c.blueSoft.copy(alpha = 0.55f)
                    else -> c.surface
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(15.dp))
                        .background(bgCol)
                        .border(if (isSelected || isActiveNow) 1.3.dp else 1.dp, borderCol, RoundedCornerShape(15.dp))
                        .clickable { onSelectAndConnect(profile) }
                        .padding(horizontal = 12.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(11.dp)
                ) {
                    FlagBadge(geoCode = profile.geoCode)

                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = profile.displayTitle(),
                            color = c.navy,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = profile.shortSubtitle(),
                            color = c.muted,
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    if (pingMs != null) {
                        Text(
                            text = "$pingMs мс",
                            color = pingColorFor(pingMs, c),
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Bold
                        )
                    } else if (pings.containsKey(profile.remark)) {
                        Text(
                            text = "—",
                            color = c.muted,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }

                    Box(
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onToggleFavorite(profile.remark) },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (isFav) Icons.Rounded.Star else Icons.Rounded.StarOutline,
                            contentDescription = "Избранное",
                            tint = if (isFav) Color(0xFFF59E0B) else c.muted,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun FilterChipPill(label: String, active: Boolean, onClick: () -> Unit) {
    val c = LocalAirlinesColors.current
    Box(
        modifier = Modifier
            .height(34.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(if (active) c.navy else c.surface)
            .border(1.dp, if (active) Color.Transparent else c.line, RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = if (active) c.btnInk else c.ink2,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold
        )
    }
}
