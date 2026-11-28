package com.airlinesvpn.android.ui

import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Flight
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airlinesvpn.android.BuildConfig
import com.airlinesvpn.android.R
import com.airlinesvpn.android.core.AppSettings
import com.airlinesvpn.android.core.DiagnosticsReport
import com.airlinesvpn.android.core.InstalledAppItem
import com.airlinesvpn.android.core.SubscriptionData
import com.airlinesvpn.android.core.UpdatePhase
import com.airlinesvpn.android.core.UpdateState
import com.airlinesvpn.android.core.VpnProfile
import com.airlinesvpn.android.core.VpnRuntimeState
import com.airlinesvpn.android.core.VpnStatus
import com.airlinesvpn.android.ui.components.TopUpdatePill
import com.airlinesvpn.android.ui.components.UpdateBanner
import com.airlinesvpn.android.ui.screens.AuthScreen
import com.airlinesvpn.android.ui.screens.FlightScreen
import com.airlinesvpn.android.ui.screens.ProfileScreen
import com.airlinesvpn.android.ui.screens.RoutesScreen
import com.airlinesvpn.android.ui.screens.RulesScreen
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors

@Composable
fun AirlinesMainScreen(
    sub: SubscriptionData?,
    vpnState: VpnRuntimeState,
    settings: AppSettings,
    updateState: UpdateState,
    pings: Map<String, Int?>,
    logs: List<String>,
    installedApps: List<InstalledAppItem>,
    diagnostics: DiagnosticsReport?,
    clipboardUrl: String?,
    isAuthLoading: Boolean,
    authError: String,
    isRefreshingSub: Boolean,
    isTestingPings: Boolean,
    isRunningDiag: Boolean,
    snackbarHostState: SnackbarHostState,
    onLogin: (String) -> Unit,
    onScanQr: () -> Unit,
    onPasteClipboard: () -> String,
    onLogout: () -> Unit,
    onToggleVpn: () -> Unit,
    onSelectAndConnect: (VpnProfile) -> Unit,
    onUpdateSettings: (AppSettings) -> Unit,
    onRefreshSubscription: () -> Unit,
    onRunPingTest: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadUpdate: () -> Unit,
    onInstallUpdate: () -> Unit,
    onRunDiagnostics: () -> Unit,
    onCopyExitIp: (String) -> Unit,
    onCopySupportReport: () -> Unit,
    onClearLogs: () -> Unit,
    onOpenAlwaysOnSettings: () -> Unit,
    onOpenUrl: (String) -> Unit
) {
    val c = LocalAirlinesColors.current
    var activeTab by remember { mutableStateOf("flight") } // flight | routes | rules | profile

    Scaffold(
        containerColor = c.bg,
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
        topBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(c.surface)
                    .statusBarsPadding()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                        .padding(horizontal = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Image(
                            painter = painterResource(id = R.drawable.brand_crest),
                            contentDescription = "AirlinesVPN",
                            modifier = Modifier.size(24.dp)
                        )
                        Text(
                            text = "AirlinesVPN",
                            color = c.navy,
                            fontSize = 15.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .background(c.tint)
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        ) {
                            Text(
                                text = "v${BuildConfig.VERSION_NAME}",
                                color = c.ink2,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        TopUpdatePill(
                            state = updateState,
                            onClick = {
                                if (updateState.phase == UpdatePhase.READY) onInstallUpdate()
                                else if (updateState.phase == UpdatePhase.AVAILABLE) onDownloadUpdate()
                                else activeTab = "profile"
                            }
                        )

                        Box(
                            modifier = Modifier
                                .size(34.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(c.surface2)
                                .border(1.dp, c.line, RoundedCornerShape(10.dp))
                                .clickable { onUpdateSettings(settings.copy(darkTheme = !settings.darkTheme)) },
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = if (settings.darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                                contentDescription = "Сменить тему",
                                tint = c.ink2,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
                HorizontalDivider(color = c.line, thickness = 1.dp)
            }
        },
        bottomBar = {
            if (sub != null) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(c.surface)
                        .navigationBarsPadding()
                ) {
                    HorizontalDivider(color = c.line, thickness = 1.dp)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(62.dp)
                            .padding(horizontal = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceEvenly
                    ) {
                        BottomNavItem("Полёт", Icons.Rounded.Flight, activeTab == "flight", Modifier.weight(1f)) {
                            activeTab = "flight"
                        }
                        BottomNavItem("Маршруты", Icons.Rounded.Public, activeTab == "routes", Modifier.weight(1f)) {
                            activeTab = "routes"
                        }
                        BottomNavItem("Правила", Icons.Rounded.Tune, activeTab == "rules", Modifier.weight(1f)) {
                            activeTab = "rules"
                        }
                        BottomNavItem("Профиль", Icons.Rounded.Person, activeTab == "profile", Modifier.weight(1f)) {
                            activeTab = "profile"
                        }
                    }
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (updateState.phase in setOf(UpdatePhase.AVAILABLE, UpdatePhase.DOWNLOADING, UpdatePhase.READY)) {
                Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                    UpdateBanner(
                        state = updateState,
                        onDownload = onDownloadUpdate,
                        onInstall = onInstallUpdate
                    )
                }
            }

            if (sub == null) {
                AuthScreen(
                    clipboardUrl = clipboardUrl,
                    isLoading = isAuthLoading,
                    errorMessage = authError,
                    onLogin = onLogin,
                    onScanQr = onScanQr,
                    onPasteFromClipboard = onPasteClipboard,
                    onOpenUrl = onOpenUrl
                )
            } else {
                val selectedProfile = sub.profiles.firstOrNull { it.remark == settings.selectedRemark && !it.isStub }
                    ?: sub.profiles.firstOrNull { !it.isStub }
                    ?: sub.profiles.firstOrNull()

                when (activeTab) {
                    "routes" -> RoutesScreen(
                        profiles = sub.profiles,
                        selectedRemark = selectedProfile?.remark.orEmpty(),
                        activeRemark = vpnState.activeRemark,
                        isConnected = vpnState.status == VpnStatus.CONNECTED,
                        favorites = settings.favorites,
                        pings = pings,
                        isRefreshing = isRefreshingSub,
                        isTesting = isTestingPings,
                        onSelectAndConnect = { p ->
                            onSelectAndConnect(p)
                            activeTab = "flight"
                        },
                        onToggleFavorite = { remark ->
                            val next = if (remark in settings.favorites) settings.favorites - remark else settings.favorites + remark
                            onUpdateSettings(settings.copy(favorites = next))
                        },
                        onRefreshSubscription = onRefreshSubscription,
                        onRunPingTest = onRunPingTest
                    )

                    "rules" -> RulesScreen(
                        settings = settings,
                        installedApps = installedApps,
                        onUpdateSettings = onUpdateSettings
                    )

                    "profile" -> ProfileScreen(
                        sub = sub,
                        settings = settings,
                        updateState = updateState,
                        diagnostics = diagnostics,
                        isRunningDiag = isRunningDiag,
                        logs = logs,
                        onRefreshSubscription = onRefreshSubscription,
                        onLogout = onLogout,
                        onUpdateSettings = onUpdateSettings,
                        onOpenAlwaysOnSettings = onOpenAlwaysOnSettings,
                        onCheckUpdates = onCheckUpdates,
                        onDownloadUpdate = onDownloadUpdate,
                        onInstallUpdate = onInstallUpdate,
                        onRunDiagnostics = onRunDiagnostics,
                        onCopySupportReport = onCopySupportReport,
                        onClearLogs = onClearLogs,
                        onOpenUrl = onOpenUrl
                    )

                    else -> FlightScreen(
                        vpnState = vpnState,
                        selectedProfile = selectedProfile,
                        selectedPingMs = selectedProfile?.let { pings[it.remark] },
                        settings = settings,
                        stubWarning = sub.stubWarning,
                        onToggleVpn = onToggleVpn,
                        onOpenRoutes = { activeTab = "routes" },
                        onOpenAppsBypass = { activeTab = "rules" },
                        onToggleSplitRu = { onUpdateSettings(settings.copy(splitRu = it)) },
                        onToggleAntiDpi = { onUpdateSettings(settings.copy(antiDpi = if (it) "auto" else "off")) },
                        onToggleAdBlock = { onUpdateSettings(settings.copy(blockAds = it)) },
                        onCopyExitIp = onCopyExitIp
                    )
                }
            }
        }
    }
}

@Composable
private fun BottomNavItem(
    label: String,
    icon: ImageVector,
    active: Boolean,
    modifier: Modifier,
    onClick: () -> Unit
) {
    val c = LocalAirlinesColors.current
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(999.dp))
                .background(if (active) c.blueSoft else androidx.compose.ui.graphics.Color.Transparent)
                .padding(horizontal = 14.dp, vertical = 3.dp),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = if (active) c.blue else c.muted,
                modifier = Modifier.size(20.dp)
            )
        }
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = label,
            color = if (active) c.blue else c.muted,
            fontSize = 10.5.sp,
            fontWeight = if (active) FontWeight.ExtraBold else FontWeight.SemiBold
        )
    }
}
