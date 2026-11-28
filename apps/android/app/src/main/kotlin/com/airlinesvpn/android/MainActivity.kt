package com.airlinesvpn.android

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.airlinesvpn.android.core.ApkUpdater
import com.airlinesvpn.android.core.AppSettings
import com.airlinesvpn.android.core.DiagnosticsReport
import com.airlinesvpn.android.core.InstalledAppItem
import com.airlinesvpn.android.core.SubscriptionData
import com.airlinesvpn.android.core.SubscriptionManager
import com.airlinesvpn.android.core.VpnProfile
import com.airlinesvpn.android.core.VpnStatus
import com.airlinesvpn.android.core.XrayConfigBuilder
import com.airlinesvpn.android.ui.AirlinesMainScreen
import com.airlinesvpn.android.ui.theme.AirlinesTheme
import com.airlinesvpn.android.vpn.AirlinesVpnService
import com.airlinesvpn.android.vpn.VpnStateBus
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private val app by lazy { application as AirlinesApp }

    private var subState = mutableStateOf<SubscriptionData?>(null)
    private var settingsState = mutableStateOf(AppSettings())
    private var clipboardUrlState = mutableStateOf<String?>(null)
    private var isAuthLoadingState = mutableStateOf(false)
    private var authErrorState = mutableStateOf("")
    private var isRefreshingSubState = mutableStateOf(false)
    private var isTestingPingsState = mutableStateOf(false)
    private var isRunningDiagState = mutableStateOf(false)
    private var diagnosticsState = mutableStateOf<DiagnosticsReport?>(null)
    private var installedAppsState = mutableStateOf<List<InstalledAppItem>>(emptyList())

    private val snackbarHostState = SnackbarHostState()
    private var pendingConnectRemark: String? = null
    private var lastUpdateCheckMs: Long = 0L

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        val target = pendingConnectRemark
        pendingConnectRemark = null
        if (res.resultCode == RESULT_OK) {
            AirlinesVpnService.startConnect(this, target.orEmpty())
        } else {
            showToast("Разрешите создание VPN-подключения для запуска AirlinesVPN")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification consent on Android 13+ */ }

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val raw = result.contents?.trim().orEmpty()
        if (raw.isNotEmpty()) {
            loginWithUrl(raw)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        settingsState.value = app.storage.getSettings()
        subState.value = app.storage.getCachedSubscription()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        handleIncomingIntent(intent)
        loadInstalledAppsAsync()
        scheduleBackgroundRefreshAndUpdateChecks()

        setContent {
            val settings = settingsState.value
            val vpnRuntime by VpnStateBus.state.collectAsState()
            val updateState by ApkUpdater.state.collectAsState()
            val pings by VpnStateBus.pings.collectAsState()
            val logs by VpnStateBus.logs.collectAsState()

            LaunchedEffect(settings.darkTheme) {
                window.statusBarColor = if (settings.darkTheme) 0xFF0F1E3B.toInt() else 0xFFFFFFFF.toInt()
                window.navigationBarColor = if (settings.darkTheme) 0xFF0F1E3B.toInt() else 0xFFFFFFFF.toInt()
            }

            AirlinesTheme(darkTheme = settings.darkTheme) {
                AirlinesMainScreen(
                    sub = subState.value,
                    vpnState = vpnRuntime,
                    settings = settings,
                    updateState = updateState,
                    pings = pings,
                    logs = logs,
                    installedApps = installedAppsState.value,
                    diagnostics = diagnosticsState.value,
                    clipboardUrl = clipboardUrlState.value,
                    isAuthLoading = isAuthLoadingState.value,
                    authError = authErrorState.value,
                    isRefreshingSub = isRefreshingSubState.value,
                    isTestingPings = isTestingPingsState.value,
                    isRunningDiag = isRunningDiagState.value,
                    snackbarHostState = snackbarHostState,
                    onLogin = { loginWithUrl(it) },
                    onScanQr = { launchQrScanner() },
                    onPasteClipboard = { readClipboardText() },
                    onLogout = { logoutAccount() },
                    onToggleVpn = { toggleVpn() },
                    onSelectAndConnect = { selectAndConnect(it) },
                    onUpdateSettings = { updateSettings(it) },
                    onRefreshSubscription = { refreshSubscription(silent = false) },
                    onRunPingTest = { runRealProxyPingTest() },
                    onCheckUpdates = { checkUpdates(silent = false) },
                    onDownloadUpdate = { downloadUpdate() },
                    onInstallUpdate = { installDownloadedUpdate() },
                    onRunDiagnostics = { runDiagnostics() },
                    onCopyExitIp = { ip ->
                        copyText("AirlinesVPN IP", ip)
                        showToast("IP $ip скопирован")
                    },
                    onCopySupportReport = { copySupportReport() },
                    onClearLogs = { VpnStateBus.clearLogs() },
                    onOpenAlwaysOnSettings = { openAndroidVpnSettings() },
                    onOpenUrl = { openExternalUrl(it) }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        if (subState.value == null) {
            clipboardUrlState.value = SubscriptionManager.extractBrandUrlFromText(readClipboardText())
        }
        val now = System.currentTimeMillis()
        if (now - lastUpdateCheckMs > 10 * 60 * 1000L && lastUpdateCheckMs > 0L) {
            checkUpdates(silent = true)
        }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val dataStr = intent?.dataString?.trim().orEmpty()
        if (dataStr.isNotEmpty()) {
            val extracted = SubscriptionManager.extractBrandUrlFromText(dataStr)
            if (extracted != null) {
                loginWithUrl(extracted)
                return
            }
        }
        if (intent?.getBooleanExtra(EXTRA_AUTO_CONNECT, false) == true && subState.value != null) {
            requestConnect(settingsState.value.selectedRemark)
        }
    }

    private fun scheduleBackgroundRefreshAndUpdateChecks() {
        lifecycleScope.launch {
            delay(4000L)
            checkUpdates(silent = true)
            val sub = subState.value
            if (sub != null) {
                val ageMs = System.currentTimeMillis() - sub.fetchedAt
                if (ageMs > sub.updateIntervalHours * 3600_000L) {
                    refreshSubscription(silent = true)
                }
            }
            while (true) {
                delay(30 * 60 * 1000L)
                checkUpdates(silent = true)
            }
        }
    }

    private fun loadInstalledAppsAsync() {
        lifecycleScope.launch(Dispatchers.IO) {
            val pm = packageManager
            val apps = try {
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
                    .filter { it.packageName != packageName && (pm.getLaunchIntentForPackage(it.packageName) != null || it.packageName in AppSettings.DEFAULT_RU_BYPASS_PACKAGES) }
                    .map { info ->
                        InstalledAppItem(
                            packageName = info.packageName,
                            label = pm.getApplicationLabel(info)?.toString()?.ifBlank { info.packageName } ?: info.packageName,
                            isRuPreset = info.packageName in AppSettings.DEFAULT_RU_BYPASS_PACKAGES
                        )
                    }
                    .distinctBy { it.packageName }
            } catch (_: Throwable) {
                emptyList()
            }
            withContext(Dispatchers.Main) {
                installedAppsState.value = apps
            }
        }
    }

    private fun loginWithUrl(rawInput: String) {
        if (isAuthLoadingState.value) return
        isAuthLoadingState.value = true
        authErrorState.value = ""
        lifecycleScope.launch {
            try {
                val hwid = SubscriptionManager.getDeviceHwid(this@MainActivity)
                val data = withContext(Dispatchers.IO) {
                    SubscriptionManager.fetchSubscription(rawInput, hwid)
                }
                app.storage.saveSubscriptionUrl(data.url)
                app.storage.saveCachedSubscription(data)
                val first = data.profiles.firstOrNull { !it.isStub } ?: data.profiles.firstOrNull()
                if (first != null) {
                    updateSettings(settingsState.value.copy(selectedRemark = first.remark))
                }
                subState.value = data
                clipboardUrlState.value = null
                VpnStateBus.log("Подписка загружена (${data.profiles.size} маршрутов, Ed25519: ${if (data.ed25519Verified) "да" else "нет"})")
                showToast("Подписка AirlinesVPN подключена (${data.profiles.size} маршрутов)")
            } catch (e: Throwable) {
                authErrorState.value = e.message ?: "Не удалось загрузить подписку"
            } finally {
                isAuthLoadingState.value = false
            }
        }
    }

    private fun refreshSubscription(silent: Boolean) {
        val url = app.storage.getSubscriptionUrl().ifBlank { subState.value?.url.orEmpty() }
        if (url.isBlank() || isRefreshingSubState.value) return
        isRefreshingSubState.value = true
        lifecycleScope.launch {
            try {
                val hwid = SubscriptionManager.getDeviceHwid(this@MainActivity)
                val data = withContext(Dispatchers.IO) {
                    SubscriptionManager.fetchSubscription(url, hwid)
                }
                app.storage.saveCachedSubscription(data)
                subState.value = data
                VpnStateBus.log("Подписка обновлена (${data.profiles.size} маршрутов)")
                if (!silent) showToast("Подписка обновлена")
            } catch (e: Throwable) {
                if (!silent) showToast(e.message ?: "Не удалось обновить подписку")
            } finally {
                isRefreshingSubState.value = false
            }
        }
    }

    private fun logoutAccount() {
        AirlinesVpnService.startDisconnect(this)
        app.storage.clearAccount()
        subState.value = null
        settingsState.value = app.storage.getSettings()
        showToast("Вы вышли из подписки")
    }

    private fun toggleVpn() {
        val st = VpnStateBus.state.value.status
        if (st == VpnStatus.CONNECTED || st == VpnStatus.CONNECTING) {
            AirlinesVpnService.startDisconnect(this)
        } else {
            requestConnect(settingsState.value.selectedRemark)
        }
    }

    private fun selectAndConnect(profile: VpnProfile) {
        updateSettings(settingsState.value.copy(selectedRemark = profile.remark))
        requestConnect(profile.remark)
    }

    private fun requestConnect(remark: String) {
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            pendingConnectRemark = remark
            vpnPermissionLauncher.launch(prepare)
        } else {
            AirlinesVpnService.startConnect(this, remark)
        }
    }

    private fun updateSettings(next: AppSettings) {
        settingsState.value = next
        app.storage.saveSettings(next)
    }

    private fun runRealProxyPingTest() {
        val sub = subState.value ?: return
        if (isTestingPingsState.value) return
        isTestingPingsState.value = true
        lifecycleScope.launch {
            try {
                val sem = Semaphore(4)
                val jobs = sub.profiles.filter { !it.isStub }.map { profile ->
                    async(Dispatchers.IO) {
                        sem.withPermit {
                            val ms = AirlinesVpnService.measureProfileDelayMs(
                                profile = profile,
                                antiDpiMode = settingsState.value.antiDpi,
                                subAntiDpi = sub.antiDpi
                            )
                            VpnStateBus.setSinglePing(profile.remark, ms)
                        }
                    }
                }
                jobs.awaitAll()
                showToast("Замер задержки завершён")
            } finally {
                isTestingPingsState.value = false
            }
        }
    }

    private fun checkUpdates(silent: Boolean) {
        lastUpdateCheckMs = System.currentTimeMillis()
        lifecycleScope.launch {
            val socks = if (VpnStateBus.state.value.status == VpnStatus.CONNECTED) XrayConfigBuilder.LOCAL_SOCKS_PORT else 0
            val res = ApkUpdater.checkForUpdates(BuildConfig.VERSION_NAME, silent = silent, activeVpnSocksPort = socks)
            if (!silent) {
                when (res.phase) {
                    com.airlinesvpn.android.core.UpdatePhase.UP_TO_DATE -> showToast("Установлена последняя версия v${BuildConfig.VERSION_NAME}")
                    com.airlinesvpn.android.core.UpdatePhase.AVAILABLE -> showToast("Доступна версия v${res.version}")
                    com.airlinesvpn.android.core.UpdatePhase.ERROR -> showToast(res.error.ifBlank { "Ошибка проверки обновлений" })
                    else -> Unit
                }
            }
        }
    }

    private fun downloadUpdate() {
        lifecycleScope.launch {
            try {
                val socks = if (VpnStateBus.state.value.status == VpnStatus.CONNECTED) XrayConfigBuilder.LOCAL_SOCKS_PORT else 0
                ApkUpdater.downloadUpdate(this@MainActivity, activeVpnSocksPort = socks)
                installDownloadedUpdate()
            } catch (e: Throwable) {
                showToast(e.message ?: "Не удалось скачать обновление")
            }
        }
    }

    private fun installDownloadedUpdate() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            showToast("Разрешите установку обновлений AirlinesVPN в настройках")
            val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName"))
            startActivity(intent)
            return
        }
        val ok = ApkUpdater.launchApkInstaller(this)
        if (!ok) showToast("Не удалось открыть установщик APK")
    }

    private fun runDiagnostics() {
        if (isRunningDiagState.value) return
        isRunningDiagState.value = true
        lifecycleScope.launch {
            try {
                diagnosticsState.value = AirlinesVpnService.runDiagnostics()
            } finally {
                isRunningDiagState.value = false
            }
        }
    }

    private fun launchQrScanner() {
        val opts = ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt("Наведите камеру на QR-код подписки AirlinesVPN")
            setBeepEnabled(false)
            setOrientationLocked(true)
        }
        qrLauncher.launch(opts)
    }

    private fun readClipboardText(): String {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return ""
        val clip = cm.primaryClip ?: return ""
        if (clip.itemCount == 0) return ""
        return clip.getItemAt(0).coerceToText(this)?.toString().orEmpty().trim()
    }

    private fun copyText(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    private fun copySupportReport() {
        val st = VpnStateBus.state.value
        val s = settingsState.value
        val report = buildString {
            appendLine("AirlinesVPN Android v${BuildConfig.VERSION_NAME} (${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE})")
            appendLine("Status: ${st.status} | Route: ${st.activeRemark} | RU Direct: ${s.splitRu} | Anti-DPI: ${s.antiDpi} | DNS: ${s.dnsPreset}")
            appendLine("Bypassed apps: ${s.bypassedPackages.size}")
            st.exitInfo?.let { appendLine("Exit: ${it.ip} (${it.countryCode})") }
            appendLine("--- Recent Logs ---")
            VpnStateBus.logs.value.takeLast(40).forEach { appendLine(it) }
        }
        copyText("AirlinesVPN Support Report", report)
        showToast("Обезличенный отчёт скопирован для поддержки")
    }

    private fun openAndroidVpnSettings() {
        try {
            startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        } catch (_: Throwable) {
            showToast("Откройте Настройки → Сеть → VPN")
        }
    }

    private fun openExternalUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Throwable) {
        }
    }

    private fun showToast(msg: String) {
        lifecycleScope.launch {
            snackbarHostState.showSnackbar(msg)
        }
    }

    companion object {
        const val EXTRA_AUTO_CONNECT = "extra_auto_connect"
    }
}
