package com.airlinesvpn.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import com.airlinesvpn.android.AirlinesApp
import com.airlinesvpn.android.MainActivity
import com.airlinesvpn.android.R
import com.airlinesvpn.android.core.ExitIpInfo
import com.airlinesvpn.android.core.TrafficStats
import com.airlinesvpn.android.core.VpnProfile
import com.airlinesvpn.android.core.VpnStatus
import com.airlinesvpn.android.core.XrayConfigBuilder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.Locale
import java.util.concurrent.TimeUnit

class AirlinesVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var tunInterface: ParcelFileDescriptor? = null
    private var coreController: CoreController? = null
    private var statsJob: Job? = null
    private var probeJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private var totalDownBytes: Long = 0L
    private var totalUpBytes: Long = 0L
    private val speedHistory = ArrayDeque<Float>(24)
    private var activeRemark: String = ""
    private var lastNetworkId: Long = -1L

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                scope.launch {
                    disconnectInternal(userInitiated = true)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val remark = intent.getStringExtra(EXTRA_REMARK).orEmpty()
                startForegroundCompat(buildNotification("Подключение...", remark.ifBlank { "AirlinesVPN" }))
                scope.launch {
                    connectInternal(remark)
                }
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        VpnStateBus.log("Системное разрешение VPN отозвано")
        scope.launch {
            disconnectInternal(userInitiated = false)
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkWatch()
        statsJob?.cancel()
        probeJob?.cancel()
        stopCoreSync()
        closeTunSync()
        scope.cancel()
        super.onDestroy()
    }

    private suspend fun connectInternal(requestedRemark: String) {
        val app = application as AirlinesApp
        val sub = app.storage.getCachedSubscription()
        val settings = app.storage.getSettings()

        if (sub == null || sub.profiles.isEmpty()) {
            val err = "Нет загруженной подписки AirlinesVPN."
            VpnStateBus.log(err)
            VpnStateBus.updateState { it.copy(status = VpnStatus.ERROR, lastError = err) }
            stopForegroundCompat()
            stopSelf()
            return
        }

        val targetRemark = requestedRemark.ifBlank { settings.selectedRemark }
        val profile: VpnProfile = sub.profiles.firstOrNull { it.remark == targetRemark && !it.isStub }
            ?: sub.profiles.firstOrNull { !it.isStub }
            ?: sub.profiles.first()

        if (profile.isStub) {
            val err = "Маршрут недоступен (${profile.remark}). Проверьте подписку в @AirlinesVPNbot."
            VpnStateBus.log(err)
            VpnStateBus.updateState { it.copy(status = VpnStatus.ERROR, lastError = err) }
            stopForegroundCompat()
            stopSelf()
            return
        }

        // Teardown any existing session cleanly before bringing up the new tunnel
        statsJob?.cancel()
        probeJob?.cancel()
        stopCoreSync()
        closeTunSync()

        activeRemark = profile.remark
        totalDownBytes = 0L
        totalUpBytes = 0L
        speedHistory.clear()

        VpnStateBus.updateState {
            it.copy(
                status = VpnStatus.CONNECTING,
                activeRemark = profile.remark,
                activeGeoCode = profile.geoCode,
                connectedAtMs = 0L,
                lastError = "",
                exitInfo = null,
                activePingMs = null,
                traffic = TrafficStats()
            )
        }
        notifyTileChanged()
        VpnStateBus.log("Подключение: ${profile.displayTitle()} (TUN · РФ напрямую: ${if (settings.splitRu) "да" else "нет"})")

        try {
            val configJson = XrayConfigBuilder.buildTunnelConfig(
                profile = profile,
                settings = settings,
                subAntiDpi = sub.antiDpi,
                socksPort = XrayConfigBuilder.LOCAL_SOCKS_PORT
            )

            val builder = Builder()
                .setSession("AirlinesVPN")
                .setMtu(XrayConfigBuilder.TUN_MTU)
                .addAddress("10.0.0.2", 30)
                .addAddress("fd00:10:0::2", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            // Exclude our own app so Xray proxy sockets NEVER loop back into TUN
            try {
                builder.addDisallowedApplication(packageName)
            } catch (e: PackageManager.NameNotFoundException) {
                VpnStateBus.log("Ошибка исключения собственного пакета: ${e.message}")
            }

            // Apply kernel-level Per-App Split Tunneling (Russian banks, Gosuslugi, marketplaces, custom exclusions)
            var excludedCount = 0
            for (pkg in settings.bypassedPackages) {
                if (pkg == packageName || pkg.isBlank()) continue
                try {
                    builder.addDisallowedApplication(pkg)
                    excludedCount++
                } catch (_: PackageManager.NameNotFoundException) {
                    // App not installed on this device — silently skip
                }
            }
            if (excludedCount > 0) {
                VpnStateBus.log("Исключено приложений напрямую: $excludedCount")
            }

            val pfd = builder.establish()
                ?: throw IllegalStateException("Android не выдал TUN-интерфейс. Повторите разрешение VPN.")
            tunInterface = pfd

            val callback = object : CoreCallbackHandler {
                override fun startup(): Long = 0L
                override fun shutdown(): Long = 0L
                override fun onEmitStatus(l: Long, s: String?): Long {
                    if (!s.isNullOrBlank()) VpnStateBus.log("Xray: $s")
                    return 0L
                }
            }

            val ctrl = Libv2ray.newCoreController(callback)
            coreController = ctrl
            ctrl.startLoop(configJson, pfd.fd)

            val connectedAt = System.currentTimeMillis()
            VpnStateBus.updateState {
                it.copy(
                    status = VpnStatus.CONNECTED,
                    activeRemark = profile.remark,
                    activeGeoCode = profile.geoCode,
                    connectedAtMs = connectedAt,
                    lastError = ""
                )
            }
            updateNotification("Подключено · ${profile.displayTitle()}", "↓ 0.0 · ↑ 0.0 Мбит/с")
            notifyTileChanged()
            VpnStateBus.log("Туннель запущен: ${Libv2ray.checkVersionX()}")

            registerNetworkWatch()
            startStatsLoop(profile.displayTitle())
            startExitAndPingProbe()
        } catch (e: Throwable) {
            val msg = e.message ?: "Ошибка запуска VPN-туннеля"
            VpnStateBus.log("Ошибка подключения: $msg")
            stopCoreSync()
            closeTunSync()
            VpnStateBus.updateState {
                it.copy(
                    status = VpnStatus.ERROR,
                    connectedAtMs = 0L,
                    lastError = msg,
                    exitInfo = null
                )
            }
            notifyTileChanged()
            stopForegroundCompat()
            stopSelf()
        }
    }

    private suspend fun disconnectInternal(userInitiated: Boolean) {
        unregisterNetworkWatch()
        statsJob?.cancel()
        probeJob?.cancel()
        stopCoreSync()
        closeTunSync()
        if (userInitiated) {
            VpnStateBus.log("Отключено пользователем")
        }
        VpnStateBus.updateState {
            it.copy(
                status = VpnStatus.DISCONNECTED,
                connectedAtMs = 0L,
                lastError = "",
                exitInfo = null,
                activePingMs = null,
                traffic = TrafficStats()
            )
        }
        notifyTileChanged()
        stopForegroundCompat()
    }

    private fun stopCoreSync() {
        val ctrl = coreController
        coreController = null
        if (ctrl != null) {
            try {
                if (ctrl.isRunning) ctrl.stopLoop()
            } catch (_: Throwable) {
            }
        }
    }

    private fun closeTunSync() {
        val pfd = tunInterface
        tunInterface = null
        if (pfd != null) {
            try {
                pfd.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun startStatsLoop(title: String) {
        statsJob?.cancel()
        statsJob = scope.launch {
            var tick = 0
            while (isActive) {
                delay(1000L)
                val ctrl = coreController ?: break
                if (!ctrl.isRunning) break
                val raw = try {
                    ctrl.queryAllOutboundTrafficStats()
                } catch (_: Throwable) {
                    ""
                }
                var downDelta = 0L
                var upDelta = 0L
                if (raw.isNotBlank()) {
                    for (entry in raw.split(';')) {
                        if (entry.isBlank()) continue
                        val parts = entry.split(',')
                        if (parts.size != 3) continue
                        val tag = parts[0]
                        val dir = parts[1]
                        val bytes = parts[2].toLongOrNull() ?: 0L
                        if (tag == "block" || tag == "dns-out") continue
                        if (dir == "downlink") downDelta += bytes
                        else if (dir == "uplink") upDelta += bytes
                    }
                }
                totalDownBytes += downDelta
                totalUpBytes += upDelta

                val downMbps = (downDelta * 8f) / 1_000_000f
                if (speedHistory.size >= 24) speedHistory.removeFirst()
                speedHistory.addLast(downMbps)

                VpnStateBus.setTraffic(
                    TrafficStats(
                        downBps = downDelta,
                        upBps = upDelta,
                        totalDownBytes = totalDownBytes,
                        totalUpBytes = totalUpBytes,
                        historyDownMbps = speedHistory.toList()
                    )
                )

                tick++
                if (tick % 2 == 0) {
                    val upMbps = (upDelta * 8f) / 1_000_000f
                    val subText = String.format(Locale.US, "↓ %.1f · ↑ %.1f Мбит/с", downMbps, upMbps)
                    updateNotification("Подключено · $title", subText)
                }
            }
        }
    }

    private fun startExitAndPingProbe() {
        probeJob?.cancel()
        probeJob = scope.launch {
            delay(800L)
            // 1. Measure live round-trip delay inside Xray
            try {
                val ms = coreController?.measureDelay("https://cp.cloudflare.com/generate_204")?.toInt()
                if (ms != null && ms > 0) {
                    VpnStateBus.setActivePing(ms)
                    if (activeRemark.isNotEmpty()) VpnStateBus.setSinglePing(activeRemark, ms)
                }
            } catch (_: Throwable) {
            }

            // 2. Fetch Exit IP via local SOCKS5 proxy
            val exit = fetchExitIpViaSocks()
            if (exit != null) {
                VpnStateBus.setExitInfo(exit)
                VpnStateBus.log("Выходной IP: ${exit.ip} (${exit.countryCode}${if (exit.city.isNotBlank()) " · ${exit.city}" else ""})")
            }
        }
    }

    private fun fetchExitIpViaSocks(): ExitIpInfo? {
        val client = OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", XrayConfigBuilder.LOCAL_SOCKS_PORT)))
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(6, TimeUnit.SECONDS)
            .build()

        // Try api.ip.sb first
        try {
            val req = Request.Builder()
                .url("https://api.ip.sb/geoip")
                .header("User-Agent", "AirlinesVPN-Android/1.0")
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val j = JSONObject(resp.body?.string().orEmpty())
                    val ip = j.optString("ip")
                    if (ip.isNotBlank()) {
                        return ExitIpInfo(
                            ip = ip,
                            country = j.optString("country"),
                            countryCode = j.optString("country_code").uppercase(),
                            city = j.optString("city"),
                            isp = j.optString("isp").ifBlank { j.optString("organization") }
                        )
                    }
                }
            }
        } catch (_: Throwable) {
        }

        // Fallback ipwho.is
        try {
            val req = Request.Builder()
                .url("https://ipwho.is/")
                .header("User-Agent", "AirlinesVPN-Android/1.0")
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val j = JSONObject(resp.body?.string().orEmpty())
                    val ip = j.optString("ip")
                    if (ip.isNotBlank()) {
                        return ExitIpInfo(
                            ip = ip,
                            country = j.optString("country"),
                            countryCode = j.optString("country_code").uppercase(),
                            city = j.optString("city"),
                            isp = j.optJSONObject("connection")?.optString("isp").orEmpty()
                        )
                    }
                }
            }
        } catch (_: Throwable) {
        }
        return null
    }

    private fun registerNetworkWatch() {
        unregisterNetworkWatch()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val netId = network.networkHandle
                if (lastNetworkId != -1L && lastNetworkId != netId && VpnStateBus.state.value.status == VpnStatus.CONNECTED) {
                    VpnStateBus.log("Смена сети (Wi-Fi / LTE) — проверка канала")
                    startExitAndPingProbe()
                }
                lastNetworkId = netId
            }
        }
        networkCallback = cb
        try {
            cm.registerNetworkCallback(req, cb)
        } catch (_: Throwable) {
        }
    }

    private fun unregisterNetworkWatch() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        try {
            cm.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
    }

    private fun notifyTileChanged() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                TileService.requestListeningState(this, ComponentName(this, AirlinesTileService::class.java))
            } catch (_: Throwable) {
            }
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Состояние VPN",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Показывает активное подключение AirlinesVPN и скорость"
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val openPi = PendingIntent.getActivity(this, 0, openIntent, piFlags)

        val stopIntent = Intent(this, AirlinesVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val stopPi = PendingIntent.getService(this, 1, stopIntent, piFlags)

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_plane)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setContentIntent(openPi)
            .addAction(0, "Отключить", stopPi)
            .build()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun updateNotification(title: String, text: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(title, text))
    }

    private fun stopForegroundCompat() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Throwable) {
        }
    }

    companion object {
        const val ACTION_CONNECT = "com.airlinesvpn.android.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.airlinesvpn.android.ACTION_DISCONNECT"
        const val EXTRA_REMARK = "extra_remark"

        private const val CHANNEL_ID = "airlines_vpn_status"
        private const val NOTIF_ID = 1042

        fun startConnect(context: Context, remark: String) {
            val intent = Intent(context, AirlinesVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_REMARK, remark)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun startDisconnect(context: Context) {
            val intent = Intent(context, AirlinesVpnService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            context.startService(intent)
        }

        /**
         * Measures real proxy URL-test latency for a single profile using Libv2ray.measureOutboundDelay.
         */
        suspend fun measureProfileDelayMs(
            profile: VpnProfile,
            antiDpiMode: String,
            subAntiDpi: com.airlinesvpn.android.core.AntiDpiHeaders
        ): Int? = withContext(Dispatchers.IO) {
            if (profile.isStub) return@withContext null
            try {
                val cfg = XrayConfigBuilder.buildUrlTestConfig(profile, subAntiDpi, antiDpiMode)
                val ms = Libv2ray.measureOutboundDelay(cfg, "https://cp.cloudflare.com/generate_204")
                if (ms > 0L) ms.toInt() else null
            } catch (_: Throwable) {
                null
            }
        }

        /**
         * Runs 1-click network diagnostics (Subscription API, YouTube, Telegram, ChatGPT via tunnel if active).
         */
        suspend fun runDiagnostics(): com.airlinesvpn.android.core.DiagnosticsReport = withContext(Dispatchers.IO) {
            val connected = VpnStateBus.state.value.status == VpnStatus.CONNECTED
            val client = OkHttpClient.Builder().apply {
                connectTimeout(5, TimeUnit.SECONDS)
                readTimeout(5, TimeUnit.SECONDS)
                if (connected) {
                    proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", XrayConfigBuilder.LOCAL_SOCKS_PORT)))
                }
            }.build()

            fun probe(label: String, url: String, accept4xx: Boolean = false): com.airlinesvpn.android.core.DiagnosticCheck {
                val t0 = System.currentTimeMillis()
                return try {
                    val req = Request.Builder().url(url).head().header("User-Agent", "AirlinesVPN-Android/1.0").build()
                    client.newCall(req).execute().use { r ->
                        val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
                        val ok = r.code in 200..399 || (accept4xx && r.code in 400..499)
                        com.airlinesvpn.android.core.DiagnosticCheck(label, ok, if (ok) "$ms мс" else "HTTP ${r.code}")
                    }
                } catch (_: Throwable) {
                    com.airlinesvpn.android.core.DiagnosticCheck(label, false, "Недоступно")
                }
            }

            val checks = listOf(
                probe("Сервер обновлений", "https://dl.airlinesvpn.com/android/latest.json", accept4xx = true),
                probe("YouTube", "https://www.youtube.com/generate_204"),
                probe("Telegram", "https://t.me/AirlinesVPNbot"),
                probe("ChatGPT / OpenAI", "https://chatgpt.com/", accept4xx = true)
            )
            com.airlinesvpn.android.core.DiagnosticsReport(
                checkedAtMs = System.currentTimeMillis(),
                checks = checks,
                exitInfo = VpnStateBus.state.value.exitInfo
            )
        }
    }
}
