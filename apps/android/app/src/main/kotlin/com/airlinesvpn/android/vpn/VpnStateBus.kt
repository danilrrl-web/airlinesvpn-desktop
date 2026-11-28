package com.airlinesvpn.android.vpn

import com.airlinesvpn.android.core.BrandCrypto
import com.airlinesvpn.android.core.ExitIpInfo
import com.airlinesvpn.android.core.TrafficStats
import com.airlinesvpn.android.core.VpnRuntimeState
import com.airlinesvpn.android.core.VpnStatus
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Process-wide reactive state bus bridging AirlinesVpnService, AirlinesTileService, and Jetpack Compose UI.
 */
object VpnStateBus {

    private val _state = MutableStateFlow(VpnRuntimeState())
    val state: StateFlow<VpnRuntimeState> = _state.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    private val _pings = MutableStateFlow<Map<String, Int?>>(emptyMap())
    val pings: StateFlow<Map<String, Int?>> = _pings.asStateFlow()

    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun updateState(transform: (VpnRuntimeState) -> VpnRuntimeState) {
        _state.value = transform(_state.value)
    }

    fun setExitInfo(info: ExitIpInfo?) {
        _state.value = _state.value.copy(exitInfo = info)
    }

    fun setTraffic(stats: TrafficStats) {
        _state.value = _state.value.copy(traffic = stats)
    }

    fun setActivePing(ms: Int?) {
        _state.value = _state.value.copy(activePingMs = ms)
    }

    fun updatePings(newResults: Map<String, Int?>) {
        val merged = _pings.value.toMutableMap()
        merged.putAll(newResults)
        _pings.value = merged
    }

    fun setSinglePing(remark: String, ms: Int?) {
        val merged = _pings.value.toMutableMap()
        merged[remark] = ms
        _pings.value = merged
    }

    fun log(rawMessage: String) {
        val clean = BrandCrypto.redactLogLine(rawMessage.trim())
        if (clean.isEmpty()) return
        val ts = synchronized(timeFmt) { timeFmt.format(Date()) }
        val entry = "[$ts] $clean"
        val cur = _logs.value
        _logs.value = if (cur.size >= 240) cur.drop(1) + entry else cur + entry
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }

    fun isRunning(): Boolean {
        val st = _state.value.status
        return st == VpnStatus.CONNECTED || st == VpnStatus.CONNECTING
    }
}
