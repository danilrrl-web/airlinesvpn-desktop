package com.airlinesvpn.android.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import com.airlinesvpn.android.AirlinesApp
import com.airlinesvpn.android.MainActivity
import com.airlinesvpn.android.core.VpnStatus

@RequiresApi(Build.VERSION_CODES.N)
class AirlinesTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val st = VpnStateBus.state.value
        if (st.status == VpnStatus.CONNECTED || st.status == VpnStatus.CONNECTING) {
            AirlinesVpnService.startDisconnect(this)
            refreshTile()
            return
        }

        val app = application as AirlinesApp
        val sub = app.storage.getCachedSubscription()
        val prepareIntent = VpnService.prepare(this)
        if (sub == null || sub.profiles.isEmpty() || prepareIntent != null) {
            // Open MainActivity to sign in or grant OS VPN consent
            val open = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra(MainActivity.EXTRA_AUTO_CONNECT, true)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    42,
                    open,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(open)
            }
            return
        }

        val remark = app.storage.getSettings().selectedRemark
        AirlinesVpnService.startConnect(this, remark)
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val st = VpnStateBus.state.value
        tile.label = "AirlinesVPN"
        when (st.status) {
            VpnStatus.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = st.activeRemark.ifBlank { "Подключено" }
                }
            }
            VpnStatus.CONNECTING -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Подключение..."
                }
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Отключено"
                }
            }
        }
        tile.updateTile()
    }
}
