package com.airlinesvpn.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.airlinesvpn.android.AirlinesApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val app = context.applicationContext as? AirlinesApp ?: return
        val settings = app.storage.getSettings()
        if (!settings.autoConnectOnBoot) return
        val sub = app.storage.getCachedSubscription()
        if (sub == null || sub.profiles.isEmpty()) return
        if (VpnService.prepare(context) != null) return
        AirlinesVpnService.startConnect(context, settings.selectedRemark)
    }
}
