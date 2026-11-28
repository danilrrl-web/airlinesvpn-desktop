package com.airlinesvpn.android

import android.app.Application
import com.airlinesvpn.android.core.SecureStorage
import com.airlinesvpn.android.core.SubscriptionManager
import libv2ray.Libv2ray
import java.io.File
import java.io.FileOutputStream

class AirlinesApp : Application() {

    lateinit var storage: SecureStorage
        private set

    lateinit var xrayAssetsDir: File
        private set

    override fun onCreate() {
        super.onCreate()
        storage = SecureStorage(this)
        xrayAssetsDir = File(filesDir, "xray-assets").apply { mkdirs() }
        extractGeoAssetsIfNeeded()
        val hwid = SubscriptionManager.getDeviceHwid(this)
        try {
            Libv2ray.initCoreEnv(xrayAssetsDir.absolutePath, hwid)
        } catch (_: Throwable) {
            // Safe fallback if native library init is deferred
        }
    }

    private fun extractGeoAssetsIfNeeded() {
        val stampFile = File(xrayAssetsDir, ".stamp_${BuildConfig.VERSION_CODE}")
        val files = listOf("geoip.dat", "geosite.dat")
        val allPresent = stampFile.exists() && files.all { File(xrayAssetsDir, it).length() > 1024L }
        if (allPresent) return

        for (name in files) {
            try {
                assets.open(name).use { ins ->
                    val target = File(xrayAssetsDir, name)
                    FileOutputStream(target).use { fos -> ins.copyTo(fos) }
                }
            } catch (_: Throwable) {
                // Handled gracefully: libv2ray also falls back to mobasset.Open(file)
            }
        }
        try {
            stampFile.writeText("ok")
        } catch (_: Throwable) {
        }
    }
}
