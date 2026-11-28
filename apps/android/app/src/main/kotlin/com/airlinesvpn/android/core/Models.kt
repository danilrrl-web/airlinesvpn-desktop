package com.airlinesvpn.android.core

import org.json.JSONArray
import org.json.JSONObject

data class EndpointInfo(
    val host: String,
    val port: Int,
    val proto: String // "tcp" or "udp"
)

data class VpnProfile(
    val remark: String,
    val desc: String,
    val category: String, // "auto", "lte", "hysteria", "direct"
    val geoCode: String,  // "AI", "LTE", "AUTO", "DE", "FI", "NL", ...
    val protocols: List<String>,
    val networks: List<String>,
    val securities: List<String>,
    val endpoints: List<EndpointInfo>,
    val isBalancer: Boolean,
    val isStub: Boolean,
    val rawConfigJson: String
) {
    fun displayTitle(): String {
        // Strip leading flag emojis & decorative prefixes for clean UI matching Desktop v2.1.2
        return remark
            .replace(Regex("""[\uD83C-\uDBFF\uDC00-\uDFFF]+"""), "")
            .replace(Regex("""^[⚡🚀🤖🛡️🌐✈️•|—\-\s]+"""), "")
            .trim()
            .ifEmpty { remark.trim() }
    }

    fun shortSubtitle(): String {
        if (desc.isNotBlank()) {
            val clean = desc
                .replace(Regex("""[\uD83C-\uDBFF\uDC00-\uDFFF]+"""), "")
                .replace(Regex("""[⚡🚀🤖🛡️🌐✈️]"""), "")
                .trim()
            if (clean.isNotEmpty()) return clean
        }
        return when {
            geoCode == "AI" -> "Нейросети без ограничений"
            category == "lte" -> "Обход мобильных ограничений"
            category == "auto" -> "Автовыбор лучшего сервера"
            protocols.contains("hysteria") -> "Быстрый UDP · Hysteria2"
            securities.contains("reality") -> "VLESS · Reality"
            else -> "Прямой маршрут"
        }
    }
}

data class SubscriptionUserInfo(
    val upload: Long = 0,
    val download: Long = 0,
    val total: Long = 0,
    val expire: Long = 0
) {
    fun daysLeft(nowSec: Long = System.currentTimeMillis() / 1000L): Int? {
        if (expire <= 0L) return null
        val diff = expire - nowSec
        return if (diff <= 0L) 0 else ((diff + 86399L) / 86400L).toInt()
    }
}

data class AntiDpiHeaders(
    val fragmentEnable: Boolean = false,
    val fragmentPackets: String = "tlshello",
    val fragmentLength: String = "50-100",
    val fragmentInterval: String = "5",
    val fragmentMaxSplit: String = "100-200",
    val noisesEnable: Boolean = false,
    val noisesPacket: String = "",
    val noisesPacketType: String = "base64",
    val noisesDelay: String = "50",
    val noisesRand: String = "1-1024"
)

data class SubscriptionData(
    val url: String,
    val fetchedAt: Long,
    val title: String,
    val announce: String,
    val announceUrl: String,
    val updateIntervalHours: Int,
    val userinfo: SubscriptionUserInfo,
    val antiDpi: AntiDpiHeaders,
    val ed25519Verified: Boolean,
    val stubWarning: String,
    val profiles: List<VpnProfile>
) {
    fun toJson(): String {
        val o = JSONObject()
        o.put("url", url)
        o.put("fetchedAt", fetchedAt)
        o.put("title", title)
        o.put("announce", announce)
        o.put("announceUrl", announceUrl)
        o.put("updateIntervalHours", updateIntervalHours)
        o.put("ed25519Verified", ed25519Verified)
        o.put("stubWarning", stubWarning)

        val ui = JSONObject()
        ui.put("upload", userinfo.upload)
        ui.put("download", userinfo.download)
        ui.put("total", userinfo.total)
        ui.put("expire", userinfo.expire)
        o.put("userinfo", ui)

        val ad = JSONObject()
        ad.put("fragmentEnable", antiDpi.fragmentEnable)
        ad.put("fragmentPackets", antiDpi.fragmentPackets)
        ad.put("fragmentLength", antiDpi.fragmentLength)
        ad.put("fragmentInterval", antiDpi.fragmentInterval)
        ad.put("fragmentMaxSplit", antiDpi.fragmentMaxSplit)
        ad.put("noisesEnable", antiDpi.noisesEnable)
        ad.put("noisesPacket", antiDpi.noisesPacket)
        ad.put("noisesPacketType", antiDpi.noisesPacketType)
        ad.put("noisesDelay", antiDpi.noisesDelay)
        ad.put("noisesRand", antiDpi.noisesRand)
        o.put("antiDpi", ad)

        val arr = JSONArray()
        for (p in profiles) {
            val po = JSONObject()
            po.put("remark", p.remark)
            po.put("desc", p.desc)
            po.put("category", p.category)
            po.put("geoCode", p.geoCode)
            po.put("protocols", JSONArray(p.protocols))
            po.put("networks", JSONArray(p.networks))
            po.put("securities", JSONArray(p.securities))
            val eps = JSONArray()
            for (ep in p.endpoints) {
                eps.put(JSONObject().put("host", ep.host).put("port", ep.port).put("proto", ep.proto))
            }
            po.put("endpoints", eps)
            po.put("isBalancer", p.isBalancer)
            po.put("isStub", p.isStub)
            po.put("rawConfigJson", p.rawConfigJson)
            arr.put(po)
        }
        o.put("profiles", arr)
        return o.toString()
    }

    companion object {
        fun fromJson(raw: String): SubscriptionData? {
            return try {
                val o = JSONObject(raw)
                val uiObj = o.optJSONObject("userinfo") ?: JSONObject()
                val adObj = o.optJSONObject("antiDpi") ?: JSONObject()
                val pArr = o.optJSONArray("profiles") ?: JSONArray()
                val profiles = mutableListOf<VpnProfile>()
                for (i in 0 until pArr.length()) {
                    val po = pArr.getJSONObject(i)
                    val epsArr = po.optJSONArray("endpoints") ?: JSONArray()
                    val eps = mutableListOf<EndpointInfo>()
                    for (j in 0 until epsArr.length()) {
                        val eo = epsArr.getJSONObject(j)
                        eps.add(EndpointInfo(eo.optString("host"), eo.optInt("port"), eo.optString("proto", "tcp")))
                    }
                    profiles.add(
                        VpnProfile(
                            remark = po.optString("remark"),
                            desc = po.optString("desc"),
                            category = po.optString("category", "direct"),
                            geoCode = po.optString("geoCode", "EU"),
                            protocols = po.optJSONArray("protocols").toStringList(),
                            networks = po.optJSONArray("networks").toStringList(),
                            securities = po.optJSONArray("securities").toStringList(),
                            endpoints = eps,
                            isBalancer = po.optBoolean("isBalancer", false),
                            isStub = po.optBoolean("isStub", false),
                            rawConfigJson = po.optString("rawConfigJson", "{}")
                        )
                    )
                }
                SubscriptionData(
                    url = o.optString("url"),
                    fetchedAt = o.optLong("fetchedAt"),
                    title = o.optString("title", "AirlinesVPN"),
                    announce = o.optString("announce"),
                    announceUrl = o.optString("announceUrl", "https://t.me/AirlinesVPNbot"),
                    updateIntervalHours = o.optInt("updateIntervalHours", 4).coerceAtLeast(1),
                    userinfo = SubscriptionUserInfo(
                        upload = uiObj.optLong("upload"),
                        download = uiObj.optLong("download"),
                        total = uiObj.optLong("total"),
                        expire = uiObj.optLong("expire")
                    ),
                    antiDpi = AntiDpiHeaders(
                        fragmentEnable = adObj.optBoolean("fragmentEnable", false),
                        fragmentPackets = adObj.optString("fragmentPackets", "tlshello"),
                        fragmentLength = adObj.optString("fragmentLength", "50-100"),
                        fragmentInterval = adObj.optString("fragmentInterval", "5"),
                        fragmentMaxSplit = adObj.optString("fragmentMaxSplit", "100-200"),
                        noisesEnable = adObj.optBoolean("noisesEnable", false),
                        noisesPacket = adObj.optString("noisesPacket", ""),
                        noisesPacketType = adObj.optString("noisesPacketType", "base64"),
                        noisesDelay = adObj.optString("noisesDelay", "50"),
                        noisesRand = adObj.optString("noisesRand", "1-1024")
                    ),
                    ed25519Verified = o.optBoolean("ed25519Verified", false),
                    stubWarning = o.optString("stubWarning"),
                    profiles = profiles
                )
            } catch (_: Throwable) {
                null
            }
        }

        private fun JSONArray?.toStringList(): List<String> {
            if (this == null) return emptyList()
            return List(length()) { optString(it) }.filter { it.isNotEmpty() }
        }
    }
}

enum class VpnStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    ERROR
}

data class ExitIpInfo(
    val ip: String,
    val country: String,
    val countryCode: String,
    val city: String,
    val isp: String
)

data class TrafficStats(
    val downBps: Long = 0L,
    val upBps: Long = 0L,
    val totalDownBytes: Long = 0L,
    val totalUpBytes: Long = 0L,
    val historyDownMbps: List<Float> = emptyList()
)

data class VpnRuntimeState(
    val status: VpnStatus = VpnStatus.DISCONNECTED,
    val activeRemark: String = "",
    val activeGeoCode: String = "EU",
    val connectedAtMs: Long = 0L,
    val lastError: String = "",
    val exitInfo: ExitIpInfo? = null,
    val traffic: TrafficStats = TrafficStats(),
    val activePingMs: Int? = null
)

data class AppSettings(
    val darkTheme: Boolean = false,
    val splitRu: Boolean = true,
    val blockAds: Boolean = false,
    val antiDpi: String = "auto", // "auto", "fragment", "off"
    val dnsPreset: String = "auto", // "auto", "adguard", "cloudflare-doh", "google", "quad9", "custom"
    val customDns: String = "",
    val autoConnectOnBoot: Boolean = false,
    val bypassedPackages: Set<String> = DEFAULT_RU_BYPASS_PACKAGES,
    val customProxy: List<String> = emptyList(),
    val customDirect: List<String> = emptyList(),
    val customBlock: List<String> = emptyList(),
    val selectedRemark: String = "",
    val favorites: Set<String> = emptySet()
) {
    companion object {
        val DEFAULT_RU_BYPASS_PACKAGES: Set<String> = setOf(
            "ru.sberbankmobile",
            "com.idamob.tinkoff.android",
            "ru.alfabank.mobile.android",
            "ru.vtb24.mobilebanking.android",
            "ru.rostel",
            "ru.ozon.app.android",
            "com.wildberries.ru",
            "ru.yandex.taxi",
            "ru.yandex.yandexmaps",
            "ru.dublgis.dgismobile",
            "com.vkontakte.android",
            "ru.mts.mymts",
            "ru.megafon.mlk",
            "ru.beeline.services",
            "ru.tele2.mytele2",
            "ru.mail.mailapp",
            "ru.kinopoisk",
            "ru.avito",
            "ru.beru.android",
            "ru.nalog.lkfl",
            "ru.gosuslugi.pos",
            "ru.raiffeisennews",
            "ru.gazprombank.android.mobilebank.app",
            "ru.yoo.money"
        )
    }
}

data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val isRuPreset: Boolean
)

enum class UpdatePhase {
    IDLE,
    CHECKING,
    AVAILABLE,
    UP_TO_DATE,
    DOWNLOADING,
    READY,
    ERROR
}

data class UpdateState(
    val phase: UpdatePhase = UpdatePhase.IDLE,
    val currentVersion: String = "1.0.0",
    val version: String = "",
    val minVersion: String = "",
    val mandatory: Boolean = false,
    val notes: List<String> = emptyList(),
    val source: String = "",
    val percent: Int = 0,
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val downloadedPath: String = "",
    val expectedSha256: String = "",
    val error: String = "",
    val checkedAtMs: Long = 0L
)

data class DiagnosticCheck(
    val label: String,
    val ok: Boolean,
    val detail: String
)

data class DiagnosticsReport(
    val checkedAtMs: Long,
    val checks: List<DiagnosticCheck>,
    val exitInfo: ExitIpInfo?
)
