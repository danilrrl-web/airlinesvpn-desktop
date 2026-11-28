package com.airlinesvpn.android.core

import android.content.Context
import android.os.Build
import android.provider.Settings
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/**
 * Official AirlinesVPN brand-locked subscription client (strict HTTPS + Ed25519 + x-hwid + 10 Anti-DPI headers).
 * Matches apps/windows/src/subscription.js 1-to-1.
 */
object SubscriptionManager {

    private val ALLOWED_HOST_SUFFIXES = listOf(
        "airlinesvpn.com",
        "addbestair.com"
    )

    private const val MAX_BODY_BYTES = 5 * 1024 * 1024 // 5 MB safety cap
    private const val MAX_REDIRECTS = 5

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(18, TimeUnit.SECONDS)
            .readTimeout(18, TimeUnit.SECONDS)
            .writeTimeout(18, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }

    fun isAllowedHost(hostname: String?): Boolean {
        val h = hostname.orEmpty().trim().lowercase().trimEnd('.')
        if (h.isEmpty()) return false
        return ALLOWED_HOST_SUFFIXES.any { sfx -> h == sfx || h.endsWith(".$sfx") }
    }

    fun computeDeviceHwid(androidId: String): String {
        val seed = androidId.ifBlank { "${Build.BRAND}:${Build.MODEL}:${Build.DEVICE}" }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("airlinesvpn-android:$seed".toByteArray(Charsets.UTF_8))
        return BrandCrypto.bytesToHex(digest).take(32)
    }

    fun getDeviceHwid(context: Context): String {
        val aid = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID).orEmpty()
        } catch (_: Throwable) {
            ""
        }
        return computeDeviceHwid(aid)
    }

    fun normalizeSubscriptionUrl(rawInput: String?): String {
        var s = rawInput.orEmpty().trim()
        if (s.isEmpty()) {
            throw IllegalArgumentException("Вставьте ссылку подписки из @AirlinesVPNbot или личного кабинета.")
        }

        val prefixes = listOf(
            "airlinesvpn://add/",
            "airlinesvpn://import/",
            "happ://add/",
            "incy://add/"
        )
        for (prefix in prefixes) {
            if (s.lowercase().startsWith(prefix)) {
                s = s.substring(prefix.length).trim()
                s = try {
                    URLDecoder.decode(s, "UTF-8")
                } catch (_: Throwable) {
                    s
                }
                break
            }
        }

        val matches = Regex("""https?://[^\s"'<>()]+""", RegexOption.IGNORE_CASE)
            .findAll(s)
            .map { it.value.trimEnd('.', ',', ';', ':', '!', '?') }
            .toList()
        if (matches.isNotEmpty()) {
            val brandMatch = matches.firstOrNull { cand ->
                try {
                    isAllowedHost(URI(cand).host)
                } catch (_: Throwable) {
                    false
                }
            }
            s = brandMatch ?: matches.first()
        }

        val uri = try {
            URI(s)
        } catch (_: Throwable) {
            throw IllegalArgumentException("Некорректный формат ссылки. Скопируйте ссылку целиком из @AirlinesVPNbot.")
        }

        if (!uri.scheme.equals("https", ignoreCase = true)) {
            throw IllegalArgumentException("Поддерживаются только защищённые https:// ссылки подписки AirlinesVPN.")
        }
        if (!isAllowedHost(uri.host)) {
            throw IllegalArgumentException("Приложение работает только с официальной подпиской AirlinesVPN (*.airlinesvpn.com).")
        }
        return uri.toASCIIString()
    }

    fun extractBrandUrlFromText(rawText: String?): String? {
        return try {
            normalizeSubscriptionUrl(rawText)
        } catch (_: Throwable) {
            null
        }
    }

    fun decodeHeaderBase64(value: String?): String {
        val s = value?.trim().orEmpty()
        if (s.isEmpty()) return ""
        if (s.lowercase().startsWith("base64:")) {
            return try {
                String(BrandCrypto.decodeBase64(s.substring(7).trim()), Charsets.UTF_8)
            } catch (_: Throwable) {
                s
            }
        }
        return s
    }

    fun parseUserInfo(headerVal: String?): SubscriptionUserInfo {
        if (headerVal.isNullOrBlank()) return SubscriptionUserInfo()
        var upload = 0L
        var download = 0L
        var total = 0L
        var expire = 0L
        for (part in headerVal.split(";")) {
            val idx = part.indexOf('=')
            if (idx <= 0) continue
            val k = part.substring(0, idx).trim().lowercase()
            val v = part.substring(idx + 1).trim().toLongOrNull() ?: continue
            when (k) {
                "upload" -> upload = v
                "download" -> download = v
                "total" -> total = v
                "expire" -> expire = v
            }
        }
        return SubscriptionUserInfo(upload = upload, download = download, total = total, expire = expire)
    }

    fun isDummyEndpointHost(host: String?): Boolean {
        val h = host.orEmpty().trim().lowercase()
        return h.isEmpty() || h == "127.0.0.1" || h == "0.0.0.0" || h == "::1" || h == "localhost"
    }

    private val GEO_RULES: List<Pair<String, Regex>> = listOf(
        "NL" to Regex("""нидерланд|амстердам|netherlands|🇳🇱""", RegexOption.IGNORE_CASE),
        "DE" to Regex("""герман|франкфурт|берлин|germany|🇩🇪""", RegexOption.IGNORE_CASE),
        "SE" to Regex("""швеци|стокгольм|sweden|🇸🇪""", RegexOption.IGNORE_CASE),
        "FI" to Regex("""финлянд|хельсинки|finland|🇫🇮""", RegexOption.IGNORE_CASE),
        "LT" to Regex("""литв|вильнюс|lithuania|🇱🇹""", RegexOption.IGNORE_CASE),
        "PL" to Regex("""польш|варшав|poland|🇵🇱""", RegexOption.IGNORE_CASE),
        "AT" to Regex("""австри|вен[ае]|austria|🇦🇹""", RegexOption.IGNORE_CASE),
        "IT" to Regex("""итали|милан|рим|italy|🇮🇹""", RegexOption.IGNORE_CASE),
        "FR" to Regex("""франц|париж|france|🇫🇷""", RegexOption.IGNORE_CASE),
        "GB" to Regex("""британ|англи|лондон|\buk\b|britain|england|🇬🇧""", RegexOption.IGNORE_CASE),
        "US" to Regex("""сша|америк|нью-йорк|майами|лос-анджелес|usa|\bus\b|🇺🇸""", RegexOption.IGNORE_CASE),
        "TR" to Regex("""турци|стамбул|turkey|🇹🇷""", RegexOption.IGNORE_CASE),
        "JP" to Regex("""япони|токио|japan|🇯🇵""", RegexOption.IGNORE_CASE),
        "SG" to Regex("""сингапур|singapore|🇸🇬""", RegexOption.IGNORE_CASE),
        "CH" to Regex("""швейцар|цюрих|switzerland|🇨🇭""", RegexOption.IGNORE_CASE),
        "CZ" to Regex("""чехи|праг|czech|🇨🇿""", RegexOption.IGNORE_CASE),
        "EE" to Regex("""эстони|таллин|estonia|🇪🇪""", RegexOption.IGNORE_CASE),
        "LV" to Regex("""латви|риг|latvia|🇱🇻""", RegexOption.IGNORE_CASE),
        "RU" to Regex("""росси|москв|питер|спб|russia|🇷🇺""", RegexOption.IGNORE_CASE),
        "CA" to Regex("""канад|торонто|монреал|canada|🇨🇦""", RegexOption.IGNORE_CASE),
        "NO" to Regex("""норвеги|осло|norway|🇳🇴""", RegexOption.IGNORE_CASE),
        "DK" to Regex("""дани|копенгаген|denmark|🇩🇰""", RegexOption.IGNORE_CASE),
        "BE" to Regex("""бельги|брюссел|belgium|🇧🇪""", RegexOption.IGNORE_CASE),
        "ES" to Regex("""испани|мадрид|барселон|spain|🇪🇸""", RegexOption.IGNORE_CASE),
        "KZ" to Regex("""казахстан|алмат|астан|kazakhstan|🇰🇿""", RegexOption.IGNORE_CASE),
        "AE" to Regex("""оаэ|дуба[йя]|emirates|dubai|🇦🇪""", RegexOption.IGNORE_CASE),
        "HK" to Regex("""гонконг|hong\s*kong|🇭🇰""", RegexOption.IGNORE_CASE),
        "IL" to Regex("""израил|тель-авив|israel|🇮🇱""", RegexOption.IGNORE_CASE),
        "IE" to Regex("""ирланд|дублин|ireland|🇮🇪""", RegexOption.IGNORE_CASE),
        "RO" to Regex("""румыни|бухарест|romania|🇷🇴""", RegexOption.IGNORE_CASE),
        "BG" to Regex("""болгари|софи[яи]|bulgaria|🇧🇬""", RegexOption.IGNORE_CASE),
        "MD" to Regex("""молдов|кишин|moldova|🇲🇩""", RegexOption.IGNORE_CASE),
        "GE" to Regex("""грузи|тбилис|georgia|🇬🇪""", RegexOption.IGNORE_CASE),
        "AM" to Regex("""армени|ереван|armenia|🇦🇲""", RegexOption.IGNORE_CASE),
        "BR" to Regex("""бразили|сан-паул|brazil|🇧🇷""", RegexOption.IGNORE_CASE),
        "AU" to Regex("""австрали|сидне|australia|🇦🇺""", RegexOption.IGNORE_CASE),
        "KR" to Regex("""коре[яи]|сеул|korea|🇰🇷""", RegexOption.IGNORE_CASE),
        "IN" to Regex("""инди[яи]|мумба|india|🇮🇳""", RegexOption.IGNORE_CASE),
        "PT" to Regex("""португали|лиссабон|portugal|🇵🇹""", RegexOption.IGNORE_CASE),
        "UA" to Regex("""украин|киев|ukraine|🇺🇦""", RegexOption.IGNORE_CASE),
        "HU" to Regex("""венгри|будапешт|hungary|🇭🇺""", RegexOption.IGNORE_CASE),
        "LU" to Regex("""люксембург|luxembourg|🇱🇺""", RegexOption.IGNORE_CASE),
        "ID" to Regex("""индонези|джакарт|indonesia|🇮🇩""", RegexOption.IGNORE_CASE)
    )

    private val RX_AI = Regex("""(?:gemini|chatgpt|openai|claude|\bai\b|нейросет)""", RegexOption.IGNORE_CASE)
    private val RX_STUB_PREFIX = Regex("""^(?:⌛|⏳|🚫|⛔|❌)""")

    fun detectGeoCode(remark: String, category: String): String {
        val low = remark.lowercase()
        if (RX_AI.containsMatchIn(remark)) return "AI"
        if (low.contains("lte") && (low.contains("автовыбор") || category == "auto")) return "LTE"
        if (category == "auto" || low.contains("автовыбор")) return "AUTO"
        for ((code, rx) in GEO_RULES) {
            if (rx.containsMatchIn(remark)) return code
        }
        if (category == "lte" || low.contains("lte") || low.contains("обход")) return "LTE"
        return "EU"
    }

    fun classifyProfile(cfg: JSONObject): VpnProfile {
        val remark = cfg.optString("remarks").ifBlank { "Маршрут AirlinesVPN" }
        val desc = cfg.optJSONObject("meta")?.optString("serverDescription").orEmpty()
        val outbounds = cfg.optJSONArray("outbounds") ?: JSONArray()

        val protocols = linkedSetOf<String>()
        val networks = linkedSetOf<String>()
        val securities = linkedSetOf<String>()
        val endpoints = mutableListOf<EndpointInfo>()
        var proxyCount = 0

        for (i in 0 until outbounds.length()) {
            val o = outbounds.optJSONObject(i) ?: continue
            val proto = o.optString("protocol")
            if (proto.isEmpty() || proto in setOf("freedom", "blackhole", "dns")) continue
            proxyCount++
            protocols.add(proto)
            val ss = o.optJSONObject("streamSettings")
            networks.add(ss?.optString("network").orEmpty().ifBlank { "tcp" })
            val sec = ss?.optString("security").orEmpty()
            if (sec.isNotEmpty()) securities.add(sec)

            val settings = o.optJSONObject("settings")
            when (proto) {
                "vless", "vmess" -> {
                    val vnext = settings?.optJSONArray("vnext")
                    if (vnext != null) {
                        for (j in 0 until vnext.length()) {
                            val v = vnext.optJSONObject(j) ?: continue
                            val addr = v.optString("address")
                            val port = v.optInt("port", 0)
                            if (addr.isNotEmpty() && port > 0) endpoints.add(EndpointInfo(addr, port, "tcp"))
                        }
                    }
                }
                "hysteria" -> {
                    val addr = settings?.optString("address").orEmpty()
                    val port = settings?.optInt("port", 0) ?: 0
                    if (addr.isNotEmpty() && port > 0) endpoints.add(EndpointInfo(addr, port, "udp"))
                }
                "trojan", "shadowsocks" -> {
                    val servers = settings?.optJSONArray("servers")
                    if (servers != null) {
                        for (j in 0 until servers.length()) {
                            val s = servers.optJSONObject(j) ?: continue
                            val addr = s.optString("address")
                            val port = s.optInt("port", 0)
                            if (addr.isNotEmpty() && port > 0) endpoints.add(EndpointInfo(addr, port, "tcp"))
                        }
                    }
                }
            }
        }

        val routing = cfg.optJSONObject("routing")
        val balancers = routing?.optJSONArray("balancers")
        val isBalancer = cfg.has("burstObservatory") || cfg.has("observatory") || (balancers != null && balancers.length() > 0)

        val isStub = RX_STUB_PREFIX.containsMatchIn(remark.trim())
            || (endpoints.isNotEmpty() && endpoints.all { isDummyEndpointHost(it.host) })
            || proxyCount == 0

        val low = remark.lowercase()
        val category = when {
            isBalancer || low.contains("автовыбор") || low.contains("gemini") -> "auto"
            low.contains("lte") || low.contains("мобильн") || low.contains("резерв") -> "lte"
            protocols.contains("hysteria") -> "hysteria"
            else -> "direct"
        }

        return VpnProfile(
            remark = remark,
            desc = desc,
            category = category,
            geoCode = detectGeoCode(remark, category),
            protocols = protocols.toList(),
            networks = networks.toList(),
            securities = securities.toList(),
            endpoints = endpoints,
            isBalancer = isBalancer,
            isStub = isStub,
            rawConfigJson = cfg.toString()
        )
    }

    fun parseSubscriptionResponse(
        url: String,
        rawBytes: ByteArray,
        headers: Map<String, String>
    ): SubscriptionData {
        val h = headers.mapKeys { it.key.lowercase() }
        val sigCheck = BrandCrypto.verifySubscriptionSignature(rawBytes, h["x-airlines-signature"])
        if (sigCheck.present && !sigCheck.valid) {
            throw SecurityException("Подпись подписки AirlinesVPN не прошла проверку (Ed25519). Возможна подмена ответа.")
        }

        val bodyText = String(rawBytes, Charsets.UTF_8).trim()
        val cfgList = mutableListOf<JSONObject>()
        try {
            if (bodyText.startsWith("[")) {
                val arr = JSONArray(bodyText)
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i)
                    if (item != null && item.optJSONArray("outbounds") != null) cfgList.add(item)
                }
            } else {
                val item = JSONObject(bodyText)
                if (item.optJSONArray("outbounds") != null) cfgList.add(item)
            }
        } catch (_: Throwable) {
            throw IllegalArgumentException("Не удалось разобрать JSON подписки. Убедитесь, что вставлена именно ссылка подписки AirlinesVPN.")
        }

        val allProfiles = cfgList.map { classifyProfile(it) }
        if (allProfiles.isEmpty()) {
            throw IllegalStateException("В подписке нет доступных маршрутов. Возможно, срок подписки истёк.")
        }

        val realProfiles = allProfiles.filter { !it.isStub }
        val stubWarning = if (realProfiles.isEmpty()) allProfiles.joinToString(" · ") { it.remark } else ""

        val userinfo = parseUserInfo(h["subscription-userinfo"])
        val title = decodeHeaderBase64(h["profile-title"]).ifBlank { "AirlinesVPN" }
        val announce = decodeHeaderBase64(h["announce"])
        val announceUrl = h["announce-url"].orEmpty().ifBlank { "https://t.me/AirlinesVPNbot" }
        val updateIntervalHours = (h["profile-update-interval"]?.toIntOrNull() ?: 4).coerceAtLeast(1)

        val antiDpi = AntiDpiHeaders(
            fragmentEnable = h["fragmentation-enable"] == "1",
            fragmentPackets = h["fragmentation-packets"].orEmpty().ifBlank { "tlshello" },
            fragmentLength = h["fragmentation-length"].orEmpty().ifBlank { "50-100" },
            fragmentInterval = h["fragmentation-interval"].orEmpty().ifBlank { "5" },
            fragmentMaxSplit = h["fragmentation-maxsplit"].orEmpty().ifBlank { "100-200" },
            noisesEnable = h["noises-enable"] == "1",
            noisesPacket = h["noises-packet"].orEmpty(),
            noisesPacketType = h["noises-packet-type"].orEmpty().ifBlank { "base64" },
            noisesDelay = h["noises-delay"].orEmpty().ifBlank { "50" },
            noisesRand = h["noises-rand"].orEmpty().ifBlank { "1-1024" }
        )

        return SubscriptionData(
            url = url,
            fetchedAt = System.currentTimeMillis(),
            title = title,
            announce = announce,
            announceUrl = announceUrl,
            updateIntervalHours = updateIntervalHours,
            userinfo = userinfo,
            antiDpi = antiDpi,
            ed25519Verified = sigCheck.present && sigCheck.valid,
            stubWarning = stubWarning,
            profiles = realProfiles.ifEmpty { allProfiles }
        )
    }

    fun fetchSubscription(rawUrl: String, hwid: String): SubscriptionData {
        var currentUrl = normalizeSubscriptionUrl(rawUrl)
        val deviceModel = "AirlinesVPN Android (${Build.MODEL ?: "Android"})"
        val osVer = Build.VERSION.RELEASE ?: "14"

        for (hop in 0..MAX_REDIRECTS) {
            val uri = URI(currentUrl)
            if (!uri.scheme.equals("https", ignoreCase = true)) {
                throw SecurityException("Редирект на небезопасный протокол заблокирован.")
            }
            if (!isAllowedHost(uri.host)) {
                throw SecurityException("Редирект на сторонний домен (${uri.host}) заблокирован политикой AirlinesVPN.")
            }

            val req = Request.Builder()
                .url(currentUrl)
                .header("User-Agent", "Happ/1.0")
                .header("Accept", "application/json, text/plain, */*")
                .header("x-hwid", hwid)
                .header("x-device-os", "Android")
                .header("x-ver-os", osVer)
                .header("x-device-model", deviceModel)
                .get()
                .build()

            httpClient.newCall(req).execute().use { resp ->
                if (resp.code in 300..399) {
                    val loc = resp.header("Location")
                        ?: throw IllegalStateException("Сервер вернул перенаправление без адреса.")
                    currentUrl = uri.resolve(loc).toASCIIString()
                    if (hop == MAX_REDIRECTS) {
                        throw IllegalStateException("Слишком много перенаправлений при загрузке подписки.")
                    }
                    return@use
                }

                if (resp.code !in 200..299) {
                    throw IllegalStateException("Сервер подписки ответил HTTP ${resp.code}. Проверьте актуальность ссылки в боте.")
                }

                val body = resp.body ?: throw IllegalStateException("Пустой ответ от сервера подписки.")
                val stream = body.byteStream()
                val buf = ByteArray(16 * 1024)
                val out = java.io.ByteArrayOutputStream()
                var total = 0
                while (true) {
                    val n = stream.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > MAX_BODY_BYTES) {
                        throw IllegalStateException("Ответ сервера подписки превышает допустимый размер (5 МБ).")
                    }
                    out.write(buf, 0, n)
                }

                val headerMap = mutableMapOf<String, String>()
                for (name in resp.headers.names()) {
                    headerMap[name.lowercase()] = resp.headers[name].orEmpty()
                }
                return parseSubscriptionResponse(currentUrl, out.toByteArray(), headerMap)
            }
        }
        throw IllegalStateException("Не удалось загрузить подписку.")
    }
}
