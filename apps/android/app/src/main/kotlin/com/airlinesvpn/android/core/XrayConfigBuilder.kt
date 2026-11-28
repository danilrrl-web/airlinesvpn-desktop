package com.airlinesvpn.android.core

import org.json.JSONArray
import org.json.JSONObject

/**
 * Hardened, leak-free & loop-free Xray v26.11.9 JSON config builder for Android native TUN (`xray.tun.fd`).
 * Mirrors apps/windows/src/vpn-engine.js `_prepareXrayConfig` with 100% protocol parity:
 * - Native Xray `tun` inbound (`tun-in`) + local `127.0.0.1:10808` SOCKS5 inbound for Exit IP & Diagnostics
 * - Anti-DPI `finalmask.tcp` fragment (raw TCP TLS/Reality only, preserves XHTTP LTE & Hysteria2)
 * - RU split-tunneling (`geoip:ru` + `geosite:category-ru`), AdBlock (`geosite:category-ads-all`), DoH DNS presets
 * - Zero DNS leak (`tun-in` port 53 -> `dns-out` -> `dns-module` with bootstrap + RU + remote DoH)
 */
object XrayConfigBuilder {

    const val LOCAL_SOCKS_PORT = 10808
    const val TUN_MTU = 1500

    private val RU_DOMAIN_PATTERNS = setOf(
        "geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai",
        "domain:xn--80adxhks", "domain:xn--d1acj3b", "domain:xn--80asehdb",
        "domain:alfabank.st", "domain:wbstatic.net", "domain:qiwi.com",
        "domain:more.tv", "domain:level.travel", "domain:kaspersky.com"
    )

    private data class DnsPresetDef(val servers: List<String>, val hosts: Map<String, String>)

    private val DNS_PRESETS: Map<String, DnsPresetDef> = mapOf(
        "auto" to DnsPresetDef(listOf("1.1.1.1", "1.0.0.1"), emptyMap()),
        "adguard" to DnsPresetDef(
            listOf("https://dns.adguard-dns.com/dns-query", "94.140.14.14"),
            mapOf("dns.adguard-dns.com" to "94.140.14.14")
        ),
        "cloudflare-doh" to DnsPresetDef(
            listOf("https://1.1.1.1/dns-query", "1.0.0.1"),
            emptyMap()
        ),
        "google" to DnsPresetDef(
            listOf("https://dns.google/dns-query", "8.8.8.8"),
            mapOf("dns.google" to "8.8.8.8")
        ),
        "quad9" to DnsPresetDef(
            listOf("https://dns.quad9.net/dns-query", "9.9.9.9"),
            mapOf("dns.quad9.net" to "9.9.9.9")
        )
    )

    private val IPV4_REGEX = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")
    private val IPV4_CIDR_REGEX = Regex("""^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$""")
    private val DOMAIN_PREFIX_REGEX = Regex("""^(domain:|full:|geosite:|regexp:)""")
    private val CLEAN_DOMAIN_REGEX = Regex("""^[a-z0-9.-]+\.[a-z]{2,}$""", RegexOption.IGNORE_CASE)

    data class SplitEntries(val domains: List<String>, val ips: List<String>)

    fun isIpv4(s: String): Boolean {
        if (!IPV4_REGEX.matches(s)) return false
        return s.split('.').all { (it.toIntOrNull() ?: -1) in 0..255 }
    }

    fun isValidCustomDns(raw: String): Boolean {
        val s = raw.trim()
        if (s.isEmpty() || s.length > 180) return false
        if (isIpv4(s)) {
            return !s.startsWith("127.") && !s.startsWith("0.") && !s.startsWith("169.254.")
        }
        return try {
            val u = java.net.URI(s)
            if (!u.scheme.equals("https", ignoreCase = true)) return false
            if (!u.userInfo.isNullOrEmpty()) return false
            val h = u.host?.lowercase().orEmpty()
            h.isNotEmpty() && h != "localhost" && h != "::1" && !h.startsWith("127.") && !h.startsWith("0.")
        } catch (_: Throwable) {
            false
        }
    }

    fun splitDomainsAndIps(entries: List<String>): SplitEntries {
        val domains = linkedSetOf<String>()
        val ips = linkedSetOf<String>()
        for (raw in entries) {
            val s = raw.trim().lowercase()
            if (s.isEmpty() || s.length > 180) continue
            when {
                DOMAIN_PREFIX_REGEX.containsMatchIn(s) -> domains.add(s)
                IPV4_CIDR_REGEX.matches(s) -> {
                    val parts = s.split('/')
                    val mask = if (parts.size > 1) parts[1].toIntOrNull() ?: -1 else 32
                    if (isIpv4(parts[0]) && mask in 0..32) ips.add(s)
                }
                s.contains(':') -> {
                    val parts = s.split('/')
                    val mask = if (parts.size > 1) parts[1].toIntOrNull() ?: -1 else 128
                    if (parts[0].contains(':') && mask in 0..128) ips.add(s)
                }
                else -> {
                    val clean = s.replace(Regex("""^https?://"""), "")
                        .replace(Regex("""/.*$"""), "")
                        .replace(Regex("""^\*\."""), "")
                    if (CLEAN_DOMAIN_REGEX.matches(clean)) domains.add("domain:$clean")
                }
            }
        }
        return SplitEntries(domains.toList(), ips.toList())
    }

    private fun isRuDomainEntry(d: String): Boolean {
        val low = d.lowercase()
        return low in RU_DOMAIN_PATTERNS || low.contains("category-ru")
    }

    fun buildTunnelConfig(
        profile: VpnProfile,
        settings: AppSettings,
        subAntiDpi: AntiDpiHeaders = AntiDpiHeaders(),
        socksPort: Int = LOCAL_SOCKS_PORT
    ): String {
        val cfg = JSONObject(profile.rawConfigJson)
        cfg.remove("remarks")
        cfg.remove("meta")

        cfg.put("log", JSONObject().put("loglevel", "warning"))
        cfg.put("stats", JSONObject())
        cfg.put(
            "policy",
            JSONObject()
                .put("levels", JSONObject().put("0", JSONObject().put("statsUserUplink", true).put("statsUserDownlink", true)))
                .put(
                    "system",
                    JSONObject()
                        .put("statsInboundUplink", true)
                        .put("statsInboundDownlink", true)
                        .put("statsOutboundUplink", true)
                        .put("statsOutboundDownlink", true)
                )
        )

        // Native Xray TUN inbound (reads xray.tun.fd set by CoreController.startLoop) + loopback SOCKS5 for Exit IP & Diagnostics
        val sniffing = JSONObject()
            .put("enabled", true)
            .put("routeOnly", false)
            .put("destOverride", JSONArray(listOf("http", "tls", "quic")))

        val inbounds = JSONArray()
            .put(
                JSONObject()
                    .put("tag", "tun-in")
                    .put("protocol", "tun")
                    .put(
                        "settings",
                        JSONObject()
                            .put("name", "tun0")
                            .put("mtu", TUN_MTU)
                            .put("userLevel", 0)
                    )
                    .put("sniffing", sniffing)
            )
            .put(
                JSONObject()
                    .put("tag", "socks")
                    .put("port", socksPort)
                    .put("listen", "127.0.0.1")
                    .put("protocol", "socks")
                    .put("settings", JSONObject().put("udp", true).put("auth", "noauth"))
                    .put("sniffing", JSONObject(sniffing.toString()))
            )
        cfg.put("inbounds", inbounds)

        val outbounds = cfg.optJSONArray("outbounds") ?: JSONArray().also { cfg.put("outbounds", it) }
        ensureOutbound(outbounds, "direct", "freedom", JSONObject())
        ensureOutbound(outbounds, "block", "blackhole", JSONObject())
        ensureOutbound(outbounds, "dns-out", "dns", null)

        // Primary proxy outbound or balancer tag for custom "Always via VPN" rules
        var firstProxyTag = "proxy"
        for (i in 0 until outbounds.length()) {
            val o = outbounds.optJSONObject(i) ?: continue
            val proto = o.optString("protocol")
            if (proto.isNotEmpty() && proto !in setOf("freedom", "blackhole", "dns")) {
                firstProxyTag = o.optString("tag").ifBlank { "proxy" }
                break
            }
        }
        val routingObj = cfg.optJSONObject("routing") ?: JSONObject().put("domainStrategy", "IPIfNonMatch").put("rules", JSONArray()).also {
            cfg.put("routing", it)
        }
        if (routingObj.optJSONArray("rules") == null) routingObj.put("rules", JSONArray())
        val balancers = routingObj.optJSONArray("balancers")
        val firstBalancerTag = balancers?.optJSONObject(0)?.optString("tag").orEmpty()

        // Anti-DPI: Xray v26.11.9 native finalmask.tcp fragment (strictly TCP TLS/Reality, never XHTTP/Hysteria2)
        val wantFrag = settings.antiDpi == "fragment" || (settings.antiDpi == "auto" && subAntiDpi.fragmentEnable)
        if (wantFrag) {
            val fragSettings = JSONObject()
                .put("packets", subAntiDpi.fragmentPackets.ifBlank { "tlshello" })
                .put("length", subAntiDpi.fragmentLength.ifBlank { "50-100" })
                .put("interval", subAntiDpi.fragmentInterval.ifBlank { "5" })
                .put("maxSplit", subAntiDpi.fragmentMaxSplit.ifBlank { "100-200" })
            for (i in 0 until outbounds.length()) {
                val out = outbounds.optJSONObject(i) ?: continue
                val proto = out.optString("protocol")
                if (proto in setOf("freedom", "blackhole", "dns", "hysteria")) continue
                val ss = out.optJSONObject("streamSettings") ?: continue
                val netType = ss.optString("network").ifBlank { "tcp" }
                val sec = ss.optString("security")
                if (netType == "tcp" && (sec == "tls" || sec == "reality") && !ss.has("finalmask")) {
                    val fragObj = JSONObject().put("type", "fragment").put("settings", JSONObject(fragSettings.toString()))
                    ss.put("finalmask", JSONObject().put("tcp", JSONArray().put(fragObj)))
                }
            }
        }

        // Custom domain / IP rules
        val customProxy = splitDomainsAndIps(settings.customProxy)
        val customDirect = splitDomainsAndIps(settings.customDirect)
        val customBlock = splitDomainsAndIps(settings.customBlock)

        // DNS configuration: Bootstrap -> RU Direct -> Remote DoH / Preset (0% DNS leak!)
        val bootstrapDnsIp = "77.88.8.8"
        val proxyHostDomains = linkedSetOf("domain:airlinesvpn.com", "domain:addbestair.com")
        for (ep in profile.endpoints) {
            if (ep.host.isNotBlank() && !isIpv4(ep.host) && !ep.host.contains(':')) {
                proxyHostDomains.add("full:${ep.host}")
            }
        }

        val preset = if (settings.dnsPreset == "custom" && isValidCustomDns(settings.customDns)) {
            DnsPresetDef(listOf(settings.customDns.trim(), "1.1.1.1"), emptyMap())
        } else {
            DNS_PRESETS[settings.dnsPreset] ?: DNS_PRESETS.getValue("auto")
        }

        val dnsServers = JSONArray()
        dnsServers.put(
            JSONObject()
                .put("address", bootstrapDnsIp)
                .put("domains", JSONArray(proxyHostDomains.toList()))
                .put("skipFallback", true)
        )

        val directDnsDomains = linkedSetOf<String>()
        if (settings.splitRu) {
            directDnsDomains.addAll(
                listOf(
                    "geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai",
                    "domain:xn--80adxhks", "domain:alfabank.st", "domain:wbstatic.net",
                    "domain:qiwi.com", "domain:more.tv", "domain:level.travel", "domain:kaspersky.com"
                )
            )
        }
        directDnsDomains.addAll(customDirect.domains)
        if (directDnsDomains.isNotEmpty()) {
            dnsServers.put(
                JSONObject()
                    .put("address", "77.88.8.8")
                    .put("domains", JSONArray(directDnsDomains.toList()))
                    .put("skipFallback", true)
            )
        }
        for (srv in preset.servers) dnsServers.put(srv)

        val hosts = JSONObject()
        val existingHosts = cfg.optJSONObject("dns")?.optJSONObject("hosts")
        if (existingHosts != null) {
            val keys = existingHosts.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                hosts.put(k, existingHosts.get(k))
            }
        }
        for ((k, v) in preset.hosts) hosts.put(k, v)

        cfg.put(
            "dns",
            JSONObject()
                .put("tag", "dns-module")
                .put("queryStrategy", "UseIPv4")
                .put("hosts", hosts)
                .put("servers", dnsServers)
        )

        // Strip RU direct rules if splitRu == false
        val origRules = routingObj.optJSONArray("rules") ?: JSONArray()
        val filteredOrigRules = mutableListOf<JSONObject>()
        if (!settings.splitRu) {
            for (i in 0 until origRules.length()) {
                val r = origRules.optJSONObject(i) ?: continue
                if (r.optString("outboundTag") != "direct") {
                    filteredOrigRules.add(r)
                    continue
                }
                val clone = JSONObject(r.toString())
                val domArr = clone.optJSONArray("domain")
                if (domArr != null) {
                    val kept = JSONArray()
                    for (j in 0 until domArr.length()) {
                        val d = domArr.optString(j)
                        if (d.isNotEmpty() && !isRuDomainEntry(d)) kept.put(d)
                    }
                    if (kept.length() > 0) clone.put("domain", kept) else clone.remove("domain")
                }
                val ipArr = clone.optJSONArray("ip")
                if (ipArr != null) {
                    val kept = JSONArray()
                    for (j in 0 until ipArr.length()) {
                        val ip = ipArr.optString(j)
                        if (ip.isNotEmpty() && ip.lowercase() != "geoip:ru") kept.put(ip)
                    }
                    if (kept.length() > 0) clone.put("ip", kept) else clone.remove("ip")
                }
                if (clone.has("domain") || clone.has("ip") || clone.has("port") || clone.has("inboundTag") || clone.has("protocol") || clone.has("network")) {
                    filteredOrigRules.add(clone)
                }
            }
            filteredOrigRules.add(
                0,
                JSONObject()
                    .put("type", "field")
                    .put("outboundTag", "direct")
                    .put("ip", JSONArray(listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")))
            )
        } else {
            for (i in 0 until origRules.length()) {
                origRules.optJSONObject(i)?.let { filteredOrigRules.add(it) }
            }
        }

        // Build final prioritized routing rules list
        val finalRules = JSONArray()
        // 1. Capture ALL port-53 DNS packets entering TUN/SOCKS -> dns-out
        finalRules.put(
            JSONObject()
                .put("type", "field")
                .put("inboundTag", JSONArray(listOf("tun-in", "socks")))
                .put("port", 53)
                .put("outboundTag", "dns-out")
        )
        // 2. Bootstrap & RU direct DNS queries exit directly over physical network
        finalRules.put(
            JSONObject()
                .put("type", "field")
                .put("inboundTag", JSONArray(listOf("dns-module")))
                .put("ip", JSONArray(listOf(bootstrapDnsIp)))
                .put("outboundTag", "direct")
        )
        // 3. AdBlock & user custom rules (higher priority than default geoip:ru / balancer)
        if (settings.blockAds) {
            finalRules.put(
                JSONObject()
                    .put("type", "field")
                    .put("domain", JSONArray(listOf("geosite:category-ads-all")))
                    .put("outboundTag", "block")
            )
        }
        if (customBlock.domains.isNotEmpty()) {
            finalRules.put(JSONObject().put("type", "field").put("domain", JSONArray(customBlock.domains)).put("outboundTag", "block"))
        }
        if (customBlock.ips.isNotEmpty()) {
            finalRules.put(JSONObject().put("type", "field").put("ip", JSONArray(customBlock.ips)).put("outboundTag", "block"))
        }
        if (customDirect.domains.isNotEmpty()) {
            finalRules.put(JSONObject().put("type", "field").put("domain", JSONArray(customDirect.domains)).put("outboundTag", "direct"))
        }
        if (customDirect.ips.isNotEmpty()) {
            finalRules.put(JSONObject().put("type", "field").put("ip", JSONArray(customDirect.ips)).put("outboundTag", "direct"))
        }
        if (customProxy.domains.isNotEmpty()) {
            val r = JSONObject().put("type", "field").put("domain", JSONArray(customProxy.domains))
            if (firstBalancerTag.isNotEmpty()) r.put("balancerTag", firstBalancerTag) else r.put("outboundTag", firstProxyTag)
            finalRules.put(r)
        }
        if (customProxy.ips.isNotEmpty()) {
            val r = JSONObject().put("type", "field").put("ip", JSONArray(customProxy.ips))
            if (firstBalancerTag.isNotEmpty()) r.put("balancerTag", firstBalancerTag) else r.put("outboundTag", firstProxyTag)
            finalRules.put(r)
        }
        // 4. Append original profile rules
        for (r in filteredOrigRules) finalRules.put(r)
        routingObj.put("rules", finalRules)

        return cfg.toString()
    }

    /**
     * Builds a clean minimal Xray config for Libv2ray.measureOutboundDelay(cfg, url).
     * Keeps full outbound chain (including LTE dialerProxy hops & balancers) and strips inbounds.
     */
    fun buildUrlTestConfig(profile: VpnProfile, subAntiDpi: AntiDpiHeaders = AntiDpiHeaders(), antiDpiMode: String = "auto"): String {
        val cfg = JSONObject(profile.rawConfigJson)
        cfg.remove("remarks")
        cfg.remove("meta")
        cfg.remove("inbounds")
        cfg.put("log", JSONObject().put("loglevel", "none"))

        val outbounds = cfg.optJSONArray("outbounds") ?: JSONArray()
        val wantFrag = antiDpiMode == "fragment" || (antiDpiMode == "auto" && subAntiDpi.fragmentEnable)
        if (wantFrag) {
            val fragSettings = JSONObject()
                .put("packets", subAntiDpi.fragmentPackets.ifBlank { "tlshello" })
                .put("length", subAntiDpi.fragmentLength.ifBlank { "50-100" })
                .put("interval", subAntiDpi.fragmentInterval.ifBlank { "5" })
                .put("maxSplit", subAntiDpi.fragmentMaxSplit.ifBlank { "100-200" })
            for (i in 0 until outbounds.length()) {
                val out = outbounds.optJSONObject(i) ?: continue
                val proto = out.optString("protocol")
                if (proto in setOf("freedom", "blackhole", "dns", "hysteria")) continue
                val ss = out.optJSONObject("streamSettings") ?: continue
                if (ss.optString("network").ifBlank { "tcp" } == "tcp" &&
                    (ss.optString("security") == "tls" || ss.optString("security") == "reality") &&
                    !ss.has("finalmask")
                ) {
                    ss.put("finalmask", JSONObject().put("tcp", JSONArray().put(JSONObject().put("type", "fragment").put("settings", fragSettings))))
                }
            }
        }
        return cfg.toString()
    }

    private fun ensureOutbound(arr: JSONArray, tag: String, protocol: String, settings: JSONObject?) {
        for (i in 0 until arr.length()) {
            if (arr.optJSONObject(i)?.optString("tag") == tag) return
        }
        val o = JSONObject().put("tag", tag).put("protocol", protocol)
        if (settings != null) o.put("settings", settings)
        arr.put(o)
    }
}
