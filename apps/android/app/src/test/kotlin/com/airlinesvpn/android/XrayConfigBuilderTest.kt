package com.airlinesvpn.android

import com.airlinesvpn.android.core.AntiDpiHeaders
import com.airlinesvpn.android.core.AppSettings
import com.airlinesvpn.android.core.SubscriptionManager
import com.airlinesvpn.android.core.XrayConfigBuilder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayConfigBuilderTest {

    private fun sampleProfileJson(): JSONObject = JSONObject(
        """
        {
          "remarks": "🇫🇮 Финляндия",
          "outbounds": [
            {
              "tag": "proxy",
              "protocol": "vless",
              "settings": {"vnext": [{"address": "fi.node.invalid", "port": 443}]},
              "streamSettings": {"network": "tcp", "security": "reality"}
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}}
          ],
          "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
              {"type": "field", "domain": ["geosite:category-ru", "domain:ru"], "outboundTag": "direct"},
              {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"}
            ]
          }
        }
        """.trimIndent()
    )

    @Test
    fun buildTunnelConfigInjectsTunInboundAntiDpiAndDnsCapture() {
        val profile = SubscriptionManager.classifyProfile(sampleProfileJson())
        val settings = AppSettings(
            splitRu = true,
            blockAds = true,
            antiDpi = "auto",
            dnsPreset = "adguard",
            customProxy = listOf("openai.com"),
            customBlock = listOf("ads.test.com")
        )
        val outStr = XrayConfigBuilder.buildTunnelConfig(
            profile = profile,
            settings = settings,
            subAntiDpi = AntiDpiHeaders(fragmentEnable = true, fragmentLength = "50-100")
        )
        val out = JSONObject(outStr)
        assertFalse(out.has("remarks"))

        // Verify native TUN inbound + loopback SOCKS inbound
        val inbounds = out.getJSONArray("inbounds")
        assertEquals("tun-in", inbounds.getJSONObject(0).getString("tag"))
        assertEquals("tun", inbounds.getJSONObject(0).getString("protocol"))
        assertEquals(1500, inbounds.getJSONObject(0).getJSONObject("settings").getInt("mtu"))
        assertEquals("socks", inbounds.getJSONObject(1).getString("tag"))

        // Verify Anti-DPI finalmask.tcp injected on TCP Reality outbound
        val proxyOut = out.getJSONArray("outbounds").getJSONObject(0)
        val finalmask = proxyOut.getJSONObject("streamSettings").optJSONObject("finalmask")
        assertNotNull(finalmask)
        assertEquals("fragment", finalmask!!.getJSONArray("tcp").getJSONObject(0).getString("type"))

        // Verify AdBlock & DNS port 53 capture rules exist
        val rulesStr = out.getJSONObject("routing").getJSONArray("rules").toString()
        assertTrue(rulesStr.contains("dns-out"))
        assertTrue(rulesStr.contains("geosite:category-ads-all"))
        assertTrue(rulesStr.contains("domain:openai.com"))
        assertTrue(rulesStr.contains("domain:ads.test.com"))

        // Verify AdGuard DoH server configured
        val dnsStr = out.getJSONObject("dns").toString()
        assertTrue(dnsStr.contains("dns.adguard-dns.com"))
    }

    @Test
    fun buildTunnelConfigStripsRuRulesWhenSplitRuDisabled() {
        val profile = SubscriptionManager.classifyProfile(sampleProfileJson())
        val settings = AppSettings(splitRu = false, blockAds = false, antiDpi = "off")
        val out = JSONObject(XrayConfigBuilder.buildTunnelConfig(profile, settings))
        val rulesStr = out.getJSONObject("routing").getJSONArray("rules").toString()
        assertFalse(rulesStr.contains("geosite:category-ru"))
        assertFalse(rulesStr.contains("geoip:ru"))
        assertTrue(rulesStr.contains("192.168.0.0/16"))
    }

    @Test
    fun customDnsValidationRejectsLoopbackAndHttp() {
        assertTrue(XrayConfigBuilder.isValidCustomDns("1.1.1.1"))
        assertTrue(XrayConfigBuilder.isValidCustomDns("https://dns.quad9.net/dns-query"))
        assertFalse(XrayConfigBuilder.isValidCustomDns("127.0.0.1"))
        assertFalse(XrayConfigBuilder.isValidCustomDns("http://dns.example.com/dns-query"))
        assertFalse(XrayConfigBuilder.isValidCustomDns("https://user:pass@dns.example.com/dns-query"))
    }
}
