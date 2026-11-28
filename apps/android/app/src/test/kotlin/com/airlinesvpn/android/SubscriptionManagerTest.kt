package com.airlinesvpn.android

import com.airlinesvpn.android.core.SubscriptionManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionManagerTest {

    @Test
    fun normalizeSubscriptionUrlAcceptsOfficialAndExtractsFromBotText() {
        val botMsg = "Ваша ссылка: https://sub.airlinesvpn.com/sub/testToken123! Приятного полёта."
        assertEquals(
            "https://sub.airlinesvpn.com/sub/testToken123",
            SubscriptionManager.normalizeSubscriptionUrl(botMsg)
        )

        val deep = "airlinesvpn://add/https%3A%2F%2Fsub.addbestair.com%2Fsub%2Fabc999"
        assertEquals(
            "https://sub.addbestair.com/sub/abc999",
            SubscriptionManager.normalizeSubscriptionUrl(deep)
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun normalizeSubscriptionUrlRejectsThirdPartyHost() {
        SubscriptionManager.normalizeSubscriptionUrl("https://evil.example.com/sub/123")
    }

    @Test(expected = IllegalArgumentException::class)
    fun normalizeSubscriptionUrlRejectsCleartextHttp() {
        SubscriptionManager.normalizeSubscriptionUrl("http://sub.airlinesvpn.com/sub/123")
    }

    @Test
    fun detectGeoCodeCoversCountriesAndSpecialCategories() {
        assertEquals("AI", SubscriptionManager.detectGeoCode("🤖 Gemini / ChatGPT", "auto"))
        assertEquals("LTE", SubscriptionManager.detectGeoCode("LTE | Автовыбор", "auto"))
        assertEquals("AUTO", SubscriptionManager.detectGeoCode("Автовыбор сервера", "auto"))
        assertEquals("DE", SubscriptionManager.detectGeoCode("🇩🇪 Германия · Франкфурт", "direct"))
        assertEquals("FI", SubscriptionManager.detectGeoCode("Финляндия · Хельсинки", "direct"))
        assertEquals("NL", SubscriptionManager.detectGeoCode("Нидерланды-2", "direct"))
        assertEquals("SE", SubscriptionManager.detectGeoCode("Швеция", "direct"))
    }

    @Test
    fun parseSubscriptionResponseExtractsProfilesAndHeaders() {
        val body = """
            [
              {
                "remarks": "🇩🇪 Германия · VLESS",
                "meta": {"serverDescription": "Стабильный маршрут"},
                "outbounds": [
                  {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "de.example.net", "port": 443}]},
                    "streamSettings": {"network": "tcp", "security": "reality"}
                  }
                ]
              }
            ]
        """.trimIndent().toByteArray()

        val headers = mapOf(
            "profile-title" to "base64:QWlybGluZXNWUE4=",
            "subscription-userinfo" to "upload=100; download=200; total=1000; expire=1900000000",
            "fragmentation-enable" to "1",
            "fragmentation-length" to "40-80"
        )
        val sub = SubscriptionManager.parseSubscriptionResponse("https://sub.airlinesvpn.com/sub/xyz", body, headers)
        assertEquals("AirlinesVPN", sub.title)
        assertEquals(1, sub.profiles.size)
        assertEquals("DE", sub.profiles[0].geoCode)
        assertTrue(sub.antiDpi.fragmentEnable)
        assertEquals("40-80", sub.antiDpi.fragmentLength)
        assertEquals(1900000000L, sub.userinfo.expire)
        assertFalse(sub.ed25519Verified)
    }
}
