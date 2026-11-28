package com.airlinesvpn.android

import com.airlinesvpn.android.core.ApkUpdater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkUpdaterTest {

    @Test
    fun semverComparisonAndAntiDowngrade() {
        assertEquals(1, ApkUpdater.compareSemver("1.0.1", "1.0.0"))
        assertEquals(1, ApkUpdater.compareSemver("2.0.0", "1.9.9"))
        assertEquals(0, ApkUpdater.compareSemver("v1.0.0", "1.0.0"))
        assertEquals(-1, ApkUpdater.compareSemver("1.0.0", "1.1.0"))
    }

    @Test
    fun updateUrlAllowlistBlocksUntrustedDomainsAndCleartext() {
        assertTrue(ApkUpdater.isAllowedUpdateUrl("https://dl.airlinesvpn.com/android/latest.json"))
        assertTrue(ApkUpdater.isAllowedUpdateUrl("https://dl.airlinesvpn.com/android/AirlinesVPN-1.0.0-arm64.apk"))
        assertTrue(ApkUpdater.isAllowedUpdateUrl("https://github.com/danilrrl-web/airlinesvpn-desktop/releases/download/android-v1.0.0/AirlinesVPN-1.0.0-arm64.apk"))
        assertTrue(ApkUpdater.isAllowedUpdateUrl("https://objects.githubusercontent.com/some-release-blob"))

        assertFalse(ApkUpdater.isAllowedUpdateUrl("http://dl.airlinesvpn.com/android/latest.json"))
        assertFalse(ApkUpdater.isAllowedUpdateUrl("https://evil.com/AirlinesVPN.apk"))
        assertFalse(ApkUpdater.isAllowedUpdateUrl("https://github.com/attacker/repo/releases/download/v1/a.apk"))
    }

    @Test(expected = SecurityException::class)
    fun verifyManifestFailsClosedOnInvalidEd25519Signature() {
        val raw = """{"payload":"{\"version\":\"2.0.0\",\"assets\":{}}","signature":"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}"""
        ApkUpdater.verifyAndParseManifest(raw)
    }
}
