package com.airlinesvpn.android

import com.airlinesvpn.android.core.BrandCrypto
import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class BrandCryptoTest {

    @Test
    fun verifySubscriptionRejectsMissingAndMalformed() {
        val body = """[{"outbounds":[]}]""".toByteArray()
        assertFalse(BrandCrypto.verifySubscriptionSignature(body, null).present)
        assertFalse(BrandCrypto.verifySubscriptionSignature(body, "").present)

        val wrongPrefix = BrandCrypto.verifySubscriptionSignature(body, "rsa:AAAA")
        assertTrue(wrongPrefix.present)
        assertFalse(wrongPrefix.valid)

        val badLen = BrandCrypto.verifySubscriptionSignature(body, "ed25519:AAAA")
        assertTrue(badLen.present)
        assertFalse(badLen.valid)

        val fake64 = BrandCrypto.encodeBase64(ByteArray(64) { 7 })
        val forged = BrandCrypto.verifySubscriptionSignature(body, "ed25519:$fake64")
        assertTrue(forged.present)
        assertFalse(forged.valid)
    }

    @Test
    fun verifyAndroidReleaseRejectsForgedSignature() {
        val payload = """{"version":"1.0.1","assets":{}}""".toByteArray()
        val fake64 = BrandCrypto.encodeBase64(ByteArray(64) { 1 })
        val res = BrandCrypto.verifyAndroidReleaseSignature(payload, "ed25519:$fake64")
        assertTrue(res.present)
        assertFalse(res.valid)
    }

    @Test
    fun ed25519Rfc8032RoundTripWorks() {
        val priv = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val pub = ByteArray(32)
        Ed25519.generatePublicKey(priv, 0, pub, 0)
        val msg = "airlinesvpn-android-release-v1\n{\"version\":\"1.0.0\"}".toByteArray()
        val sig = ByteArray(64)
        Ed25519.sign(priv, 0, msg, 0, msg.size, sig, 0)
        assertTrue(Ed25519.verify(sig, 0, pub, 0, msg, 0, msg.size))

        msg[msg.size - 2] = '9'.code.toByte()
        assertFalse(Ed25519.verify(sig, 0, pub, 0, msg, 0, msg.size))
    }

    @Test
    fun redactLogLineStripsAllSecrets() {
        val raw = "GET https://sub.airlinesvpn.com/sub/AbCdEf123456 uuid=123e4567-e89b-12d3-a456-426614174000 password=\"supersecret\" shortId:deadbeef"
        val clean = BrandCrypto.redactLogLine(raw)
        assertFalse(clean.contains("AbCdEf123456"))
        assertFalse(clean.contains("123e4567"))
        assertFalse(clean.contains("supersecret"))
        assertFalse(clean.contains("deadbeef"))
        assertTrue(clean.contains("/sub/[REDACTED]"))
        assertTrue(clean.contains("[UUID]"))
        assertEquals(64, BrandCrypto.SUBSCRIPTION_PUB_HEX.length)
        assertEquals(64, BrandCrypto.RELEASE_PUB_HEX.length)
    }
}
