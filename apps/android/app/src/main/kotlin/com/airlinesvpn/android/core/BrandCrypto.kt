package com.airlinesvpn.android.core

import org.bouncycastle.math.ec.rfc8032.Ed25519
import java.util.Base64

/**
 * Cryptographic brand-lock & log sanitizer matching AirlinesVPN Desktop (brand-crypto.js).
 * Uses RFC 8032 pure-Java Ed25519 so verification works identically on Android API 24-35 & JVM tests.
 */
object BrandCrypto {

    // 1. Embedded AirlinesVPN Subscription Ed25519 public key (RFC 8032, 32 bytes raw hex)
    const val SUBSCRIPTION_PUB_HEX = "a71671d36ebfba2b16fc73627f1934d77b2d594c2ddb635a3afa5c216c7d6071"

    // 2. Separate Release Update Ed25519 public key (isolated offline release key)
    const val RELEASE_PUB_HEX = "6a66b14c4be858f94247117ca25ec6c6e35b276fc53edfa8894c53fda05cf5aa"

    // Domain separation prefix for Android release manifests
    val ANDROID_RELEASE_DOMAIN_PREFIX: ByteArray = "airlinesvpn-android-release-v1\n".toByteArray(Charsets.UTF_8)

    private val subPubBytes: ByteArray by lazy { hexToBytes(SUBSCRIPTION_PUB_HEX) }
    private val relPubBytes: ByteArray by lazy { hexToBytes(RELEASE_PUB_HEX) }

    data class SigCheckResult(
        val present: Boolean,
        val valid: Boolean
    )

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Odd hex length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }

    private fun verifyWithKey(pubKey: ByteArray, data: ByteArray, headerVal: String?): SigCheckResult {
        val raw = headerVal?.trim().orEmpty()
        if (raw.isEmpty()) return SigCheckResult(present = false, valid = false)
        if (!raw.lowercase().startsWith("ed25519:")) return SigCheckResult(present = true, valid = false)
        val sigBytes = try {
            decodeBase64(raw.substring(8).trim())
        } catch (_: Throwable) {
            return SigCheckResult(present = true, valid = false)
        }
        if (sigBytes.size != 64) return SigCheckResult(present = true, valid = false)
        return try {
            val ok = Ed25519.verify(sigBytes, 0, pubKey, 0, data, 0, data.size)
            SigCheckResult(present = true, valid = ok)
        } catch (_: Throwable) {
            SigCheckResult(present = true, valid = false)
        }
    }

    /**
     * Verifies X-Airlines-Signature ("ed25519:<base64>") against raw subscription bytes.
     */
    fun verifySubscriptionSignature(rawBody: ByteArray, headerVal: String?): SigCheckResult {
        return verifyWithKey(subPubBytes, rawBody, headerVal)
    }

    /**
     * Verifies signed Android release manifest using the separate Release Ed25519 key + domain prefix.
     */
    fun verifyAndroidReleaseSignature(payloadBytes: ByteArray, headerVal: String?): SigCheckResult {
        val prefixed = ByteArray(ANDROID_RELEASE_DOMAIN_PREFIX.size + payloadBytes.size)
        System.arraycopy(ANDROID_RELEASE_DOMAIN_PREFIX, 0, prefixed, 0, ANDROID_RELEASE_DOMAIN_PREFIX.size)
        System.arraycopy(payloadBytes, 0, prefixed, ANDROID_RELEASE_DOMAIN_PREFIX.size, payloadBytes.size)
        return verifyWithKey(relPubBytes, prefixed, headerVal)
    }

    /**
     * Android API 24-compatible Base64 decoder (works identically in JVM unit tests and Android API 24+).
     */
    fun decodeBase64(input: String): ByteArray {
        return try {
            android.util.Base64.decode(input, android.util.Base64.DEFAULT)
        } catch (_: Throwable) {
            Base64.getMimeDecoder().decode(input)
        }
    }

    fun encodeBase64(bytes: ByteArray): String {
        return try {
            android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        } catch (_: Throwable) {
            Base64.getEncoder().encodeToString(bytes)
        }
    }

    private val RX_SUB_TOKEN = Regex("""(/sub/)[A-Za-z0-9_=-]{6,}""", RegexOption.IGNORE_CASE)
    private val RX_UUID = Regex("""[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}""", RegexOption.IGNORE_CASE)
    private val RX_SECRETS = Regex("""(auth|password|token|shortId)["'\s:=]+[^\s"',;}\]]+""", RegexOption.IGNORE_CASE)

    /**
     * Redacts subscription tokens, UUIDs, Hysteria passwords, and shortIds before showing logs or copying support reports.
     */
    fun redactLogLine(line: String): String {
        return line
            .replace(RX_SUB_TOKEN, "$1[REDACTED]")
            .replace(RX_UUID, "[UUID]")
            .replace(RX_SECRETS, "$1=[REDACTED]")
    }
}
