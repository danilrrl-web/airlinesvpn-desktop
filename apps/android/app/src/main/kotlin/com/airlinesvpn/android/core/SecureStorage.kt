package com.airlinesvpn.android.core

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore AES-256-GCM encrypted store (API 24-35, zero deprecated wrappers).
 * Keeps subscription URL and cached VPN credentials encrypted at rest; never exposes plaintext in backup.
 */
class SecureStorage(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun encryptString(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val out = ByteArray(1 + iv.size + ct.size)
        out[0] = iv.size.toByte()
        System.arraycopy(iv, 0, out, 1, iv.size)
        System.arraycopy(ct, 0, out, 1 + iv.size, ct.size)
        return BrandCrypto.encodeBase64(out)
    }

    private fun decryptString(encoded: String): String? {
        return try {
            val raw = BrandCrypto.decodeBase64(encoded)
            if (raw.size < 14) return null
            val ivLen = raw[0].toInt() and 0xFF
            if (ivLen < 12 || raw.size <= 1 + ivLen) return null
            val iv = raw.copyOfRange(1, 1 + ivLen)
            val ct = raw.copyOfRange(1 + ivLen, raw.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }
    }

    fun getSubscriptionUrl(): String {
        val enc = prefs.getString(KEY_SUB_URL, null) ?: return ""
        return decryptString(enc).orEmpty()
    }

    fun saveSubscriptionUrl(url: String) {
        if (url.isBlank()) {
            prefs.edit().remove(KEY_SUB_URL).apply()
            return
        }
        try {
            prefs.edit().putString(KEY_SUB_URL, encryptString(url.trim())).apply()
        } catch (_: Throwable) {
            // Reset corrupted keystore alias if needed and retry once
            resetKeystoreAlias()
            prefs.edit().putString(KEY_SUB_URL, encryptString(url.trim())).apply()
        }
    }

    fun getCachedSubscription(): SubscriptionData? {
        val enc = prefs.getString(KEY_CACHED_SUB, null) ?: return null
        val json = decryptString(enc) ?: return null
        return SubscriptionData.fromJson(json)
    }

    fun saveCachedSubscription(sub: SubscriptionData?) {
        if (sub == null) {
            prefs.edit().remove(KEY_CACHED_SUB).apply()
            return
        }
        val raw = sub.toJson()
        try {
            prefs.edit().putString(KEY_CACHED_SUB, encryptString(raw)).apply()
        } catch (_: Throwable) {
            resetKeystoreAlias()
            prefs.edit().putString(KEY_CACHED_SUB, encryptString(raw)).apply()
        }
    }

    fun getSettings(): AppSettings {
        val raw = prefs.getString(KEY_SETTINGS, null) ?: return AppSettings()
        return try {
            val o = JSONObject(raw)
            val bypassed = if (o.has("bypassedPackages")) {
                o.optJSONArray("bypassedPackages").toStringSet()
            } else {
                AppSettings.DEFAULT_RU_BYPASS_PACKAGES
            }
            AppSettings(
                darkTheme = o.optBoolean("darkTheme", false),
                splitRu = o.optBoolean("splitRu", true),
                blockAds = o.optBoolean("blockAds", false),
                antiDpi = o.optString("antiDpi", "auto"),
                dnsPreset = o.optString("dnsPreset", "auto"),
                customDns = o.optString("customDns", ""),
                autoConnectOnBoot = o.optBoolean("autoConnectOnBoot", false),
                bypassedPackages = bypassed,
                customProxy = o.optJSONArray("customProxy").toStringList(),
                customDirect = o.optJSONArray("customDirect").toStringList(),
                customBlock = o.optJSONArray("customBlock").toStringList(),
                selectedRemark = o.optString("selectedRemark", ""),
                favorites = o.optJSONArray("favorites").toStringSet()
            )
        } catch (_: Throwable) {
            AppSettings()
        }
    }

    fun saveSettings(s: AppSettings) {
        val o = JSONObject()
        o.put("darkTheme", s.darkTheme)
        o.put("splitRu", s.splitRu)
        o.put("blockAds", s.blockAds)
        o.put("antiDpi", s.antiDpi)
        o.put("dnsPreset", s.dnsPreset)
        o.put("customDns", s.customDns)
        o.put("autoConnectOnBoot", s.autoConnectOnBoot)
        o.put("bypassedPackages", JSONArray(s.bypassedPackages.toList()))
        o.put("customProxy", JSONArray(s.customProxy))
        o.put("customDirect", JSONArray(s.customDirect))
        o.put("customBlock", JSONArray(s.customBlock))
        o.put("selectedRemark", s.selectedRemark)
        o.put("favorites", JSONArray(s.favorites.toList()))
        prefs.edit().putString(KEY_SETTINGS, o.toString()).apply()
    }

    fun clearAccount() {
        prefs.edit()
            .remove(KEY_SUB_URL)
            .remove(KEY_CACHED_SUB)
            .apply()
        val cur = getSettings()
        saveSettings(cur.copy(selectedRemark = ""))
    }

    private fun resetKeystoreAlias() {
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        } catch (_: Throwable) {
        }
    }

    private fun JSONArray?.toStringList(): List<String> {
        if (this == null) return emptyList()
        return List(length()) { optString(it) }.filter { it.isNotBlank() }
    }

    private fun JSONArray?.toStringSet(): Set<String> = toStringList().toSet()

    companion object {
        private const val PREFS_NAME = "airlinesvpn_secure_v1"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "airlinesvpn_aes256_gcm_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"

        private const val KEY_SUB_URL = "enc_sub_url"
        private const val KEY_CACHED_SUB = "enc_cached_sub"
        private const val KEY_SETTINGS = "app_settings_json"
    }
}
