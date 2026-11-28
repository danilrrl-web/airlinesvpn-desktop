package com.airlinesvpn.android.core

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/**
 * Fail-closed Ed25519 + SHA-256 in-app APK updater for AirlinesVPN Android.
 * Mirrors apps/windows/src/updater.js:
 * - Hybrid mirrors: dl.airlinesvpn.com/android/latest.json -> airlinesvpn.com -> GitHub Releases fallback
 * - Automatic SOCKS5 tunnel fallback (127.0.0.1:10808) when VPN is active
 * - Strict HTTPS + host allowlist checked on EVERY redirect hop (max 5 hops)
 * - Anti-downgrade semver check + mandatory minVersion enforcement
 * - Streaming SHA-256 verification + pre-install SHA-256 re-verification
 */
object ApkUpdater {

    val MANIFEST_URLS = listOf(
        "https://dl.airlinesvpn.com/android/latest.json",
        "https://airlinesvpn.com/downloads/android/latest.json",
        "https://github.com/danilrrl-web/airlinesvpn-desktop/releases/latest/download/android-latest.json"
    )

    private const val MAX_MANIFEST_BYTES = 256 * 1024L
    private const val MAX_APK_BYTES = 180L * 1024L * 1024L
    private const val MAX_REDIRECTS = 5

    data class ManifestAsset(
        val fileName: String,
        val url: String,
        val fallbackUrl: String,
        val sha256: String,
        val size: Long
    )

    data class ReleaseManifest(
        val version: String,
        val minVersion: String,
        val notes: List<String>,
        val assets: Map<String, ManifestAsset>
    )

    private val _state = MutableStateFlow(UpdateState())
    val state: StateFlow<UpdateState> = _state.asStateFlow()

    @Volatile
    private var lastManifest: ReleaseManifest? = null

    @Volatile
    private var lastAsset: ManifestAsset? = null

    private fun buildClient(socksPort: Int = 0, readTimeoutSec: Long = 20): OkHttpClient {
        val b = OkHttpClient.Builder()
            .connectTimeout(14, TimeUnit.SECONDS)
            .readTimeout(readTimeoutSec, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
        if (socksPort > 0) {
            b.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort)))
        }
        return b.build()
    }

    fun parseSemver(v: String?): IntArray? {
        val m = Regex("""^v?(\d+)\.(\d+)\.(\d+)$""", RegexOption.IGNORE_CASE)
            .matchEntire(v.orEmpty().trim()) ?: return null
        return intArrayOf(m.groupValues[1].toInt(), m.groupValues[2].toInt(), m.groupValues[3].toInt())
    }

    fun compareSemver(a: String?, b: String?): Int {
        val pa = parseSemver(a) ?: return 0
        val pb = parseSemver(b) ?: return 0
        for (i in 0..2) {
            if (pa[i] != pb[i]) return if (pa[i] > pb[i]) 1 else -1
        }
        return 0
    }

    fun isAllowedUpdateUrl(rawUrl: String?): Boolean {
        return try {
            val u = URI(rawUrl.orEmpty().trim())
            if (!u.scheme.equals("https", ignoreCase = true)) return false
            if (!u.userInfo.isNullOrEmpty()) return false
            val h = u.host?.lowercase().orEmpty()
            if (h == "github.com") {
                val p = u.path.orEmpty()
                return p.startsWith("/danilrrl-web/airlinesvpn/") || p.startsWith("/danilrrl-web/airlinesvpn-desktop/")
            }
            h == "airlinesvpn.com" ||
                h.endsWith(".airlinesvpn.com") ||
                h == "addbestair.com" ||
                h.endsWith(".addbestair.com") ||
                h == "objects.githubusercontent.com" ||
                h == "release-assets.githubusercontent.com" ||
                h == "github-releases.githubusercontent.com"
        } catch (_: Throwable) {
            false
        }
    }

    fun verifyAndParseManifest(rawText: String): ReleaseManifest {
        val env = JSONObject(rawText)
        val payload = env.optString("payload")
        val signature = env.optString("signature")
        if (payload.isEmpty() || signature.isEmpty()) {
            throw IllegalArgumentException("Некорректный формат манифеста обновления")
        }
        val sig = BrandCrypto.verifyAndroidReleaseSignature(payload.toByteArray(Charsets.UTF_8), signature)
        if (!sig.present || !sig.valid) {
            throw SecurityException("Подпись Ed25519 манифеста обновления недействительна — обновление заблокировано")
        }

        val obj = JSONObject(payload)
        val version = obj.optString("version")
        if (parseSemver(version) == null) {
            throw IllegalArgumentException("Повреждённое содержимое манифеста обновления")
        }
        val assetsObj = obj.optJSONObject("assets")
            ?: throw IllegalArgumentException("Отсутствует список файлов обновления")

        val assetsMap = mutableMapOf<String, ManifestAsset>()
        val keys = assetsObj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val ao = assetsObj.optJSONObject(k) ?: continue
            assetsMap[k] = ManifestAsset(
                fileName = ao.optString("fileName"),
                url = ao.optString("url"),
                fallbackUrl = ao.optString("fallbackUrl"),
                sha256 = ao.optString("sha256").lowercase(),
                size = ao.optLong("size", 0L)
            )
        }

        val notesArr = obj.optJSONArray("notes")
        val notes = mutableListOf<String>()
        if (notesArr != null) {
            for (i in 0 until minOf(6, notesArr.length())) {
                val n = notesArr.optString(i).trim()
                if (n.isNotEmpty()) notes.add(n)
            }
        }

        return ReleaseManifest(
            version = version,
            minVersion = obj.optString("minVersion"),
            notes = notes,
            assets = assetsMap
        )
    }

    fun selectAssetForDevice(manifest: ReleaseManifest, supportedAbis: Array<String>): ManifestAsset? {
        val isArm64 = supportedAbis.any { it.equals("arm64-v8a", ignoreCase = true) }
        return if (isArm64) {
            manifest.assets["android-arm64"] ?: manifest.assets["android-universal"]
        } else {
            manifest.assets["android-universal"] ?: manifest.assets["android-arm64"]
        }
    }

    private fun fetchTextFollowingAllowedRedirects(urlStr: String, currentVersion: String, socksPort: Int): String {
        val client = buildClient(socksPort = socksPort, readTimeoutSec = 14)
        var current = urlStr
        for (hop in 0..MAX_REDIRECTS) {
            if (!isAllowedUpdateUrl(current)) {
                throw SecurityException("Недоверенный адрес обновления: $current")
            }
            val req = Request.Builder()
                .url(current)
                .header("User-Agent", "AirlinesVPN-Android/$currentVersion")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.code in listOf(301, 302, 303, 307, 308)) {
                    val loc = resp.header("Location") ?: throw IllegalStateException("Redirect without Location")
                    current = URI(current).resolve(loc).toASCIIString()
                    if (hop == MAX_REDIRECTS) throw IllegalStateException("Слишком много перенаправлений при обновлении")
                    return@use
                }
                if (resp.code != 200) throw IllegalStateException("HTTP ${resp.code}")
                val body = resp.body ?: throw IllegalStateException("Пустой ответ манифеста")
                val bytes = body.bytes()
                if (bytes.size > MAX_MANIFEST_BYTES) throw IllegalStateException("Слишком большой файл манифеста")
                return String(bytes, Charsets.UTF_8)
            }
        }
        throw IllegalStateException("Не удалось загрузить манифест")
    }

    suspend fun checkForUpdates(
        currentVersion: String,
        silent: Boolean = false,
        activeVpnSocksPort: Int = 0
    ): UpdateState = withContext(Dispatchers.IO) {
        if (_state.value.phase == UpdatePhase.DOWNLOADING) return@withContext _state.value
        _state.value = _state.value.copy(phase = UpdatePhase.CHECKING, currentVersion = currentVersion, error = "")

        var manifest: ReleaseManifest? = null
        var usedSource = ""
        var lastErr: Throwable? = null

        for (url in MANIFEST_URLS) {
            try {
                val raw = try {
                    fetchTextFollowingAllowedRedirects(url, currentVersion, 0)
                } catch (directErr: Throwable) {
                    if (activeVpnSocksPort > 0) {
                        fetchTextFollowingAllowedRedirects(url, currentVersion, activeVpnSocksPort)
                    } else {
                        throw directErr
                    }
                }
                manifest = verifyAndParseManifest(raw)
                usedSource = URI(url).host.orEmpty()
                break
            } catch (e: Throwable) {
                lastErr = e
                if (e is SecurityException && e.message.orEmpty().contains("Ed25519")) break
            }
        }

        if (manifest == null) {
            val next = if (silent) {
                _state.value.copy(phase = UpdatePhase.IDLE, error = "", checkedAtMs = System.currentTimeMillis())
            } else {
                _state.value.copy(
                    phase = UpdatePhase.ERROR,
                    error = lastErr?.message ?: "Не удалось проверить обновления",
                    checkedAtMs = System.currentTimeMillis()
                )
            }
            _state.value = next
            return@withContext next
        }

        val asset = selectAssetForDevice(manifest, Build.SUPPORTED_ABIS ?: arrayOf("arm64-v8a"))
        val hasNewer = compareSemver(manifest.version, currentVersion) > 0
        val mandatory = manifest.minVersion.isNotBlank() && compareSemver(currentVersion, manifest.minVersion) < 0

        if (!hasNewer || asset == null || asset.url.isBlank() || !Regex("""^[0-9a-f]{64}$""").matches(asset.sha256)) {
            lastManifest = null
            lastAsset = null
            val next = UpdateState(
                phase = UpdatePhase.UP_TO_DATE,
                currentVersion = currentVersion,
                version = manifest.version,
                source = usedSource,
                checkedAtMs = System.currentTimeMillis()
            )
            _state.value = next
            return@withContext next
        }

        if (!isAllowedUpdateUrl(asset.url) || (asset.fallbackUrl.isNotBlank() && !isAllowedUpdateUrl(asset.fallbackUrl))) {
            val next = _state.value.copy(
                phase = UpdatePhase.ERROR,
                error = "Недопустимый URL в манифесте обновления",
                checkedAtMs = System.currentTimeMillis()
            )
            _state.value = next
            return@withContext next
        }

        lastManifest = manifest
        lastAsset = asset
        val next = UpdateState(
            phase = UpdatePhase.AVAILABLE,
            currentVersion = currentVersion,
            version = manifest.version,
            minVersion = manifest.minVersion,
            mandatory = mandatory,
            notes = manifest.notes,
            source = usedSource,
            totalBytes = asset.size,
            expectedSha256 = asset.sha256,
            checkedAtMs = System.currentTimeMillis()
        )
        _state.value = next
        next
    }

    suspend fun downloadUpdate(context: Context, activeVpnSocksPort: Int = 0): File = withContext(Dispatchers.IO) {
        val manifest = lastManifest ?: throw IllegalStateException("Сначала проверьте наличие обновлений")
        val asset = lastAsset ?: throw IllegalStateException("Файл обновления не найден в манифесте")

        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        val finalFile = File(updatesDir, "AirlinesVPN-${manifest.version}.apk")
        val partFile = File(updatesDir, "AirlinesVPN-${manifest.version}.apk.part")

        if (finalFile.isFile && computeFileSha256(finalFile) == asset.sha256) {
            _state.value = _state.value.copy(
                phase = UpdatePhase.READY,
                percent = 100,
                downloadedBytes = finalFile.length(),
                totalBytes = finalFile.length(),
                downloadedPath = finalFile.absolutePath,
                expectedSha256 = asset.sha256,
                error = ""
            )
            return@withContext finalFile
        }
        finalFile.delete()

        _state.value = _state.value.copy(
            phase = UpdatePhase.DOWNLOADING,
            percent = 0,
            downloadedBytes = 0L,
            totalBytes = asset.size,
            error = ""
        )

        val candidates = buildList {
            add(asset.url)
            if (asset.fallbackUrl.isNotBlank() && asset.fallbackUrl != asset.url) add(asset.fallbackUrl)
        }

        var lastErr: Throwable? = null
        for (url in candidates) {
            val modes = if (activeVpnSocksPort > 0) listOf(0, activeVpnSocksPort) else listOf(0)
            for (sp in modes) {
                try {
                    downloadSingleFile(url, partFile, asset.sha256, asset.size, _state.value.currentVersion, sp)
                    if (!partFile.renameTo(finalFile)) {
                        partFile.copyTo(finalFile, overwrite = true)
                        partFile.delete()
                    }
                    _state.value = _state.value.copy(
                        phase = UpdatePhase.READY,
                        percent = 100,
                        downloadedBytes = finalFile.length(),
                        totalBytes = finalFile.length(),
                        downloadedPath = finalFile.absolutePath,
                        expectedSha256 = asset.sha256,
                        source = URI(url).host.orEmpty(),
                        error = ""
                    )
                    return@withContext finalFile
                } catch (e: Throwable) {
                    lastErr = e
                    partFile.delete()
                    if (e.message.orEmpty().contains("SHA-256")) break
                }
            }
        }

        val msg = lastErr?.message ?: "Не удалось скачать обновление"
        _state.value = _state.value.copy(phase = UpdatePhase.ERROR, error = msg)
        throw IllegalStateException(msg)
    }

    private fun downloadSingleFile(
        urlStr: String,
        partFile: File,
        expectedSha256: String,
        expectedSize: Long,
        currentVersion: String,
        socksPort: Int
    ) {
        val client = buildClient(socksPort = socksPort, readTimeoutSec = 45)
        var current = urlStr
        for (hop in 0..MAX_REDIRECTS) {
            if (!isAllowedUpdateUrl(current)) {
                throw SecurityException("Недоверенный адрес скачивания: $current")
            }
            val req = Request.Builder()
                .url(current)
                .header("User-Agent", "AirlinesVPN-Android/$currentVersion")
                .get()
                .build()

            client.newCall(req).execute().use { resp ->
                if (resp.code in listOf(301, 302, 303, 307, 308)) {
                    val loc = resp.header("Location") ?: throw IllegalStateException("Redirect without Location")
                    current = URI(current).resolve(loc).toASCIIString()
                    if (hop == MAX_REDIRECTS) throw IllegalStateException("Слишком много перенаправлений")
                    return@use
                }
                if (resp.code != 200) throw IllegalStateException("HTTP ${resp.code}")
                val body = resp.body ?: throw IllegalStateException("Пустой ответ APK")
                val totalBytes = body.contentLength().takeIf { it > 0 } ?: expectedSize
                if (totalBytes > MAX_APK_BYTES) throw IllegalStateException("Размер APK превышает лимит безопасности")

                val digest = MessageDigest.getInstance("SHA-256")
                var downloaded = 0L
                var lastEmit = 0L
                val buf = ByteArray(32 * 1024)

                FileOutputStream(partFile).use { fos ->
                    body.byteStream().use { ins ->
                        while (true) {
                            val n = ins.read(buf)
                            if (n <= 0) break
                            downloaded += n
                            if (downloaded > MAX_APK_BYTES) {
                                throw IllegalStateException("Превышен лимит размера файла")
                            }
                            digest.update(buf, 0, n)
                            fos.write(buf, 0, n)
                            val now = System.currentTimeMillis()
                            if (now - lastEmit > 160L) {
                                lastEmit = now
                                val pct = if (totalBytes > 0) ((downloaded * 100L) / totalBytes).toInt().coerceIn(0, 99) else 0
                                _state.value = _state.value.copy(
                                    phase = UpdatePhase.DOWNLOADING,
                                    downloadedBytes = downloaded,
                                    totalBytes = totalBytes,
                                    percent = pct
                                )
                            }
                        }
                    }
                }

                val actualSha = BrandCrypto.bytesToHex(digest.digest())
                if (actualSha != expectedSha256) {
                    partFile.delete()
                    throw SecurityException("Контрольная сумма SHA-256 обновления не совпала — файл отклонён")
                }
                return
            }
        }
    }

    fun launchApkInstaller(context: Context): Boolean {
        val st = _state.value
        val file = File(st.downloadedPath)
        if (!file.isFile || st.expectedSha256.isBlank()) return false
        val actualSha = computeFileSha256(file)
        if (actualSha != st.expectedSha256) {
            file.delete()
            _state.value = st.copy(phase = UpdatePhase.ERROR, downloadedPath = "", error = "Файл обновления повреждён (SHA-256)")
            return false
        }

        val apkUri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
        return true
    }

    fun computeFileSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        FileInputStream(file).use { fis ->
            while (true) {
                val n = fis.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return BrandCrypto.bytesToHex(digest.digest())
    }
}
