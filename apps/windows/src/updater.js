'use strict';

/**
 * AirlinesVPN Desktop In-App Auto-Updater (Windows — Setup.exe & Portable.exe).
 * Security architecture:
 * - Hybrid mirror order: dl.airlinesvpn.com -> airlinesvpn.com/downloads -> GitHub Releases fallback.
 * - Optional automatic tunnel fallback via local active VPN SOCKS5 proxy (vital in Russia!).
 * - FAIL-CLOSED Ed25519 verification of signed manifest envelope ({ payload, signature }) against embedded public key.
 * - Strict HTTPS-only & host-allowlist verification on EVERY redirect hop (max 5 hops).
 * - Anti-downgrade semver check + mandatory `minVersion` enforcement.
 * - Streaming SHA-256 verification (max 350 MB cap) + pre-exec SHA-256 re-verification inside PowerShell (0% TOCTOU).
 * - Seamless in-place upgrade: Setup.exe /S (silent NSIS) or atomic Portable.exe swap + automatic relaunch!
 */

const fs = require('fs');
const path = require('path');
const net = require('net');
const tls = require('tls');
const https = require('https');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { EventEmitter } = require('events');
const brandCrypto = require('./brand-crypto');

const SYSTEM_ROOT = process.env.SystemRoot || 'C:\\Windows';
const BIN_POWERSHELL = path.join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');

const MANIFEST_URLS = [
  'https://dl.airlinesvpn.com/desktop/latest.json',
  'https://airlinesvpn.com/downloads/desktop/latest.json',
  'https://github.com/danilrrl-web/airlinesvpn/releases/latest/download/latest.json',
];

const MAX_MANIFEST_BYTES = 256 * 1024;
const MAX_ASSET_BYTES = 350 * 1024 * 1024;
const MAX_REDIRECTS = 5;

function parseSemver(v) {
  const m = String(v || '').trim().replace(/^v/i, '').match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  }
  return 0;
}

function isAllowedUpdateUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    if (u.protocol !== 'https:' || u.username || u.password) return false;
    const h = u.hostname.toLowerCase();
    if (h === 'github.com') {
      return u.pathname.startsWith('/danilrrl-web/airlinesvpn/') || u.pathname.startsWith('/danilrrl-web/airlinesvpn-desktop/');
    }
    return (
      h === 'airlinesvpn.com'
      || h.endsWith('.airlinesvpn.com')
      || h === 'addbestair.com'
      || h.endsWith('.addbestair.com')
      || h === 'objects.githubusercontent.com'
      || h === 'release-assets.githubusercontent.com'
      || h === 'github-releases.githubusercontent.com'
    );
  } catch (_) {
    return false;
  }
}

/**
 * Verifies a signed manifest JSON string ({ payload, signature }) fail-closed using the SEPARATE Release Ed25519 key.
 */
function verifyAndParseManifest(rawText) {
  const env = JSON.parse(String(rawText || ''));
  if (!env || typeof env.payload !== 'string' || typeof env.signature !== 'string') {
    throw new Error('Некорректный формат манифеста обновления');
  }
  const sig = brandCrypto.verifyReleaseSignature(Buffer.from(env.payload, 'utf8'), env.signature);
  if (!sig.present || !sig.valid) {
    throw new Error('Подпись Ed25519 манифеста обновления недействительна — обновление заблокировано');
  }
  const manifest = JSON.parse(env.payload);
  if (!manifest || !parseSemver(manifest.version) || !manifest.assets || typeof manifest.assets !== 'object') {
    throw new Error('Повреждённое содержимое манифеста обновления');
  }
  return manifest;
}

function createSocks5TlsSocket(socksPort, host, port, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(socksPort, '127.0.0.1');
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch (_) {}
      reject(err);
    };
    const timer = setTimeout(() => fail(new Error('Таймаут SOCKS5 при обновлении')), timeoutMs);
    let step = 0;
    sock.on('connect', () => sock.write(Buffer.from([5, 1, 0])));
    sock.on('data', (d) => {
      if (step === 0) {
        if (d.length < 2 || d[0] !== 5 || d[1] !== 0) return fail(new Error('SOCKS5 auth failed'));
        step = 1;
        const hb = Buffer.from(host, 'utf8');
        const pb = Buffer.from([(port >> 8) & 255, port & 255]);
        sock.write(Buffer.concat([Buffer.from([5, 1, 0, 3, hb.length]), hb, pb]));
      } else if (step === 1) {
        if (d.length < 2 || d[1] !== 0) return fail(new Error(`SOCKS5 connect err ${d[1]}`));
        step = 2;
        sock.removeAllListeners('data');
        const tlsSock = tls.connect({
          socket: sock,
          servername: host,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.2',
        }, () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(tlsSock);
        });
        tlsSock.once('error', fail);
      }
    });
    sock.once('error', fail);
  });
}

function httpsGetStream(urlStr, opts = {}, hops = 0) {
  return new Promise((resolve, reject) => {
    if (hops > MAX_REDIRECTS) return reject(new Error('Слишком много перенаправлений при обновлении'));
    if (!isAllowedUpdateUrl(urlStr)) {
      return reject(new Error(`Недоверенный адрес обновления: ${urlStr}`));
    }
    const u = new URL(urlStr);
    const reqOpts = {
      hostname: u.hostname,
      port: u.port ? Number(u.port) : 443,
      path: u.pathname + u.search,
      method: 'GET',
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      timeout: opts.timeoutMs || 15000,
      headers: {
        'User-Agent': `AirlinesVPN-Desktop/${opts.version || '2.0.0'} (Windows)`,
        Accept: '*/*',
      },
    };
    if (opts.socksPort) {
      reqOpts.createConnection = (_options, cb) => {
        createSocks5TlsSocket(opts.socksPort, u.hostname, reqOpts.port, opts.timeoutMs || 15000)
          .then((s) => cb(null, s))
          .catch((e) => cb(e));
      };
    }

    const req = https.request(reqOpts, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
        res.resume();
        const nextUrl = new URL(res.headers.location, urlStr).toString();
        return httpsGetStream(nextUrl, opts, hops + 1).then(resolve, reject);
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      resolve(res);
    });
    req.on('timeout', () => req.destroy(new Error('Таймаут соединения')));
    req.on('error', reject);
    req.end();
  });
}

async function fetchText(urlStr, opts = {}) {
  const res = await httpsGetStream(urlStr, opts);
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    res.on('data', (c) => {
      total += c.length;
      if (total > MAX_MANIFEST_BYTES) {
        res.destroy();
        return reject(new Error('Слишком большой файл манифеста'));
      }
      chunks.push(c);
    });
    res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    res.on('error', reject);
  });
}

async function computeFileSha256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const rs = fs.createReadStream(filePath);
    rs.on('data', (c) => hash.update(c));
    rs.on('end', () => resolve(hash.digest('hex')));
    rs.on('error', reject);
  });
}

class AppUpdater extends EventEmitter {
  constructor({ currentVersion, userDataDir, isPortable, getVpnSocksPort, onBeforeInstall }) {
    super();
    this.currentVersion = String(currentVersion || '2.0.0');
    this.updatesDir = path.join(userDataDir, 'updates');
    this.isPortable = Boolean(isPortable);
    this.getVpnSocksPort = getVpnSocksPort || (() => 0);
    this.onBeforeInstall = onBeforeInstall || (async () => {});

    this.state = {
      status: 'idle', // idle | checking | available | up-to-date | downloading | ready | installing | error
      currentVersion: this.currentVersion,
      version: '',
      minVersion: '',
      mandatory: false,
      notes: [],
      source: '',
      percent: 0,
      downloadedBytes: 0,
      totalBytes: 0,
      downloadedFile: '',
      expectedSha256: '',
      error: '',
      checkedAt: 0,
    };
    this._manifest = null;
    this._asset = null;
    this._checkInFlight = null;
    this._downloadInFlight = null;
  }

  getState() {
    return { ...this.state };
  }

  _emit(patch) {
    Object.assign(this.state, patch);
    this.emit('status', this.getState());
    return this.getState();
  }

  async _fetchManifestFromUrl(urlStr) {
    try {
      return await fetchText(urlStr, { version: this.currentVersion, timeoutMs: 9000 });
    } catch (directErr) {
      const socksPort = this.getVpnSocksPort();
      if (socksPort > 0) {
        return await fetchText(urlStr, { version: this.currentVersion, timeoutMs: 12000, socksPort });
      }
      throw directErr;
    }
  }

  async checkForUpdates(opts = {}) {
    if (this._checkInFlight) return this._checkInFlight;
    const silent = Boolean(opts.silent);
    this._checkInFlight = this._doCheck(silent).finally(() => { this._checkInFlight = null; });
    return this._checkInFlight;
  }

  async _doCheck(silent) {
    if (this.state.status === 'downloading' || this.state.status === 'installing') {
      return this.getState();
    }
    this._emit({ status: 'checking', error: '' });

    let manifest = null;
    let usedSource = '';
    let lastErr = null;

    for (const url of MANIFEST_URLS) {
      try {
        const raw = await this._fetchManifestFromUrl(url);
        manifest = verifyAndParseManifest(raw);
        usedSource = new URL(url).hostname;
        break;
      } catch (e) {
        lastErr = e;
        // Hard-stop if Ed25519 signature explicitly failed on a returned manifest
        if (String(e.message || '').includes('Ed25519')) break;
      }
    }

    if (!manifest) {
      const msg = (lastErr && lastErr.message) || 'Не удалось проверить обновления';
      if (silent) {
        return this._emit({ status: 'idle', error: '', checkedAt: Date.now() });
      }
      return this._emit({ status: 'error', error: msg, checkedAt: Date.now() });
    }

    const assetKey = this.isPortable ? 'win32-portable' : 'win32-setup';
    const asset = manifest.assets[assetKey];
    const hasNewer = compareSemver(manifest.version, this.currentVersion) > 0;
    const mandatory = Boolean(manifest.minVersion && compareSemver(this.currentVersion, manifest.minVersion) < 0);

    if (!hasNewer || !asset || !asset.url || !/^[0-9a-f]{64}$/i.test(String(asset.sha256 || ''))) {
      this._manifest = null;
      this._asset = null;
      return this._emit({
        status: 'up-to-date',
        version: manifest.version,
        mandatory: false,
        notes: [],
        source: usedSource,
        error: '',
        checkedAt: Date.now(),
      });
    }

    if (!isAllowedUpdateUrl(asset.url) || (asset.fallbackUrl && !isAllowedUpdateUrl(asset.fallbackUrl))) {
      return this._emit({ status: 'error', error: 'Недопустимый URL в манифесте обновления', checkedAt: Date.now() });
    }

    this._manifest = manifest;
    this._asset = asset;
    return this._emit({
      status: 'available',
      version: manifest.version,
      minVersion: manifest.minVersion || '',
      mandatory,
      notes: Array.isArray(manifest.notes) ? manifest.notes.slice(0, 6).map(String) : [],
      source: usedSource,
      totalBytes: Number(asset.size || 0),
      expectedSha256: String(asset.sha256).toLowerCase(),
      error: '',
      checkedAt: Date.now(),
    });
  }

  async _downloadSingleUrl(urlStr, partPath, expectedSha256, expectedSize, socksPort = 0) {
    const res = await httpsGetStream(urlStr, { version: this.currentVersion, timeoutMs: 25000, socksPort });
    const totalBytes = Number(res.headers['content-length'] || expectedSize || 0);
    if (totalBytes > MAX_ASSET_BYTES) {
      res.destroy();
      throw new Error('Размер файла обновления превышает лимит безопасности');
    }

    fs.mkdirSync(this.updatesDir, { recursive: true });
    const ws = fs.createWriteStream(partPath);
    const hash = crypto.createHash('sha256');
    let downloaded = 0;
    let lastEmitTs = 0;

    return new Promise((resolve, reject) => {
      const abort = (err) => {
        res.destroy();
        ws.destroy();
        try { fs.rmSync(partPath, { force: true }); } catch (_) {}
        reject(err);
      };

      res.on('data', (chunk) => {
        downloaded += chunk.length;
        if (downloaded > MAX_ASSET_BYTES) return abort(new Error('Превышен лимит размера файла'));
        hash.update(chunk);
        const now = Date.now();
        if (now - lastEmitTs > 180) {
          lastEmitTs = now;
          const pct = totalBytes > 0 ? Math.min(99, Math.round((downloaded / totalBytes) * 100)) : 0;
          this._emit({ status: 'downloading', downloadedBytes: downloaded, totalBytes, percent: pct });
        }
      });

      res.on('error', abort);
      ws.on('error', abort);
      ws.on('finish', () => {
        const actualSha = hash.digest('hex');
        if (actualSha !== expectedSha256) {
          try { fs.rmSync(partPath, { force: true }); } catch (_) {}
          return reject(new Error('Контрольная сумма SHA-256 обновления не совпала — файл отклонён'));
        }
        resolve({ downloaded, totalBytes: totalBytes || downloaded, sha256: actualSha });
      });

      res.pipe(ws);
    });
  }

  async downloadUpdate() {
    if (this._downloadInFlight) return this._downloadInFlight;
    if (!this._manifest || !this._asset) {
      throw new Error('Сначала проверьте наличие обновлений');
    }
    this._downloadInFlight = this._doDownload().finally(() => { this._downloadInFlight = null; });
    return this._downloadInFlight;
  }

  async _doDownload() {
    const asset = this._asset;
    const ver = this._manifest.version;
    const expectedSha = String(asset.sha256).toLowerCase();
    const ext = this.isPortable ? 'Portable.exe' : 'Setup.exe';
    const finalPath = path.join(this.updatesDir, `AirlinesVPN-${ver}-${ext}`);
    const partPath = `${finalPath}.part`;

    // Reuse already-downloaded file if SHA-256 matches!
    if (fs.existsSync(finalPath)) {
      const existingSha = await computeFileSha256(finalPath).catch(() => '');
      if (existingSha === expectedSha) {
        return this._emit({
          status: 'ready',
          percent: 100,
          downloadedFile: finalPath,
          expectedSha256: expectedSha,
          error: '',
        });
      }
      try { fs.rmSync(finalPath, { force: true }); } catch (_) {}
    }

    this._emit({ status: 'downloading', percent: 0, downloadedBytes: 0, totalBytes: Number(asset.size || 0), error: '' });

    const candidates = [asset.url];
    if (asset.fallbackUrl && asset.fallbackUrl !== asset.url) candidates.push(asset.fallbackUrl);

    let lastErr = null;
    for (const url of candidates) {
      const socksPort = this.getVpnSocksPort();
      const modes = socksPort > 0 ? [0, socksPort] : [0];
      for (const sp of modes) {
        try {
          const info = await this._downloadSingleUrl(url, partPath, expectedSha, Number(asset.size || 0), sp);
          fs.renameSync(partPath, finalPath);
          return this._emit({
            status: 'ready',
            percent: 100,
            downloadedBytes: info.downloaded,
            totalBytes: info.totalBytes,
            downloadedFile: finalPath,
            expectedSha256: expectedSha,
            source: new URL(url).hostname,
            error: '',
          });
        } catch (e) {
          lastErr = e;
          if (String(e.message || '').includes('SHA-256')) break;
        }
      }
    }

    const msg = (lastErr && lastErr.message) || 'Не удалось скачать обновление';
    this._emit({ status: 'error', error: msg });
    throw new Error(msg);
  }

  /**
   * Verifies SHA-256 one final time, disconnects VPN cleanly, and spawns a detached PowerShell
   * updater that verifies SHA-256 again right before running Setup.exe /S (or swapping Portable.exe)
   * and automatically relaunches the new version!
   */
  async installAndRestart(opts = {}) {
    const filePath = this.state.downloadedFile;
    const expectedSha = this.state.expectedSha256;
    if (!filePath || !expectedSha || !fs.existsSync(filePath)) {
      throw new Error('Файл обновления не найден — скачайте его заново');
    }

    const actualSha = await computeFileSha256(filePath);
    if (actualSha !== expectedSha) {
      try { fs.rmSync(filePath, { force: true }); } catch (_) {}
      this._emit({ status: 'error', downloadedFile: '', error: 'Файл обновления повреждён (SHA-256)' });
      throw new Error('Контрольная сумма SHA-256 перед установкой не совпала');
    }

    this._emit({ status: 'installing', error: '' });
    await this.onBeforeInstall();

    const isAdmin = Boolean(opts.isAdmin);
    const targetPortable = process.env.PORTABLE_EXECUTABLE_FILE || '';
    const installedAppExe = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'AirlinesVPN', 'AirlinesVPN.exe');

    if (!/^[0-9a-f]{64}$/i.test(expectedSha)) {
      throw new Error('Некорректный формат ожидаемой суммы SHA-256');
    }
    const cleanSha = expectedSha.toLowerCase();

    // Inner elevated PowerShell script: paths & expected SHA-256 are baked in via Base64 UTF-8
    // (avoiding `-EncodedCommand -Args` which PowerShell rejects and eliminating quoting bugs
    // with spaces or Cyrillic usernames). Copies Setup.exe into admin-only C:\Windows\Temp FIRST,
    // re-verifies SHA-256, runs silent install, and relaunches AirlinesVPN.exe!
    const elevatedInstallScript = buildElevatedInstallScript({
      filePath,
      installedAppExe,
      cleanSha,
    });
    const elevEnc = Buffer.from(elevatedInstallScript, 'utf16le').toString('base64');

    // Outer waiter script: waits for Electron PID exit, then runs atomic Portable swap OR invokes elevated verifier
    const psScript = `
$ErrorActionPreference = 'Stop'
$pidWait = [int]$env:AVPN_UPD_PID
$updFile = $env:AVPN_UPD_FILE
$expSha = '${cleanSha}'
$isPort = $env:AVPN_UPD_PORTABLE -eq '1'
$portDst = $env:AVPN_UPD_PORTABLE_DST
$isAdm = $env:AVPN_UPD_ADMIN -eq '1'
$psExe = $env:AVPN_UPD_PS
$elevEnc = $env:AVPN_UPD_ELEV_ENC

for ($i = 0; $i -lt 50; $i++) {
  if (-not (Get-Process -Id $pidWait -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 300
}

if ($isPort -and $portDst) {
  $curSha = (Get-FileHash -Algorithm SHA256 -Path $updFile).Hash.ToLowerInvariant()
  if ($curSha -ne $expSha) { exit 2 }
  Move-Item -Force -Path $updFile -Destination $portDst
  Start-Process -FilePath $portDst
} elseif ($isAdm) {
  & $psExe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $elevEnc
} else {
  Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', $elevEnc) -Verb RunAs -Wait
}
`;
    const encoded = Buffer.from(psScript, 'utf16le').toString('base64');
    const child = spawn(
      BIN_POWERSHELL,
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', encoded],
      {
        detached: true,
        windowsHide: true,
        stdio: 'ignore',
        env: {
          ...process.env,
          AVPN_UPD_PID: String(process.pid),
          AVPN_UPD_FILE: filePath,
          AVPN_UPD_PORTABLE: this.isPortable && targetPortable ? '1' : '0',
          AVPN_UPD_PORTABLE_DST: targetPortable,
          AVPN_UPD_ADMIN: isAdmin ? '1' : '0',
          AVPN_UPD_PS: BIN_POWERSHELL,
          AVPN_UPD_ELEV_ENC: elevEnc,
        },
      }
    );
    child.unref();
    return true;
  }
}

function buildElevatedInstallScript({ filePath, installedAppExe, cleanSha }) {
  const srcB64 = Buffer.from(String(filePath || ''), 'utf8').toString('base64');
  const appB64 = Buffer.from(String(installedAppExe || ''), 'utf8').toString('base64');
  return [
    "$ErrorActionPreference = 'Stop'",
    `$src = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${srcB64}'))`,
    `$appExe = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${appB64}'))`,
    `$expSha = '${cleanSha}'`,
    '$safeTmp = Join-Path "$env:SystemRoot\\Temp" ("avpn-setup-" + [guid]::NewGuid().ToString(\'N\') + ".exe")',
    'Copy-Item -Force -Path $src -Destination $safeTmp',
    '$actual = (Get-FileHash -Algorithm SHA256 -Path $safeTmp).Hash.ToLowerInvariant()',
    'if ($actual -ne $expSha) {',
    '  Remove-Item -Force $safeTmp -ErrorAction SilentlyContinue',
    '  exit 3',
    '}',
    "$p = Start-Process -FilePath $safeTmp -ArgumentList '/S' -Wait -PassThru",
    'Remove-Item -Force $safeTmp -ErrorAction SilentlyContinue',
    'Remove-Item -Force $src -ErrorAction SilentlyContinue',
    'if ($p -and $p.ExitCode -eq 0 -and (Test-Path $appExe)) {',
    '  Start-Process -FilePath $appExe',
    '}',
  ].join('\n');
}

module.exports = {
  AppUpdater,
  MANIFEST_URLS,
  parseSemver,
  compareSemver,
  isAllowedUpdateUrl,
  verifyAndParseManifest,
  buildElevatedInstallScript,
};
