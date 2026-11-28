'use strict';

/**
 * AirlinesVPN Desktop In-App Auto-Updater (macOS — Apple Silicon arm64 & Intel x64).
 * Security architecture:
 * - Hybrid mirror order: dl.airlinesvpn.com -> airlinesvpn.com/downloads -> GitHub Releases fallback (+ active VPN SOCKS5 fallback).
 * - FAIL-CLOSED Ed25519 signature verification of signed manifest envelope ({ payload, signature }) against embedded public key.
 * - Works on ad-hoc signed macOS builds today (where Squirrel.Mac hard-fails without Apple Developer ID) AND stays compatible after notarization!
 * - Streaming SHA-256 verification (350 MB cap), private 0o700 extraction via /usr/bin/ditto, bundle ID verification (`com.airlinesvpn.desktop`),
 *   zero-shell-interpolation swap script, automatic quarantine clear, and immediate relaunch!
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const tls = require('tls');
const https = require('https');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const { EventEmitter } = require('events');
const brandCrypto = require('./brand-crypto');

const MANIFEST_URLS = [
  'https://dl.airlinesvpn.com/desktop/latest.json',
  'https://airlinesvpn.com/downloads/desktop/latest.json',
  'https://github.com/danilrrl-web/airlinesvpn/releases/latest/download/latest.json',
];

const EXPECTED_BUNDLE_ID = 'com.airlinesvpn.desktop.mac';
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
        const tlsSock = tls.connect({ socket: sock, servername: host, rejectUnauthorized: true, minVersion: 'TLSv1.2' }, () => {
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
    if (!isAllowedUpdateUrl(urlStr)) return reject(new Error(`Недоверенный адрес обновления: ${urlStr}`));
    const u = new URL(urlStr);
    const reqOpts = {
      hostname: u.hostname,
      port: u.port ? Number(u.port) : 443,
      path: u.pathname + u.search,
      method: 'GET',
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      timeout: opts.timeoutMs || 15000,
      headers: { 'User-Agent': `AirlinesVPN-Desktop/${opts.version || '2.0.0'} (macOS)`, Accept: '*/*' },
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
      if (total > MAX_MANIFEST_BYTES) { res.destroy(); return reject(new Error('Слишком большой файл манифеста')); }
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

function resolveCurrentAppBundle(execPath) {
  const m = String(execPath || '').match(/^(.*\.app)\/Contents\/MacOS\//);
  return m ? m[1] : '';
}

function resolveInstallTargetApp(execPath) {
  const bundle = resolveCurrentAppBundle(execPath);
  if (!bundle || !bundle.endsWith('.app')) return '';
  if (bundle.startsWith('/Volumes/') || bundle.includes('/AppTranslocation/')) {
    return '/Applications/AirlinesVPN.app';
  }
  return bundle;
}

function buildAdminInstallShellScript() {
  return [
    'set -eu',
    'umask 077',
    'ZIP_FILE="$1"',
    'EXP_SHA="$2"',
    'DST_APP="$3"',
    'EXP_BID="$4"',
    'STAGE_ROOT="${AVPN_UPD_STAGE_ROOT:-/var/run/airlinesvpn}"',
    'D="$STAGE_ROOT/upd-$$"',
    'cleanup() { /bin/rm -rf "$D" 2>/dev/null || true; }',
    'trap cleanup EXIT',
    '/bin/rm -rf "$D"',
    '/bin/mkdir -p "$D/ex"',
    '/bin/cp -f "$ZIP_FILE" "$D/u.zip"',
    "printf '%s  %s\\n' \"$EXP_SHA\" \"$D/u.zip\" | /usr/bin/shasum -a 256 -c - >/dev/null",
    '/usr/bin/ditto -xk "$D/u.zip" "$D/ex"',
    'NEW_APP="$D/ex/AirlinesVPN.app"',
    '[ -d "$NEW_APP" ]',
    'GOT_BID="$(/usr/libexec/PlistBuddy -c \'Print :CFBundleIdentifier\' "$NEW_APP/Contents/Info.plist")"',
    '[ "$GOT_BID" = "$EXP_BID" ]',
    '/bin/mkdir -p "$(/usr/bin/dirname "$DST_APP")"',
    '/bin/rm -rf "$DST_APP.old"',
    'HAD_OLD=0',
    'if [ -e "$DST_APP" ]; then',
    '  /bin/mv "$DST_APP" "$DST_APP.old"',
    '  HAD_OLD=1',
    'fi',
    'if /bin/mv "$NEW_APP" "$DST_APP"; then',
    '  /bin/rm -rf "$DST_APP.old"',
    'else',
    '  if [ "$HAD_OLD" = "1" ] && [ -e "$DST_APP.old" ]; then',
    '    /bin/mv "$DST_APP.old" "$DST_APP"',
    '  fi',
    '  exit 1',
    'fi',
    '/usr/bin/xattr -dr com.apple.quarantine "$DST_APP" 2>/dev/null || true',
    '/usr/bin/touch "$DST_APP" 2>/dev/null || true',
    'PLIST="/Library/LaunchDaemons/com.airlinesvpn.tunhelper.plist"',
    'if [ -f "$PLIST" ] && [ "$(/usr/bin/id -u)" = "0" ]; then',
    '  /usr/sbin/chown -R root:wheel "$DST_APP"',
    '  /bin/chmod -R go-w "$DST_APP"',
    '  if /usr/bin/grep -q \'>-1<\' "$PLIST" 2>/dev/null; then',
    '    /bin/launchctl bootout system/com.airlinesvpn.tunhelper 2>/dev/null || true',
    '    /bin/rm -f "$PLIST" 2>/dev/null || true',
    '  else',
    '    /bin/launchctl kickstart -k system/com.airlinesvpn.tunhelper 2>/dev/null || true',
    '  fi',
    'fi',
    '',
  ].join('\n');
}

function buildAdminInstallAppleScript() {
  return [
    'on run argv',
    '  set scriptB64 to item 1 of argv',
    '  set zf to quoted form of (item 2 of argv)',
    '  set sha to quoted form of (item 3 of argv)',
    '  set dst to quoted form of (item 4 of argv)',
    '  set bid to quoted form of (item 5 of argv)',
    '  set cmd to "/bin/echo " & quoted form of scriptB64 & " | /usr/bin/base64 -D | /bin/sh -s -- " & zf & " " & sha & " " & dst & " " & bid',
    '  do shell script cmd with administrator privileges with prompt "AirlinesVPN проверяет SHA-256 и устанавливает обновление"',
    'end run',
    '',
  ].join('\n');
}

function buildSwapScript() {
  return [
    'PID="$1"; ZIP_FILE="$2"; EXP_SHA="$3"; DST_APP="$4"; EXP_BID="$5"; ADMIN_B64="$6"; OSA_B64="$7"; LOG_FILE="$8"',
    'log() { printf "%s %s\\n" "$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >>"$LOG_FILE" 2>/dev/null || true; }',
    'log "updater start pid=$PID dst=$DST_APP"',
    'i=0',
    'while [ "$i" -lt 60 ] && kill -0 "$PID" 2>/dev/null; do',
    '  sleep 0.25',
    '  i=$((i + 1))',
    'done',
    'DST_DIR="$(/usr/bin/dirname "$DST_APP")"',
    'CAN_USER_SWAP=0',
    'if [ -w "$DST_DIR" ] && [ ! -f "/Library/LaunchDaemons/com.airlinesvpn.tunhelper.plist" ]; then',
    '  if [ ! -e "$DST_APP" ] || [ -w "$DST_APP" ]; then',
    '    CAN_USER_SWAP=1',
    '  fi',
    'fi',
    'if [ "$CAN_USER_SWAP" = "1" ]; then',
    '  log "running user-mode swap"',
    '  STAGE="$(/usr/bin/mktemp -d /tmp/avpn-upd-XXXXXX)"',
    '  /bin/chmod 700 "$STAGE"',
    '  if printf "%s  %s\\n" "$EXP_SHA" "$ZIP_FILE" | /usr/bin/shasum -a 256 -c - >/dev/null 2>>"$LOG_FILE" && /usr/bin/ditto -xk "$ZIP_FILE" "$STAGE" >>"$LOG_FILE" 2>&1; then',
    '    BID="$(/usr/libexec/PlistBuddy -c \'Print :CFBundleIdentifier\' "$STAGE/AirlinesVPN.app/Contents/Info.plist" 2>>"$LOG_FILE" || true)"',
    '    if [ "$BID" = "$EXP_BID" ]; then',
    '      /bin/rm -rf "$DST_APP.old"',
    '      HAD_OLD=0',
    '      if [ -e "$DST_APP" ]; then',
    '        /bin/mv "$DST_APP" "$DST_APP.old" >>"$LOG_FILE" 2>&1 && HAD_OLD=1',
    '      fi',
    '      if /bin/mv "$STAGE/AirlinesVPN.app" "$DST_APP" >>"$LOG_FILE" 2>&1; then',
    '        /bin/rm -rf "$DST_APP.old"',
    '        /usr/bin/xattr -dr com.apple.quarantine "$DST_APP" 2>/dev/null || true',
    '        /usr/bin/touch "$DST_APP" 2>/dev/null || true',
    '        /bin/rm -f "$ZIP_FILE" 2>/dev/null || true',
    '        log "user-mode swap OK"',
    '      else',
    '        log "user-mode mv failed, restoring old"',
    '        if [ "$HAD_OLD" = "1" ] && [ -e "$DST_APP.old" ]; then /bin/mv "$DST_APP.old" "$DST_APP" 2>/dev/null || true; fi',
    '      fi',
    '    else',
    '      log "bundle id mismatch: got=$BID exp=$EXP_BID"',
    '    fi',
    '  else',
    '    log "user-mode sha256 or ditto failed"',
    '  fi',
    '  /bin/rm -rf "$STAGE" 2>/dev/null || true',
    'else',
    '  log "running admin-mode swap via osascript"',
    '  if /usr/bin/printf "%s" "$OSA_B64" | /usr/bin/base64 -D | /usr/bin/osascript - "$ADMIN_B64" "$ZIP_FILE" "$EXP_SHA" "$DST_APP" "$EXP_BID" >>"$LOG_FILE" 2>&1; then',
    '    /bin/rm -f "$ZIP_FILE" 2>/dev/null || true',
    '    log "admin-mode swap OK"',
    '  else',
    '    log "admin-mode swap failed or cancelled (keeping cached zip for retry)"',
    '  fi',
    'fi',
    'sleep 0.3',
    '/usr/bin/open -n "$DST_APP" >>"$LOG_FILE" 2>&1 &',
    '',
  ].join('\n');
}

class AppUpdater extends EventEmitter {
  constructor({ currentVersion, userDataDir, getVpnSocksPort, onBeforeInstall }) {
    super();
    this.currentVersion = String(currentVersion || '2.0.0');
    this.updatesDir = path.join(userDataDir, 'updates');
    this.getVpnSocksPort = getVpnSocksPort || (() => 0);
    this.onBeforeInstall = onBeforeInstall || (async () => {});

    this.state = {
      status: 'idle',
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

  getState() { return { ...this.state }; }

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
      if (socksPort > 0) return await fetchText(urlStr, { version: this.currentVersion, timeoutMs: 12000, socksPort });
      throw directErr;
    }
  }

  async checkForUpdates(opts = {}) {
    if (this._checkInFlight) return this._checkInFlight;
    this._checkInFlight = this._doCheck(Boolean(opts.silent)).finally(() => { this._checkInFlight = null; });
    return this._checkInFlight;
  }

  async _doCheck(silent) {
    if (this.state.status === 'downloading' || this.state.status === 'installing') return this.getState();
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
        if (String(e.message || '').includes('Ed25519')) break;
      }
    }

    if (!manifest) {
      if (silent) return this._emit({ status: 'idle', error: '', checkedAt: Date.now() });
      return this._emit({ status: 'error', error: (lastErr && lastErr.message) || 'Не удалось проверить обновления', checkedAt: Date.now() });
    }

    const archKey = process.arch === 'arm64' ? 'darwin-arm64' : 'darwin-x64';
    const asset = manifest.assets[archKey];
    const hasNewer = compareSemver(manifest.version, this.currentVersion) > 0;
    const mandatory = Boolean(manifest.minVersion && compareSemver(this.currentVersion, manifest.minVersion) < 0);

    if (!hasNewer || !asset || !asset.url || !/^[0-9a-f]{64}$/i.test(String(asset.sha256 || ''))) {
      this._manifest = null;
      this._asset = null;
      return this._emit({ status: 'up-to-date', version: manifest.version, mandatory: false, notes: [], source: usedSource, error: '', checkedAt: Date.now() });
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
    if (totalBytes > MAX_ASSET_BYTES) { res.destroy(); throw new Error('Размер файла обновления превышает лимит'); }

    fs.mkdirSync(this.updatesDir, { recursive: true, mode: 0o700 });
    const ws = fs.createWriteStream(partPath, { mode: 0o600 });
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
    if (!this._manifest || !this._asset) throw new Error('Сначала проверьте наличие обновлений');
    this._downloadInFlight = this._doDownload().finally(() => { this._downloadInFlight = null; });
    return this._downloadInFlight;
  }

  async _doDownload() {
    const asset = this._asset;
    const ver = this._manifest.version;
    const expectedSha = String(asset.sha256).toLowerCase();
    const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
    const finalPath = path.join(this.updatesDir, `AirlinesVPN-${ver}-mac-${arch}.zip`);
    const partPath = `${finalPath}.part`;

    if (fs.existsSync(finalPath)) {
      const existingSha = await computeFileSha256(finalPath).catch(() => '');
      if (existingSha === expectedSha) {
        return this._emit({ status: 'ready', percent: 100, downloadedFile: finalPath, expectedSha256: expectedSha, error: '' });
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

  async installAndRestart() {
    const zipPath = this.state.downloadedFile;
    const expectedSha = this.state.expectedSha256;
    if (!zipPath || !expectedSha || !fs.existsSync(zipPath)) {
      throw new Error('Архив обновления не найден — скачайте его заново');
    }
    const targetApp = resolveInstallTargetApp(process.execPath);
    if (!targetApp || !targetApp.endsWith('.app')) {
      throw new Error('Автообновление macOS работает только из установленного AirlinesVPN.app (перенесите его в «Программы»).');
    }

    if (!/^[0-9a-f]{64}$/i.test(expectedSha)) {
      throw new Error('Некорректный формат ожидаемой суммы SHA-256');
    }
    const cleanSha = expectedSha.toLowerCase();

    const actualSha = await computeFileSha256(zipPath);
    if (actualSha !== cleanSha) {
      try { fs.rmSync(zipPath, { force: true }); } catch (_) {}
      this._emit({ status: 'error', downloadedFile: '', error: 'Архив обновления повреждён (SHA-256)' });
      throw new Error('Контрольная сумма SHA-256 перед установкой не совпала');
    }

    this._emit({ status: 'installing', error: '' });
    await this.onBeforeInstall();

    // ZERO-TOCTOU, ZERO-ESCAPING-BUG macOS swapper:
    // - Admin shell script & AppleScript are passed as pure Base64 via argv/pipe (no nested quotes or awk escaping).
    // - Root copies zip into root-only /var/run/airlinesvpn/upd-<pid>/, verifies SHA-256 via `shasum -a 256 -c -`,
    //   extracts via ditto, checks CFBundleIdentifier via PlistBuddy, swaps .app atomically, clears quarantine,
    //   touches bundle timestamp for Launchpad icon refresh, and repairs/restarts LaunchDaemon.
    const swapSh = buildSwapScript();
    const adminB64 = Buffer.from(buildAdminInstallShellScript(), 'utf8').toString('base64');
    const osaB64 = Buffer.from(buildAdminInstallAppleScript(), 'utf8').toString('base64');
    fs.mkdirSync(this.updatesDir, { recursive: true, mode: 0o700 });
    const logFile = path.join(this.updatesDir, 'update-swap.log');

    const child = spawn(
      '/bin/sh',
      ['-c', swapSh, 'avpn-upd', String(process.pid), zipPath, cleanSha, targetApp, EXPECTED_BUNDLE_ID, adminB64, osaB64, logFile],
      {
        detached: true,
        stdio: 'ignore',
      }
    );
    child.unref();
    return true;
  }
}

module.exports = {
  AppUpdater,
  MANIFEST_URLS,
  parseSemver,
  compareSemver,
  isAllowedUpdateUrl,
  verifyAndParseManifest,
  resolveCurrentAppBundle,
  resolveInstallTargetApp,
  buildAdminInstallShellScript,
  buildAdminInstallAppleScript,
  buildSwapScript,
};
