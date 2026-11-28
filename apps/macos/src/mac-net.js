'use strict';

const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const dns = require('dns').promises;
const { execFile, execFileSync } = require('child_process');

const RUN_DIR = '/var/run/airlinesvpn';

const PROXY_BYPASS_BASE = [
  'localhost', '127.0.0.1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '198.18.0.0/15', '198.19.0.0/16', '*.local',
];
const PROXY_BYPASS_RU = [
  '*.ru', '*.su', '*.xn--p1ai', '*.sberbank.ru', '*.tbank.ru', '*.tinkoff.ru',
  '*.alfabank.ru', '*.vtb.ru', '*.gosuslugi.ru', '*.ozon.ru', '*.wildberries.ru', '*.yandex.ru', '*.vk.com',
];

function runCmd(bin, args, timeout = 10000) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { timeout, encoding: 'utf8' }, (err, stdout, stderr) => {
      if (err) return reject(new Error((stderr || stdout || err.message || '').trim()));
      resolve((stdout || '').trim());
    });
  });
}

function shQuote(str) {
  return `'${String(str).replace(/'/g, "'\\''")}'`;
}

async function getHardwareUuid() {
  if (process.platform !== 'darwin') return '';
  try {
    const out = await runCmd('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], 4000);
    const m = out.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/);
    return m ? m[1].trim() : '';
  } catch (_) {
    return '';
  }
}

function isRoot() {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

function getLanIpv4() {
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    if (/^(lo|utun|awdl|llw|bridge)/i.test(name)) continue;
    for (const info of ifaces[name] || []) {
      if (info.family === 'IPv4' && !info.internal && !info.address.startsWith('169.254.') && !info.address.startsWith('198.19.')) {
        return info.address;
      }
    }
  }
  return '127.0.0.1';
}

async function mapInterfaceToService(ifName) {
  const out = await runCmd('/usr/sbin/networksetup', ['-listnetworkserviceorder'], 6000);
  const blocks = out.split(/\r?\n\r?\n+/);
  for (const blk of blocks) {
    const devMatch = blk.match(/Device:\s*([a-z0-9]+)/i);
    if (devMatch && devMatch[1] === ifName) {
      const nameMatch = blk.match(/^\(\d+\)\s+(.+)$/m);
      if (nameMatch) return nameMatch[1].replace(/^\*\s*/, '').trim();
    }
  }
  return '';
}

async function getDnsServersForService(service) {
  if (!service) return [];
  try {
    const out = await runCmd('/usr/sbin/networksetup', ['-getdnsservers', service], 4000);
    if (!out || out.includes("There aren't any DNS Servers")) {
      const sc = await runCmd('/usr/sbin/scutil', ['--dns'], 4000).catch(() => '');
      const ips = [...sc.matchAll(/nameserver\[\d+\]\s*:\s*(\d+\.\d+\.\d+\.\d+)/g)].map((m) => m[1]);
      return [...new Set(ips)].filter((ip) => !ip.startsWith('127.'));
    }
    return out.split(/\r?\n/).map((s) => s.trim()).filter((ip) => net.isIPv4(ip));
  } catch (_) {
    return [];
  }
}

async function getDefaultPhysicalRoute() {
  let ifName = '';
  let nextHop = '';

  const out = await runCmd('/sbin/route', ['-n', 'get', 'default'], 5000).catch(() => '');
  const ifMatch = out.match(/interface:\s*(\S+)/);
  const gwMatch = out.match(/gateway:\s*(\S+)/);
  if (ifMatch && !/^(utun|ppp|ipsec)/i.test(ifMatch[1])) {
    ifName = ifMatch[1].trim();
    nextHop = gwMatch ? gwMatch[1].trim() : '';
  }

  if (!ifName) {
    const ns = await runCmd('/usr/sbin/netstat', ['-rn', '-f', 'inet'], 5000).catch(() => '');
    for (const line of ns.split(/\r?\n/)) {
      const cols = line.trim().split(/\s+/);
      if (cols[0] === 'default' && cols.length >= 4) {
        const gw = cols[1];
        const iface = cols[3];
        if (iface && !/^(utun|ppp|ipsec|lo)/i.test(iface)) {
          ifName = iface;
          nextHop = gw;
          break;
        }
      }
    }
  }

  if (!ifName) {
    throw new Error('Не найден активный физический сетевой интерфейс macOS (проверьте Wi-Fi / Ethernet).');
  }

  const localIp = await runCmd('/usr/sbin/ipconfig', ['getifaddr', ifName], 4000).catch(() => '');
  const netService = await mapInterfaceToService(ifName);
  const dnsServers = await getDnsServersForService(netService);
  return { ifName, ifAlias: ifName, nextHop, localIp, netService, dnsServers };
}

async function resolveHostsToIps(hosts) {
  const ips = new Set();
  for (const h of hosts) {
    if (!h) continue;
    if (net.isIPv4(h)) { ips.add(h); continue; }
    try {
      const res = await dns.resolve4(h);
      for (const ip of res) if (net.isIPv4(ip)) ips.add(ip);
    } catch (_) {}
  }
  return [...ips];
}

function parseProxyBlock(raw) {
  const enabled = /Enabled:\s*Yes/i.test(raw);
  const server = ((raw.match(/Server:\s*(.*)/i) || [])[1] || '').trim();
  const port = ((raw.match(/Port:\s*(\d+)/i) || [])[1] || '').trim();
  return { enabled, server, port };
}

function isSafeServiceName(service) {
  const s = String(service || '').trim();
  return Boolean(s && !s.startsWith('-') && !/[\r\n\0]/.test(s));
}

async function readCurrentSystemProxy(service) {
  if (!isSafeServiceName(service)) return { service: '', web: { enabled: false }, secure: { enabled: false }, socks: { enabled: false }, bypass: [] };
  try {
    const [web, sec, socks, bypassRaw] = await Promise.all([
      runCmd('/usr/sbin/networksetup', ['-getwebproxy', service], 4000).catch(() => ''),
      runCmd('/usr/sbin/networksetup', ['-getsecurewebproxy', service], 4000).catch(() => ''),
      runCmd('/usr/sbin/networksetup', ['-getsocksfirewallproxy', service], 4000).catch(() => ''),
      runCmd('/usr/sbin/networksetup', ['-getproxybypassdomains', service], 4000).catch(() => ''),
    ]);
    const bypass = bypassRaw && !bypassRaw.includes("There aren't any")
      ? bypassRaw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
      : [];
    return { service, web: parseProxyBlock(web), secure: parseProxyBlock(sec), socks: parseProxyBlock(socks), bypass };
  } catch (_) {
    return { service, web: { enabled: false }, secure: { enabled: false }, socks: { enabled: false }, bypass: [] };
  }
}

async function setSystemProxy(service, httpPort, socksPort, splitRu = true, extraBypass = []) {
  if (!isSafeServiceName(service)) throw new Error('Не удалось определить сетевую службу macOS для системного прокси.');
  const hp = Number(httpPort);
  const sp = Number(socksPort);
  if (!Number.isInteger(hp) || hp < 1024 || hp > 65535 || !Number.isInteger(sp) || sp < 1024 || sp > 65535) {
    throw new Error('Некорректные локальные порты прокси.');
  }
  const cleanExtra = (Array.isArray(extraBypass) ? extraBypass : [])
    .map((d) => String(d || '').trim().replace(/^domain:/i, '*.').replace(/^full:/i, ''))
    .filter((d) => d && !d.startsWith('-') && !/[\r\n\0]/.test(d));
  const bypass = (splitRu ? PROXY_BYPASS_BASE.concat(PROXY_BYPASS_RU) : PROXY_BYPASS_BASE).concat(cleanExtra);
  await runCmd('/usr/sbin/networksetup', ['-setwebproxy', service, '127.0.0.1', String(hp)]);
  await runCmd('/usr/sbin/networksetup', ['-setsecurewebproxy', service, '127.0.0.1', String(hp)]);
  await runCmd('/usr/sbin/networksetup', ['-setsocksfirewallproxy', service, '127.0.0.1', String(sp)]);
  await runCmd('/usr/sbin/networksetup', ['-setproxybypassdomains', service, ...bypass]);
}

async function clearSystemProxy(service, prevProxy = null) {
  if (!isSafeServiceName(service)) return;
  try {
    if (prevProxy && prevProxy.web && prevProxy.web.enabled && prevProxy.web.server && prevProxy.web.server !== '127.0.0.1') {
      await runCmd('/usr/sbin/networksetup', ['-setwebproxy', service, prevProxy.web.server, String(prevProxy.web.port || 8080)]);
    } else {
      await runCmd('/usr/sbin/networksetup', ['-setwebproxystate', service, 'off']);
    }
    if (prevProxy && prevProxy.secure && prevProxy.secure.enabled && prevProxy.secure.server && prevProxy.secure.server !== '127.0.0.1') {
      await runCmd('/usr/sbin/networksetup', ['-setsecurewebproxy', service, prevProxy.secure.server, String(prevProxy.secure.port || 8080)]);
    } else {
      await runCmd('/usr/sbin/networksetup', ['-setsecurewebproxystate', service, 'off']);
    }
    if (prevProxy && prevProxy.socks && prevProxy.socks.enabled && prevProxy.socks.server && prevProxy.socks.server !== '127.0.0.1') {
      await runCmd('/usr/sbin/networksetup', ['-setsocksfirewallproxy', service, prevProxy.socks.server, String(prevProxy.socks.port || 1080)]);
    } else {
      await runCmd('/usr/sbin/networksetup', ['-setsocksfirewallproxystate', service, 'off']);
    }
    if (prevProxy && Array.isArray(prevProxy.bypass) && prevProxy.bypass.length) {
      await runCmd('/usr/sbin/networksetup', ['-setproxybypassdomains', service, ...prevProxy.bypass]);
    } else {
      await runCmd('/usr/sbin/networksetup', ['-setproxybypassdomains', service, 'Empty']);
    }
  } catch (_) {}
}

function clearSystemProxySync(service) {
  if (!isSafeServiceName(service) || process.platform !== 'darwin') return;
  for (const flag of ['-setwebproxystate', '-setsecurewebproxystate', '-setsocksfirewallproxystate']) {
    try { execFileSync('/usr/sbin/networksetup', [flag, service, 'off'], { timeout: 1500 }); } catch (_) {}
  }
}

const DAEMON_LABEL = 'com.airlinesvpn.tunhelper';
const DAEMON_PLIST = `/Library/LaunchDaemons/${DAEMON_LABEL}.plist`;
const DAEMON_SOCK = path.join(RUN_DIR, 'daemon.sock');
const DAEMON_TOK = path.join(RUN_DIR, 'daemon.tok');

function buildDaemonPlistXml({ uid, gid }) {
  const safeUid = Number.isInteger(uid) && uid >= 0 ? uid : 0;
  const safeGid = Number.isInteger(gid) && gid >= 0 ? gid : 20;
  const appExec = '/Applications/AirlinesVPN.app/Contents/MacOS/AirlinesVPN';
  const appHelper = '/Applications/AirlinesVPN.app/Contents/Resources/app.asar.unpacked/src/tun-helper.js';
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0"><dict>',
    `<key>Label</key><string>${DAEMON_LABEL}</string>`,
    '<key>EnvironmentVariables</key><dict><key>ELECTRON_RUN_AS_NODE</key><string>1</string></dict>',
    '<key>ProgramArguments</key><array>',
    `<string>${appExec}</string>`,
    `<string>${appHelper}</string>`,
    '<string>--daemon</string>',
    '<string>--uid</string>',
    `<string>${safeUid}</string>`,
    '<string>--gid</string>',
    `<string>${safeGid}</string>`,
    '</array>',
    '<key>StandardErrorPath</key><string>/var/run/airlinesvpn/daemon.err.log</string>',
    '<key>StandardOutPath</key><string>/var/run/airlinesvpn/daemon.out.log</string>',
    '<key>RunAtLoad</key><true/>',
    '<key>KeepAlive</key><true/>',
    '</dict></plist>',
    '',
  ].join('\n');
}

function buildDaemonInstallShellScript() {
  return [
    'set -eu',
    'umask 022',
    'PLIST_B64="$1"',
    'PLIST_PATH="$2"',
    `LABEL="${DAEMON_LABEL}"`,
    'APP="/Applications/AirlinesVPN.app"',
    `RUN_DIR="${RUN_DIR}"`,
    '/bin/mkdir -p "$RUN_DIR"',
    '/usr/sbin/chown root:wheel "$RUN_DIR"',
    '/bin/chmod 755 "$RUN_DIR"',
    '/bin/launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true',
    'i=0',
    'while [ "$i" -lt 15 ]; do',
    '  if ! /usr/bin/pgrep -f "tun-helper.js --daemon" >/dev/null 2>&1; then',
    '    break',
    '  fi',
    '  /bin/sleep 0.2',
    '  i=$((i + 1))',
    'done',
    '/usr/bin/pkill -9 -f "tun-helper.js --daemon" >/dev/null 2>&1 || true',
    '/bin/rm -f "$RUN_DIR/daemon.sock" "$RUN_DIR/daemon.tok" "$RUN_DIR/daemon.err.log" "$RUN_DIR/daemon.out.log"',
    '/usr/bin/xattr -dr com.apple.quarantine "$APP" >/dev/null 2>&1 || true',
    '/usr/sbin/chown -R root:wheel "$APP"',
    '/bin/chmod -R go-w "$APP"',
    'TMP_PLIST="${PLIST_PATH}.tmp.$$"',
    '/bin/echo "$PLIST_B64" | /usr/bin/base64 -D > "$TMP_PLIST"',
    '/usr/sbin/chown root:wheel "$TMP_PLIST"',
    '/bin/chmod 644 "$TMP_PLIST"',
    '/bin/mv -f "$TMP_PLIST" "$PLIST_PATH"',
    '/bin/launchctl enable "system/$LABEL" >/dev/null 2>&1 || true',
    'BOOT_OK=0',
    'for attempt in 1 2 3 4; do',
    '  if /bin/launchctl bootstrap system "$PLIST_PATH" >/dev/null 2>&1; then',
    '    BOOT_OK=1',
    '    break',
    '  fi',
    '  if /bin/launchctl print "system/$LABEL" >/dev/null 2>&1; then',
    '    if /bin/launchctl kickstart -kp "system/$LABEL" >/dev/null 2>&1; then',
    '      BOOT_OK=1',
    '      break',
    '    fi',
    '  fi',
    '  /bin/sleep 0.4',
    'done',
    'if [ "$BOOT_OK" != "1" ]; then',
    '  /bin/launchctl bootstrap system "$PLIST_PATH" >>"$RUN_DIR/daemon.err.log" 2>&1 || true',
    '  /bin/launchctl kickstart -kp "system/$LABEL" >>"$RUN_DIR/daemon.err.log" 2>&1 || true',
    'fi',
    '',
  ].join('\n');
}

function buildDaemonInstallAppleScript() {
  return [
    'on run argv',
    '  set scriptB64 to item 1 of argv',
    '  set plistB64 to quoted form of (item 2 of argv)',
    '  set plistPath to quoted form of (item 3 of argv)',
    '  set promptMsg to item 4 of argv',
    '  set cmd to "/bin/echo " & quoted form of scriptB64 & " | /usr/bin/base64 -D | /bin/sh -s -- " & plistB64 & " " & plistPath',
    '  do shell script cmd with administrator privileges with prompt promptMsg',
    'end run',
    '',
  ].join('\n');
}

class TunHelperClient {
  constructor(helperScriptPath) {
    this.helperScriptPath = helperScriptPath;
    this.sessionSockPath = path.join(RUN_DIR, `h-${process.pid}.sock`);
    this.sessionToken = crypto.randomBytes(32).toString('hex');
    this.sockPath = this.sessionSockPath;
    this.token = this.sessionToken;
    this.usingDaemon = false;
    this.helperPid = 0;
  }

  _tryAttachPermanentDaemon() {
    try {
      if (!fs.existsSync(DAEMON_SOCK) || !fs.existsSync(DAEMON_TOK)) return false;
      const st = fs.lstatSync(DAEMON_SOCK);
      if (!st.isSocket() || st.isSymbolicLink()) return false;
      const tok = fs.readFileSync(DAEMON_TOK, 'utf8').trim();
      if (tok.length < 32) return false;
      this.sockPath = DAEMON_SOCK;
      this.token = tok;
      this.usingDaemon = true;
      return true;
    } catch (_) {
      return false;
    }
  }

  _send(cmd, params = {}, timeoutMs = 12000) {
    return new Promise((resolve, reject) => {
      if (!fs.existsSync(this.sockPath)) return reject(new Error('HELPER_NOT_RUNNING'));
      try {
        const st = fs.lstatSync(this.sockPath);
        if (!st.isSocket() || st.isSymbolicLink()) return reject(new Error('Некорректный тип сокета TUN-помощника'));
      } catch (e) {
        return reject(e);
      }

      const conn = net.createConnection(this.sockPath);
      conn.setTimeout(timeoutMs);
      let buf = '';
      conn.on('connect', () => {
        conn.write(JSON.stringify({ token: this.token, cmd, params }) + '\n');
      });
      conn.on('data', (d) => {
        buf += d.toString('utf8');
        const nl = buf.indexOf('\n');
        if (nl !== -1) {
          conn.destroy();
          try {
            const resp = JSON.parse(buf.slice(0, nl));
            if (resp.ok) resolve(resp.data || resp);
            else reject(new Error(resp.error || 'Ошибка TUN-помощника'));
          } catch (e) { reject(e); }
        }
      });
      conn.on('error', reject);
      conn.on('timeout', () => { conn.destroy(); reject(new Error('Таймаут ответа TUN-помощника')); });
    });
  }

  async ping() {
    this._tryAttachPermanentDaemon();
    try {
      const res = await this._send('ping', {}, 1500);
      if (res && res.pid) this.helperPid = Number(res.pid);
      return res;
    } catch (_) {
      if (this.usingDaemon) {
        this.usingDaemon = false;
        this.sockPath = this.sessionSockPath;
        this.token = this.sessionToken;
      }
      return null;
    }
  }

  async isRunning() {
    return Boolean(await this.ping());
  }

  async ensureStarted() {
    if (await this.isRunning()) return true;

    const uid = typeof process.getuid === 'function' ? process.getuid() : 0;
    const gid = typeof process.getgid === 'function' ? process.getgid() : 20;
    const safeUid = Number.isInteger(uid) && uid >= 0 ? uid : 0;
    const safeGid = Number.isInteger(gid) && gid >= 0 ? gid : 20;
    const isInstalledInApps = process.execPath.startsWith('/Applications/AirlinesVPN.app/');

    if (isInstalledInApps) {
      // Permanent LaunchDaemon install: 1 Touch ID ONCE -> ZERO password prompts forever!
      const plistXml = buildDaemonPlistXml({ uid: safeUid, gid: safeGid });
      const scriptB64 = Buffer.from(buildDaemonInstallShellScript(), 'utf8').toString('base64');
      const plistB64 = Buffer.from(plistXml, 'utf8').toString('base64');
      const osaSrc = buildDaemonInstallAppleScript();
      const promptText = 'AirlinesVPN установит защищённую фоновую службу TUN 1 раз — больше пароль запрашиваться не будет';

      try {
        await new Promise((resolve, reject) => {
          const child = execFile(
            '/usr/bin/osascript',
            ['-', scriptB64, plistB64, DAEMON_PLIST, promptText],
            { timeout: 120000, encoding: 'utf8' },
            (err, stdout, stderr) => {
              if (err) return reject(new Error((stderr || stdout || err.message || '').trim()));
              resolve((stdout || '').trim());
            }
          );
          child.stdin.end(osaSrc, 'utf8');
        });
      } catch (_) {
        throw new Error('NEED_ADMIN: Установка фоновой службы TUN отменена. Попробуйте ещё раз или выберите «Системный прокси».');
      }

      const deadline = Date.now() + 9000;
      while (Date.now() < deadline) {
        if (await this.isRunning()) return true;
        await new Promise((r) => setTimeout(r, 150));
      }

      let daemonErr = '';
      try { daemonErr = fs.readFileSync('/var/run/airlinesvpn/daemon.err.log', 'utf8').trim().slice(-320); } catch (_) {}
      if (!daemonErr) {
        try { daemonErr = fs.readFileSync('/var/run/airlinesvpn/daemon.out.log', 'utf8').trim().slice(-240); } catch (_) {}
      }
      throw new Error(`Фоновая служба TUN macOS не ответила после установки.${daemonErr ? ` (${daemonErr})` : ''}`);
    }

    // Fallback per-session helper when running outside /Applications (e.g. Downloads / dev)
    const privDir = fs.mkdtempSync(path.join(os.tmpdir(), 'avpn-tok-'));
    try { fs.chmodSync(privDir, 0o700); } catch (_) {}
    const tokenFile = path.join(privDir, 'tok');
    fs.writeFileSync(tokenFile, this.sessionToken, { encoding: 'utf8', mode: 0o600 });
    try { fs.chmodSync(tokenFile, 0o600); } catch (_) {}

    const cmdStr = [
      'ELECTRON_RUN_AS_NODE=1',
      shQuote(process.execPath),
      shQuote(this.helperScriptPath),
      '--token-file', shQuote(tokenFile),
      '--parent-pid', String(process.pid),
      '--uid', String(safeUid),
      '--gid', String(safeGid),
      '</dev/null >/dev/null 2>&1 &',
    ].join(' ');
    const promptText = 'AirlinesVPN запрашивает разрешение на создание системного TUN-интерфейса (utun)';

    try {
      await runCmd(
        '/usr/bin/osascript',
        [
          '-e', 'on run argv',
          '-e', 'do shell script (item 1 of argv) with administrator privileges with prompt (item 2 of argv)',
          '-e', 'end run',
          '--', cmdStr, promptText,
        ],
        120000
      );
    } catch (_) {
      try { fs.rmSync(privDir, { recursive: true, force: true }); } catch (__) {}
      throw new Error('NEED_ADMIN: Разрешение на TUN-режим отменено. Вы можете ввести пароль ещё раз или переключиться на «Системный прокси».');
    }

    const deadline = Date.now() + 6000;
    while (Date.now() < deadline) {
      if (await this.isRunning()) {
        try { fs.rmSync(privDir, { recursive: true, force: true }); } catch (_) {}
        return true;
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    try { fs.rmSync(privDir, { recursive: true, force: true }); } catch (_) {}
    throw new Error('TUN-помощник macOS не ответил после авторизации.');
  }

  async startTun(params) {
    await this.ensureStarted();
    return this._send('start', { ...(params || {}), clientPid: process.pid }, 15000);
  }

  async stopTun(opts = {}) {
    if (!fs.existsSync(this.sockPath)) return true;
    try { await this._send('stop', { preserveKillSwitch: Boolean(opts && opts.preserveKillSwitch) }, 6000); return true; } catch (_) { return false; }
  }

  async enableKillSwitch(physIf, excludeIps = []) {
    if (!fs.existsSync(this.sockPath)) return false;
    try { await this._send('killswitch-on', { physIf, excludeIps }, 4000); return true; } catch (_) { return false; }
  }

  async disableKillSwitch() {
    if (!fs.existsSync(this.sockPath)) return true;
    try { await this._send('killswitch-off', {}, 4000); return true; } catch (_) { return false; }
  }

  async restoreDns(netService) {
    await this.ensureStarted();
    return this._send('restore-dns', { netService }, 8000);
  }

  async shutdown() {
    try { await this._send('shutdown', {}, 3000); } catch (_) {}
  }
}

function killProcessTree(proc, timeoutMs = 1800) {
  return new Promise((resolve) => {
    if (!proc || proc.exitCode !== null || proc.killed) return resolve();
    let done = false;
    const finish = () => { if (!done) { done = true; clearTimeout(timer); resolve(); } };
    proc.once('exit', finish);
    try { proc.kill('SIGTERM'); } catch (_) {}
    const timer = setTimeout(() => { try { proc.kill('SIGKILL'); } catch (_) {} finish(); }, timeoutMs);
  });
}

function killProcessTreeSync(proc) {
  if (!proc) return;
  try { proc.kill('SIGKILL'); } catch (_) {}
}

async function runDiagnostics(helperClient) {
  let phys = null;
  try { phys = await getDefaultPhysicalRoute(); } catch (_) {}
  const proxy = phys ? await readCurrentSystemProxy(phys.netService) : null;
  const helperActive = helperClient ? await helperClient.isRunning() : false;
  return {
    isAdmin: isRoot() || helperActive,
    helperActive,
    lanIp: getLanIpv4(),
    physicalInterface: phys ? `${phys.netService || 'Интерфейс'} (${phys.ifName}, ${phys.localIp} → ${phys.nextHop})` : 'не найден',
    systemProxy: proxy && (proxy.web.enabled || proxy.socks.enabled) ? `on (${proxy.web.server}:${proxy.web.port})` : 'off',
  };
}

module.exports = {
  getHardwareUuid,
  isRoot,
  getLanIpv4,
  getDefaultPhysicalRoute,
  getDnsServersForService,
  resolveHostsToIps,
  readCurrentSystemProxy,
  setSystemProxy,
  clearSystemProxy,
  clearSystemProxySync,
  TunHelperClient,
  buildDaemonPlistXml,
  buildDaemonInstallShellScript,
  buildDaemonInstallAppleScript,
  killProcessTree,
  killProcessTreeSync,
  runDiagnostics,
};
