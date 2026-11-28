'use strict';

/**
 * Hardened privileged macOS TUN helper daemon v2.0 for AirlinesVPN.
 * Security invariants:
 * - Resolves bundled `tun2socks` strictly relative to __dirname (never accepts executable path over IPC).
 * - Creates socket inside ROOT-OWNED `/var/run/airlinesvpn/` (0o755, uid 0) -> closes TOCTOU symlink race
 *   AND keeps `sun_path` short (~34 bytes, well under macOS 104-byte limit!).
 * - Reads 32-byte auth token from user's 0o600 token file (lstat checked + immediately unlinked).
 * - Validates `netService` against actual `/usr/sbin/networksetup -listallnetworkservices` (0% option injection!).
 * - Caps `bypassIps <= 64`, restricts `restore-dns` to `['Empty']` or helper-recorded DNS.
 * - Supports macOS `pf` anchor Kill Switch (`com.airlinesvpn.killswitch`), auto-flushed on stop/exit/dead-man's switch!
 */

const fs = require('fs');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');

const RUN_DIR = '/var/run/airlinesvpn';
const TUN_IP = '198.19.10.1';
const TUN_GW = '198.19.10.2';
const TUN_MASK = '255.255.255.252';
const TUN_IPV6 = 'fdfe:dcba:9876::1';
// Sub-anchor under macOS's built-in /etc/pf.conf `anchor "com.apple/*"` so pf actually enforces Kill Switch rules!
const PF_ANCHOR = 'com.apple/250.AirlinesVPNKillSwitch';
const MAX_IPC_BUF = 64 * 1024;
const MAX_BYPASS_IPS = 64;
const PINNED_TUN2SOCKS_SHA256 = {
  arm64: '1b7e27ddecb688bc2ec56f7d13f6a3f8aba09538918ae255566a290fab78f16b',
  x64: '3ec2b5e96b0e594b700270645d91a88a78f808c59d5c24d41322586c5a29d459',
};

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const eq = a.indexOf('=');
    if (eq !== -1) {
      out[a.slice(2, eq)] = a.slice(eq + 1);
    } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
      out[a.slice(2)] = argv[++i];
    } else {
      out[a.slice(2)] = '1';
    }
  }
  return out;
}

function verifyBinaryFile(filePath, expectedSha256, isPackaged = false) {
  const st = fs.lstatSync(filePath);
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new Error('Бинарник tun2socks повреждён или является символической ссылкой');
  }
  if (isPackaged) {
    // electron-builder ad-hoc signs Mach-O binaries inside .app (changing raw download SHA-256).
    // Verify genuine Mach-O signature via Apple codesign + root-only ownership when running as LaunchDaemon!
    if (typeof process.getuid === 'function' && process.getuid() === 0 && filePath.startsWith('/Applications/AirlinesVPN.app/')) {
      if (st.uid !== 0 || (st.mode & 0o022) !== 0) {
        throw new Error('Нарушены права доступа на tun2socks внутри /Applications/AirlinesVPN.app');
      }
    }
    if (process.platform === 'darwin') {
      try {
        execFileSync('/usr/bin/codesign', ['--verify', '--strict', filePath], { stdio: 'ignore', timeout: 5000 });
      } catch (_) {
        throw new Error('Проверка подписи Mach-O (codesign) для tun2socks не пройдена');
      }
    }
    return filePath;
  }
  if (expectedSha256) {
    const actual = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
    if (actual !== expectedSha256) {
      throw new Error('Контрольная сумма SHA-256 бинарника tun2socks не совпадает — запуск заблокирован');
    }
  }
  return filePath;
}

function resolveBundledTun2Socks() {
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  const expected = PINNED_TUN2SOCKS_SHA256[arch];
  const packagedPath = path.resolve(__dirname, '..', '..', 'bin', 'tun2socks');
  if (fs.existsSync(packagedPath)) return verifyBinaryFile(packagedPath, expected, true);
  const devPath = path.resolve(__dirname, '..', 'bin', arch, 'tun2socks');
  if (fs.existsSync(devPath)) return verifyBinaryFile(devPath, expected, false);
  throw new Error('Не найден встроенный бинарник tun2socks внутри пакета AirlinesVPN');
}

function runSync(bin, args, input = undefined) {
  return execFileSync(bin, args, { encoding: 'utf8', timeout: 8000, input, stdio: ['pipe', 'pipe', 'pipe'] }).trim();
}

function trySync(bin, args, input = undefined) {
  try {
    return execFileSync(bin, args, { encoding: 'utf8', timeout: 5000, input, stdio: ['pipe', 'pipe', 'pipe'] }).trim();
  } catch (_) {
    return null;
  }
}

function listUtunIfaces() {
  const raw = trySync('/sbin/ifconfig', ['-l']) || '';
  return raw.split(/\s+/).filter((x) => /^utun\d+$/.test(x));
}

function listValidNetworkServices() {
  const raw = trySync('/usr/sbin/networksetup', ['-listallnetworkservices']) || '';
  return new Set(
    raw.split(/\r?\n/)
      .map((s) => s.replace(/^\*\s*/, '').trim())
      .filter((s) => s && !s.startsWith('An asterisk') && !s.startsWith('-'))
  );
}

function validateNetService(svc) {
  const s = String(svc || '').trim();
  if (!s || s.startsWith('-') || /[\r\n\0]/.test(s)) return '';
  const valid = listValidNetworkServices();
  return valid.has(s) ? s : '';
}

function readDnsServers(service) {
  const raw = trySync('/usr/sbin/networksetup', ['-getdnsservers', service]);
  if (raw === null) return null;
  if (raw.includes("There aren't any DNS Servers")) return ['Empty'];
  const ips = raw.split(/\r?\n/).map((s) => s.trim()).filter((s) => net.isIP(s) !== 0);
  return ips.length ? ips : null;
}

function flushDnsCache() {
  trySync('/usr/bin/dscacheutil', ['-flushcache']);
  trySync('/usr/bin/killall', ['-HUP', 'mDNSResponder']);
}

function timingSafeStrEqual(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

let pfEnableToken = '';

function enablePfKillSwitch(physIf, excludeIps = []) {
  if (!physIf || !/^[a-z0-9]+$/i.test(physIf)) return;
  const safeExcl = (Array.isArray(excludeIps) ? excludeIps : []).filter((ip) => net.isIPv4(ip)).slice(0, MAX_BYPASS_IPS);
  const rules = [
    'pass quick on lo0 all',
    `pass out quick on ${physIf} to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16, 198.18.0.0/15 }`,
    ...safeExcl.map((ip) => `pass out quick on ${physIf} to ${ip}`),
    `block drop out quick on ${physIf} all`,
    '',
  ].join('\n');

  if (!pfEnableToken) {
    // Reference-counted enable (-E): never breaks macOS's own pf reference count!
    try {
      const res = execFileSync('/sbin/pfctl', ['-E'], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'] });
      const m = String(res || '').match(/Token\s*:\s*(\d+)/i);
      if (m) pfEnableToken = m[1];
    } catch (e) {
      const combined = String((e && e.stdout) || '') + '\n' + String((e && e.stderr) || '');
      const m = combined.match(/Token\s*:\s*(\d+)/i);
      if (m) pfEnableToken = m[1];
    }
  }
  trySync('/sbin/pfctl', ['-a', PF_ANCHOR, '-f', '-'], rules);
}

function disablePfKillSwitch() {
  trySync('/sbin/pfctl', ['-a', PF_ANCHOR, '-F', 'all']);
  if (pfEnableToken) {
    trySync('/sbin/pfctl', ['-X', pfEnableToken]);
    pfEnableToken = '';
  }
}

function main() {
  process.umask(0o077);
  process.on('SIGHUP', () => {});

  const args = parseArgs(process.argv);
  if (process.argv.includes('--selftest')) {
    const bin = resolveBundledTun2Socks();
    const ver = trySync(bin, ['-version']) || '';
    process.stdout.write(`TUN_HELPER_SELFTEST_OK ${bin} ${ver}\n`);
    process.exit(0);
  }
  const daemonMode = process.argv.includes('--daemon');
  const tokenFile = args['token-file'];
  const parentPid = Number(args['parent-pid'] || 0);
  const uid = Number(args.uid || 0);
  const gid = Number.isInteger(Number(args.gid)) && Number(args.gid) >= 0 ? Number(args.gid) : 20;

  // Create ROOT-OWNED /var/run/airlinesvpn/ (0o755, root:wheel) -> ZERO TOCTOU symlink race!
  fs.mkdirSync(RUN_DIR, { recursive: true, mode: 0o755 });
  try {
    fs.chownSync(RUN_DIR, 0, 0);
    fs.chmodSync(RUN_DIR, 0o755);
  } catch (_) {}

  let token = '';
  let sockPath = '';

  if (daemonMode) {
    // Permanent LaunchDaemon mode (installed ONCE via Touch ID -> ZERO password prompts forever!).
    // Token is created by root inside root-owned RUN_DIR, readable ONLY by installing user (0o600, uid).
    const daemonTokFile = path.join(RUN_DIR, 'daemon.tok');
    token = crypto.randomBytes(32).toString('hex');
    try { fs.unlinkSync(daemonTokFile); } catch (_) {}
    fs.writeFileSync(daemonTokFile, token + '\n', { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(daemonTokFile, 0o600);
    if (uid > 0) fs.chownSync(daemonTokFile, uid, gid);
    sockPath = path.join(RUN_DIR, 'daemon.sock');
  } else {
    if (!tokenFile || !parentPid || parentPid <= 1) {
      process.stderr.write('Missing required helper arguments\n');
      process.exit(1);
    }
    try {
      const st = fs.lstatSync(tokenFile);
      if (!st.isFile() || st.isSymbolicLink() || (uid > 0 && st.uid !== uid)) {
        throw new Error('Invalid token file ownership or type');
      }
      token = fs.readFileSync(tokenFile, 'utf8').trim();
      fs.unlinkSync(tokenFile);
    } catch (err) {
      process.stderr.write(`Token load failed: ${err.message}\n`);
      process.exit(1);
    }
    if (token.length < 32) {
      process.stderr.write('Token too short\n');
      process.exit(1);
    }
    sockPath = path.join(RUN_DIR, `h-${parentPid}.sock`);
  }

  let tunProc = null;
  let activeClientPid = parentPid;
  let activeUtun = '';
  let activePhysIf = '';
  let activeService = '';
  let savedDns = null;
  let addedRoutes = [];
  let killSwitchArmed = false;
  let killSwitchEngaged = false;
  let stopping = false;
  let opChain = Promise.resolve();

  async function stopTun(opts = {}) {
    const preserveKillSwitch = Boolean(opts.preserveKillSwitch);
    stopping = true;
    const proc = tunProc;
    tunProc = null;

    if (proc && proc.exitCode === null) {
      await new Promise((resolve) => {
        let done = false;
        const fin = () => { if (!done) { done = true; clearTimeout(t); resolve(); } };
        proc.once('exit', fin);
        try { proc.kill('SIGTERM'); } catch (_) {}
        const t = setTimeout(() => {
          if (proc.exitCode === null && proc.pid) trySync('/bin/kill', ['-9', String(proc.pid)]);
          fin();
        }, 600);
      });
    }

    if (!preserveKillSwitch && killSwitchEngaged) {
      disablePfKillSwitch();
      killSwitchEngaged = false;
    }

    trySync('/sbin/route', ['-n', 'delete', '-net', '0.0.0.0/1']);
    trySync('/sbin/route', ['-n', 'delete', '-net', '128.0.0.0/1']);
    trySync('/sbin/route', ['-n', 'delete', '-inet6', '::/1']);
    trySync('/sbin/route', ['-n', 'delete', '-inet6', '8000::/1']);

    for (const ip of addedRoutes) {
      if (net.isIPv4(ip)) trySync('/sbin/route', ['-n', 'delete', '-host', ip]);
    }
    addedRoutes = [];

    if (activeService && savedDns) {
      trySync('/usr/sbin/networksetup', ['-setdnsservers', activeService, ...savedDns]);
      flushDnsCache();
    }
    activeUtun = '';
    activeService = '';
    savedDns = null;
    stopping = false;
  }

  function restoreDnsSafe(params) {
    const svc = validateNetService(params && params.netService);
    if (!svc) throw new Error('Некорректное имя сетевой службы macOS');
    // Strictly allow restoring DHCP ('Empty') — never arbitrary attacker-supplied DNS IPs!
    trySync('/usr/sbin/networksetup', ['-setdnsservers', svc, 'Empty']);
    flushDnsCache();
  }

  async function startTun(params) {
    await stopTun();

    const tun2socksBin = resolveBundledTun2Socks();
    const { socksPort, physIf, physGw, netService, bypassIps, killSwitch, clientPid } = params || {};
    if (daemonMode && Number(clientPid) > 1) activeClientPid = Number(clientPid);
    const portNum = Number(socksPort);
    if (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
      throw new Error('Некорректный порт SOCKS5');
    }
    if (!physIf || !/^[a-z0-9]+$/i.test(physIf) || /^utun/i.test(physIf)) {
      throw new Error('Некорректный физический интерфейс macOS');
    }
    const validSvc = validateNetService(netService);
    activePhysIf = physIf;
    killSwitchArmed = Boolean(killSwitch);

    const beforeUtuns = new Set(listUtunIfaces());
    const proc = spawn(
      tun2socksBin,
      ['--device', 'utun', '--proxy', `socks5://127.0.0.1:${portNum}`, '--mtu', '1420', '--loglevel', 'warn'],
      { stdio: ['ignore', 'ignore', 'pipe'] }
    );
    tunProc = proc;

    let lastStderr = '';
    proc.stderr.on('data', (d) => { lastStderr = (lastStderr + d.toString('utf8')).slice(-400); });
    proc.once('exit', () => {
      if (!stopping && tunProc === proc) {
        if (killSwitchArmed && activePhysIf) {
          enablePfKillSwitch(activePhysIf);
          killSwitchEngaged = true;
        }
        stopTun({ preserveKillSwitch: killSwitchEngaged }).catch(() => {});
      }
    });

    let utun = '';
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      if (proc.exitCode !== null) {
        throw new Error(`tun2socks завершился при запуске (${lastStderr.trim() || proc.exitCode})`);
      }
      const created = listUtunIfaces().find((x) => !beforeUtuns.has(x));
      if (created) { utun = created; break; }
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!utun) {
      await stopTun();
      throw new Error('macOS utun-интерфейс не появился за 8 секунд');
    }

    activeUtun = utun;
    activeService = validSvc;

    try {
      const hasIpv4Gw = Boolean(physGw && net.isIPv4(physGw));
      const ips = (Array.isArray(bypassIps) ? bypassIps : []).slice(0, MAX_BYPASS_IPS);
      for (const ip of ips) {
        if (!net.isIPv4(ip) || ip.startsWith('127.') || ip.startsWith('198.19.')) continue;
        trySync('/sbin/route', ['-n', 'delete', '-host', ip]);
        if (hasIpv4Gw) trySync('/sbin/route', ['-n', 'add', '-host', ip, physGw]);
        else trySync('/sbin/route', ['-n', 'add', '-host', ip, '-interface', physIf]);
        addedRoutes.push(ip);
      }

      runSync('/sbin/ifconfig', [utun, 'inet', TUN_IP, TUN_GW, 'netmask', TUN_MASK, 'mtu', '1420', 'up']);
      trySync('/sbin/route', ['-n', 'delete', '-net', '0.0.0.0/1']);
      trySync('/sbin/route', ['-n', 'delete', '-net', '128.0.0.0/1']);
      runSync('/sbin/route', ['-n', 'add', '-net', '0.0.0.0/1', '-interface', utun]);
      runSync('/sbin/route', ['-n', 'add', '-net', '128.0.0.0/1', '-interface', utun]);

      try {
        runSync('/sbin/ifconfig', [utun, 'inet6', TUN_IPV6, 'prefixlen', '128']);
        trySync('/sbin/route', ['-n', 'delete', '-inet6', '::/1']);
        trySync('/sbin/route', ['-n', 'delete', '-inet6', '8000::/1']);
        runSync('/sbin/route', ['-n', 'add', '-inet6', '::/1', '-interface', utun]);
        runSync('/sbin/route', ['-n', 'add', '-inet6', '8000::/1', '-interface', utun]);
      } catch (_) {
        trySync('/sbin/route', ['-n', 'delete', '-inet6', '::/1']);
        trySync('/sbin/route', ['-n', 'delete', '-inet6', '8000::/1']);
      }

      if (activeService) {
        const prev = readDnsServers(activeService);
        if (prev) {
          savedDns = prev;
          runSync('/usr/sbin/networksetup', ['-setdnsservers', activeService, '1.1.1.1', '1.0.0.1']);
          flushDnsCache();
        }
      }

      return { utun, addedRoutes, savedDns };
    } catch (err) {
      await stopTun();
      throw err;
    }
  }

  let sockIno = 0;

  function cleanupAndExit(code = 0) {
    disablePfKillSwitch();
    killSwitchEngaged = false;
    stopTun({ preserveKillSwitch: false })
      .catch(() => {})
      .finally(() => {
        try { server.close(); } catch (_) {}
        try {
          if (sockIno > 0 && fs.existsSync(sockPath)) {
            const cur = fs.lstatSync(sockPath);
            if (cur.ino === sockIno) fs.unlinkSync(sockPath);
          }
        } catch (_) {}
        process.exit(code);
      });
  }

  try { fs.unlinkSync(sockPath); } catch (_) {}
  process.umask(0o077);

  const server = net.createServer((conn) => {
    let buf = '';
    conn.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      if (buf.length > MAX_IPC_BUF) { conn.destroy(); return; }
      const nl = buf.indexOf('\n');
      if (nl === -1) return;
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);

      opChain = opChain.then(async () => {
        try {
          const req = JSON.parse(line);
          if (!req || !timingSafeStrEqual(req.token, token)) {
            conn.end(JSON.stringify({ ok: false, error: 'Unauthorized' }) + '\n');
            return;
          }
          if (req.cmd === 'ping') {
            conn.end(JSON.stringify({
              ok: true,
              pid: process.pid,
              utun: activeUtun,
              tunAlive: Boolean(tunProc && tunProc.exitCode === null),
              killSwitchEngaged,
            }) + '\n');
          } else if (req.cmd === 'start') {
            const data = await startTun(req.params);
            conn.end(JSON.stringify({ ok: true, data }) + '\n');
          } else if (req.cmd === 'stop') {
            await stopTun({ preserveKillSwitch: Boolean(req.params && req.params.preserveKillSwitch) });
            conn.end(JSON.stringify({ ok: true }) + '\n');
          } else if (req.cmd === 'killswitch-on') {
            const iface = String((req.params && req.params.physIf) || activePhysIf);
            const excludeIps = (req.params && Array.isArray(req.params.excludeIps)) ? req.params.excludeIps : [];
            enablePfKillSwitch(iface, excludeIps);
            killSwitchEngaged = true;
            conn.end(JSON.stringify({ ok: true }) + '\n');
          } else if (req.cmd === 'killswitch-off') {
            disablePfKillSwitch();
            killSwitchEngaged = false;
            conn.end(JSON.stringify({ ok: true }) + '\n');
          } else if (req.cmd === 'restore-dns') {
            restoreDnsSafe(req.params);
            conn.end(JSON.stringify({ ok: true }) + '\n');
          } else if (req.cmd === 'shutdown') {
            if (daemonMode) {
              // In permanent LaunchDaemon mode, only stop active TUN and keep daemon listening for next launch!
              await stopTun({ preserveKillSwitch: false });
              activeClientPid = 0;
              conn.end(JSON.stringify({ ok: true }) + '\n');
            } else {
              conn.end(JSON.stringify({ ok: true }) + '\n', () => cleanupAndExit(0));
            }
          } else {
            conn.end(JSON.stringify({ ok: false, error: 'Unknown command' }) + '\n');
          }
        } catch (err) {
          conn.end(JSON.stringify({ ok: false, error: err.message || String(err) }) + '\n');
        }
      });
    });
  });

  server.on('error', (err) => {
    process.stderr.write(`Socket server error: ${err.message}\n`);
    cleanupAndExit(1);
  });

  server.listen(sockPath, () => {
    try {
      // Safe inside root-owned RUN_DIR: unprivileged user cannot unlink or symlink here!
      fs.chmodSync(sockPath, 0o600);
      if (uid > 0) fs.chownSync(sockPath, uid, gid);
      sockIno = fs.lstatSync(sockPath).ino;
      process.stdout.write(`TUN_HELPER_READY pid=${process.pid} uid=${uid} gid=${gid} sock=${sockPath}\n`);
    } catch (err) {
      process.stderr.write(`Socket chmod/chown failed: ${err.message}\n`);
      cleanupAndExit(1);
    }
  });

  process.on('uncaughtException', (err) => {
    process.stderr.write(`Uncaught exception: ${(err && err.stack) || err}\n`);
    cleanupAndExit(1);
  });
  process.on('unhandledRejection', (err) => {
    process.stderr.write(`Unhandled rejection: ${(err && err.stack) || err}\n`);
  });

  // Dead-man's switch: if Electron dies/Force-Quits, immediately tear down utun, pf killswitch & restore DNS!
  setInterval(() => {
    if (daemonMode) {
      if (activeClientPid > 1) {
        try {
          process.kill(activeClientPid, 0);
        } catch (_) {
          activeClientPid = 0;
          opChain = opChain.then(() => stopTun({ preserveKillSwitch: false })).catch(() => {});
        }
      }
    } else {
      try { process.kill(parentPid, 0); } catch (_) { cleanupAndExit(0); }
    }
  }, 1500);

  process.on('SIGTERM', () => cleanupAndExit(0));
  process.on('SIGINT', () => cleanupAndExit(0));
}

if (require.main === module) main();

module.exports = { parseArgs };
