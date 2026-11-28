'use strict';

const { execFile, execFileSync } = require('child_process');
const dns = require('dns').promises;
const net = require('net');
const os = require('os');
const path = require('path');

// Hardened absolute System32 paths — 0% PATH hijacking when running elevated!
const SYS_ROOT = process.env.SystemRoot || 'C:\\Windows';
const SYS32 = path.join(SYS_ROOT, 'System32');
const BIN_POWERSHELL = path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const BIN_REG = path.join(SYS32, 'reg.exe');
const BIN_NET = path.join(SYS32, 'net.exe');
const BIN_NETSH = path.join(SYS32, 'netsh.exe');
const BIN_ROUTE = path.join(SYS32, 'route.exe');
const BIN_TASKKILL = path.join(SYS32, 'taskkill.exe');
const ADMIN_SAFE_TEMP = path.join(SYS_ROOT, 'Temp');

const TUN_IF_NAME = 'AirlinesVPN';
const TUN_IP = '198.19.10.1';
const TUN_MASK = '255.255.255.252';
const TUN_GW = '198.19.10.2';
const TUN_IPV6 = 'fdfe:dcba:9876::1';
const TUN_IPV6_GW = 'fdfe:dcba:9876::2';
const NRPT_COMMENT = 'AirlinesVPN-DNS-Guard';
const KS_RULE_ALLOW_XRAY = 'AirlinesVPN-KillSwitch-AllowXray';
const KS_RULE_ALLOW_LOOP = 'AirlinesVPN-KillSwitch-AllowLoop';
const KS_RULE_ALLOW_LAN = 'AirlinesVPN-KillSwitch-AllowLan';
const KS_RULE_BLOCK_ALL = 'AirlinesVPN-KillSwitch-BlockAll';
const LAN_RULE_NAME = 'AirlinesVPN-AllowLAN';

const REG_INET = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';

let cachedIsAdmin = null;

function runPs(script, envVars = {}, timeout = 15000, useAdminTemp = false) {
  return new Promise((resolve, reject) => {
    const wrapped = [
      "$ProgressPreference = 'SilentlyContinue'",
      '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
      '$OutputEncoding = [System.Text.Encoding]::UTF8',
      script,
    ].join('\n');
    const encoded = Buffer.from(wrapped, 'utf16le').toString('base64');
    const childEnv = { ...process.env, ...envVars };
    if (useAdminTemp) {
      childEnv.TEMP = ADMIN_SAFE_TEMP;
      childEnv.TMP = ADMIN_SAFE_TEMP;
    }
    execFile(
      BIN_POWERSHELL,
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
      {
        timeout,
        windowsHide: true,
        env: childEnv,
        encoding: 'utf8',
      },
      (err, stdout, stderr) => {
        if (err) {
          const msg = (stderr || stdout || err.message || '').trim();
          return reject(new Error(msg || err.message));
        }
        resolve((stdout || '').trim());
      }
    );
  });
}

function runCmd(bin, args, timeout = 10000) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { timeout, windowsHide: true, encoding: 'utf8' }, (err, stdout, stderr) => {
      if (err) return reject(new Error((stderr || stdout || err.message || '').trim()));
      resolve((stdout || '').trim());
    });
  });
}

async function getMachineGuid() {
  try {
    const out = await runCmd(BIN_REG, [
      'query',
      'HKLM\\SOFTWARE\\Microsoft\\Cryptography',
      '/v',
      'MachineGuid',
    ], 5000);
    const m = out.match(/MachineGuid\s+REG_SZ\s+([0-9a-f-]+)/i);
    return m ? m[1].trim() : '';
  } catch (_) {
    return '';
  }
}

async function isAdmin() {
  if (cachedIsAdmin !== null) return cachedIsAdmin;
  try {
    await runCmd(BIN_NET, ['session'], 4000);
    cachedIsAdmin = true;
    return true;
  } catch (_) {
    try {
      const out = await runPs(
        '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'
      );
      cachedIsAdmin = out.toLowerCase() === 'true';
      return cachedIsAdmin;
    } catch (__) {
      cachedIsAdmin = false;
      return false;
    }
  }
}

/**
 * Security guard against %TEMP% / %LOCALAPPDATA% / Portable LPE:
 * Strictly allows elevation ONLY from admin-protected Program Files directories when packaged.
 */
function isSafePathForElevation(exePath, isPackaged) {
  if (!isPackaged) return true; // dev mode
  if (process.env.PORTABLE_EXECUTABLE_DIR) return false;
  const resolved = path.resolve(String(exePath || '')).toLowerCase();
  const tempDir = path.resolve(os.tmpdir()).toLowerCase();
  if (resolved.startsWith(tempDir)) return false;
  const pf = path.resolve(process.env.ProgramFiles || 'C:\\Program Files').toLowerCase();
  const pf86 = process.env['ProgramFiles(x86)'] ? path.resolve(process.env['ProgramFiles(x86)']).toLowerCase() : '';
  return resolved.startsWith(pf + '\\') || (pf86 && resolved.startsWith(pf86 + '\\'));
}

async function relaunchAsAdmin(exePath, args = []) {
  const script = `
$exe = $env:AVPN_EXE
$argsJson = $env:AVPN_ARGS
$argArr = @()
if ($argsJson) {
  $parsed = $argsJson | ConvertFrom-Json
  if ($parsed -is [System.Array]) { $argArr = $parsed }
  elseif ($parsed) { $argArr = @($parsed) }
}
$argArr = @($argArr | ForEach-Object {
  $s = [string]$_
  if ($s -match '\\s') { '"{0}"' -f ($s -replace '"', '\\"') } else { $s }
})
if ($argArr.Count -gt 0) {
  Start-Process -FilePath $exe -ArgumentList $argArr -Verb RunAs
} else {
  Start-Process -FilePath $exe -Verb RunAs
}
`;
  await runPs(script, {
    AVPN_EXE: String(exePath),
    AVPN_ARGS: JSON.stringify(args.map(String)),
  }, 120000);
}

function getLanIpv4() {
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    if (name === TUN_IF_NAME || /loopback|vEthernet|WSL|Docker/i.test(name)) continue;
    for (const info of ifaces[name] || []) {
      if (info.family === 'IPv4' && !info.internal && !info.address.startsWith('169.254.') && !info.address.startsWith('198.19.')) {
        return info.address;
      }
    }
  }
  return '127.0.0.1';
}

// ===== PROCESS LIFECYCLE =====
function killProcessTree(proc, timeoutMs = 1800) {
  return new Promise((resolve) => {
    if (!proc || proc.exitCode !== null || proc.killed) return resolve();
    const pid = proc.pid;
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve();
    };
    proc.once('exit', finish);
    try { proc.kill('SIGTERM'); } catch (_) {}

    const timer = setTimeout(() => {
      if (pid) {
        execFile(BIN_TASKKILL, ['/F', '/T', '/PID', String(pid)], { windowsHide: true, timeout: 4000 }, () => finish());
      } else {
        try { proc.kill('SIGKILL'); } catch (_) {}
        finish();
      }
    }, timeoutMs);
  });
}

function killProcessTreeSync(proc) {
  if (!proc || !proc.pid) return;
  try {
    execFileSync(BIN_TASKKILL, ['/F', '/T', '/PID', String(proc.pid)], { windowsHide: true, timeout: 2000 });
  } catch (_) {
    try { proc.kill('SIGKILL'); } catch (__) {}
  }
}

async function killOrphanedBinaries(binDir) {
  if (!binDir) return;
  const resolved = path.resolve(binDir).toLowerCase();
  const script = `
$dir = $env:AVPN_BINDIR.ToLower()
Get-CimInstance Win32_Process -Filter "Name='xray.exe' OR Name='tun2socks.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.ExecutablePath -and $_.ExecutablePath.ToLower().StartsWith($dir) } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
`;
  try { await runPs(script, { AVPN_BINDIR: resolved }, 8000); } catch (_) {}
}

// ===== SYSTEM PROXY (Fast reg.exe + safe WinINET refresh) =====
const PROXY_BYPASS_BASE = [
  'localhost', '127.*', '10.*', '172.16.*', '172.17.*', '172.18.*', '172.19.*',
  '172.2*', '172.30.*', '172.31.*', '192.168.*', '198.18.*', '198.19.*', '<local>',
];
const PROXY_BYPASS_RU = [
  '*.ru', '*.su', '*.xn--p1ai', '*.sberbank.ru', '*.tbank.ru', '*.tinkoff.ru',
  '*.alfabank.ru', '*.vtb.ru', '*.gosuslugi.ru', '*.ozon.ru', '*.wildberries.ru', '*.yandex.ru', '*.vk.com',
];

async function readCurrentSystemProxy() {
  try {
    const out = await runCmd(BIN_REG, ['query', REG_INET], 4000);
    const getVal = (name) => {
      const m = out.match(new RegExp(`^\\s*${name}\\s+REG_\\w+\\s+(.*)$`, 'mi'));
      return m ? m[1].trim() : '';
    };
    const enRaw = getVal('ProxyEnable');
    return {
      enable: enRaw === '0x1' || enRaw === '1',
      server: getVal('ProxyServer'),
      override: getVal('ProxyOverride'),
    };
  } catch (_) {
    return { enable: false, server: '', override: '' };
  }
}

async function notifyWinInetRefresh() {
  const admin = await isAdmin();
  const script = `
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class WinInetNotify {
  [DllImport("wininet.dll", SetLastError=true)]
  public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int lpdwBufferLength);
}
"@
[WinInetNotify]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WinInetNotify]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
`;
  // When running elevated, isolate C# temp DLL to admin-only C:\Windows\Temp (closes %TEMP% TOCTOU LPE!)
  try { await runPs(script, {}, 8000, admin); } catch (_) {}
}

async function setSystemProxy(httpHostPort, splitRu = true, extraBypass = []) {
  if (!/^127\.0\.0\.1:\d{1,5}$/.test(String(httpHostPort || ''))) {
    throw new Error(`Некорректный локальный адрес прокси: ${httpHostPort}`);
  }
  const cleanExtra = (Array.isArray(extraBypass) ? extraBypass : [])
    .map((d) => String(d || '').trim().replace(/^domain:/i, '*.').replace(/^full:/i, ''))
    .filter((d) => d && !/[;\r\n"'`$]/.test(d));
  const bypass = (splitRu ? PROXY_BYPASS_BASE.concat(PROXY_BYPASS_RU) : PROXY_BYPASS_BASE)
    .concat(cleanExtra)
    .join(';');
  await runCmd(BIN_REG, ['add', REG_INET, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1', '/f']);
  await runCmd(BIN_REG, ['add', REG_INET, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', httpHostPort, '/f']);
  await runCmd(BIN_REG, ['add', REG_INET, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', bypass, '/f']);
  await notifyWinInetRefresh();
}

async function clearSystemProxy(prevProxy = null) {
  try {
    if (prevProxy && prevProxy.enable && prevProxy.server && !prevProxy.server.startsWith('127.0.0.1:')) {
      await runCmd(BIN_REG, ['add', REG_INET, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1', '/f']);
      await runCmd(BIN_REG, ['add', REG_INET, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', prevProxy.server, '/f']);
      if (prevProxy.override) {
        await runCmd(BIN_REG, ['add', REG_INET, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', prevProxy.override, '/f']);
      }
    } else {
      await runCmd(BIN_REG, ['add', REG_INET, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '0', '/f']);
    }
    await notifyWinInetRefresh();
  } catch (_) {}
}

function clearSystemProxySync() {
  try {
    execFileSync(BIN_REG, ['add', REG_INET, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '0', '/f'], {
      windowsHide: true,
      timeout: 1500,
    });
  } catch (_) {}
}

// ===== WINDOWS NRPT (BLOCKS SMHNR DNS LEAKS COMPLETELY!) =====
async function enableNrptDnsGuard() {
  const script = `
Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
  Where-Object { $_.Comment -eq $env:AVPN_NRPT } |
  Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
Add-DnsClientNrptRule -Namespace '.' -NameServers '1.1.1.1' -Comment $env:AVPN_NRPT -ErrorAction SilentlyContinue | Out-Null
`;
  await runPs(script, { AVPN_NRPT: NRPT_COMMENT }, 8000).catch(() => {});
}

async function clearNrptDnsGuard() {
  const script = `
Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
  Where-Object { $_.Comment -eq $env:AVPN_NRPT } |
  Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
`;
  await runPs(script, { AVPN_NRPT: NRPT_COMMENT }, 6000).catch(() => {});
}

// ===== WINDOWS FIREWALL KILL SWITCH & ALLOW LAN =====
function ipv4ToInt(ip) {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

function intToIpv4(n) {
  const u = n >>> 0;
  return `${(u >>> 24) & 255}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}`;
}

/**
 * Computes non-overlapping public IPv4 ranges to BLOCK in Windows Firewall,
 * cleanly excluding loopback, RFC1918 LAN, link-local, WinTUN subnet (198.18.0.0/15),
 * multicast/reserved, and any optional VPN server IPs (for zero-leak reconnect!).
 * Because Windows Firewall explicit Block always overrides Allow, excluding local + server IPs
 * from the Block rule itself is the only reliable netsh approach that doesn't break 127.0.0.1 or xray!
 */
function computeBlockedPublicRanges(excludeIps = []) {
  const excluded = [
    [ipv4ToInt('0.0.0.0'), ipv4ToInt('0.255.255.255')],
    [ipv4ToInt('10.0.0.0'), ipv4ToInt('10.255.255.255')],
    [ipv4ToInt('100.64.0.0'), ipv4ToInt('100.127.255.255')],
    [ipv4ToInt('127.0.0.0'), ipv4ToInt('127.255.255.255')],
    [ipv4ToInt('169.254.0.0'), ipv4ToInt('169.254.255.255')],
    [ipv4ToInt('172.16.0.0'), ipv4ToInt('172.31.255.255')],
    [ipv4ToInt('192.168.0.0'), ipv4ToInt('192.168.255.255')],
    [ipv4ToInt('198.18.0.0'), ipv4ToInt('198.19.255.255')],
    [ipv4ToInt('224.0.0.0'), ipv4ToInt('255.255.255.255')],
  ];
  for (const ip of Array.isArray(excludeIps) ? excludeIps : []) {
    const v = ipv4ToInt(ip);
    if (v !== null) excluded.push([v, v]);
  }
  excluded.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const [s, e] of excluded) {
    if (!merged.length || s > merged[merged.length - 1][1] + 1) merged.push([s, e]);
    else if (e > merged[merged.length - 1][1]) merged[merged.length - 1][1] = e;
  }
  const blocked = [];
  let cursor = 0;
  for (const [s, e] of merged) {
    if (cursor < s) blocked.push(`${intToIpv4(cursor)}-${intToIpv4(s - 1)}`);
    if (e === 0xffffffff) { cursor = 0x100000000; break; }
    cursor = e + 1;
  }
  if (cursor <= 0xffffffff) blocked.push(`${intToIpv4(cursor)}-${intToIpv4(0xffffffff)}`);
  return blocked;
}

async function enableKillSwitch(excludeIps = []) {
  await disableKillSwitch();
  const publicIpv4Ranges = computeBlockedPublicRanges(excludeIps);
  const remoteIpSpec = [...publicIpv4Ranges, '2000::/3'].join(',');
  await runCmd(BIN_NETSH, [
    'advfirewall', 'firewall', 'add', 'rule',
    `name=${KS_RULE_BLOCK_ALL}`, 'dir=out', 'action=block',
    `remoteip=${remoteIpSpec}`, 'enable=yes',
  ]);
}

async function disableKillSwitch() {
  for (const name of [KS_RULE_BLOCK_ALL, KS_RULE_ALLOW_XRAY, KS_RULE_ALLOW_LOOP, KS_RULE_ALLOW_LAN]) {
    await runCmd(BIN_NETSH, ['advfirewall', 'firewall', 'delete', 'rule', `name=${name}`], 4000).catch(() => {});
  }
}

function disableKillSwitchSync() {
  for (const name of [KS_RULE_BLOCK_ALL, KS_RULE_ALLOW_XRAY, KS_RULE_ALLOW_LOOP, KS_RULE_ALLOW_LAN]) {
    try {
      execFileSync(BIN_NETSH, ['advfirewall', 'firewall', 'delete', 'rule', `name=${name}`], { windowsHide: true, timeout: 1500 });
    } catch (_) {}
  }
}

async function ensureLanFirewallRule(enable, ports = []) {
  await runCmd(BIN_NETSH, ['advfirewall', 'firewall', 'delete', 'rule', `name=${LAN_RULE_NAME}`], 4000).catch(() => {});
  if (enable && ports.length) {
    const portStr = ports.filter((p) => Number.isInteger(p) && p > 1023 && p < 65536).join(',');
    if (portStr) {
      await runCmd(BIN_NETSH, [
        'advfirewall', 'firewall', 'add', 'rule',
        `name=${LAN_RULE_NAME}`, 'dir=in', 'action=allow',
        'protocol=TCP', `localport=${portStr}`, 'profile=private', 'remoteip=localsubnet', 'enable=yes',
      ], 4000).catch(() => {});
    }
  }
}

// ===== TUN ROUTING HELPERS =====
async function getDefaultPhysicalRoute() {
  const script = `
$tunName = $env:AVPN_TUN_NAME
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
  Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne $tunName } |
  Sort-Object { $_.RouteMetric + $_.InterfaceMetric } |
  Select-Object -First 1
if (-not $r) { exit 1 }
$ip = (Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
$dns = @((Get-DnsClientServerAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
[PSCustomObject]@{
  ifIndex = $r.InterfaceIndex
  ifAlias = $r.InterfaceAlias
  nextHop = $r.NextHop
  localIp = $ip
  dnsServers = $dns
} | ConvertTo-Json -Compress
`;
  const raw = await runPs(script, { AVPN_TUN_NAME: TUN_IF_NAME });
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed.dnsServers)) {
    parsed.dnsServers = parsed.dnsServers ? [parsed.dnsServers] : [];
  }
  return parsed;
}

async function waitForTunInterface(timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  const script = `$a = Get-NetAdapter -Name $env:AVPN_TUN_NAME -ErrorAction SilentlyContinue; if ($a) { $a.ifIndex }`;
  while (Date.now() < deadline) {
    try {
      const out = await runPs(script, { AVPN_TUN_NAME: TUN_IF_NAME }, 4000);
      const idx = Number(out.trim());
      if (idx > 0) return idx;
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error('Адаптер WinTUN не появился за 10 секунд. Убедитесь, что приложение запущено от администратора.');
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

async function configureTunRoutes(physRoute, bypassIps) {
  const tunIdx = await waitForTunInterface(10000);
  const addedRoutes = [];

  try {
    // 1. Add /32 bypass routes ONLY for real VPN node endpoints (belt-and-suspenders alongside sockopt.interface)
    for (const ip of bypassIps) {
      if (!net.isIPv4(ip) || ip.startsWith('127.') || ip.startsWith('198.19.')) continue;
      try {
        await runCmd(BIN_ROUTE, ['ADD', ip, 'MASK', '255.255.255.255', physRoute.nextHop, 'METRIC', '5', 'IF', String(physRoute.ifIndex)]);
        addedRoutes.push(ip);
      } catch (_) {
        try {
          await runCmd(BIN_ROUTE, ['CHANGE', ip, 'MASK', '255.255.255.255', physRoute.nextHop, 'METRIC', '5', 'IF', String(physRoute.ifIndex)]);
          addedRoutes.push(ip);
        } catch (__) {}
      }
    }

    // 2. Assign RFC 2544 static IP, gateway, DNS & InterfaceMetric=1 to WinTUN
    await runCmd(BIN_NETSH, ['interface', 'ip', 'set', 'address', `name=${TUN_IF_NAME}`, 'static', TUN_IP, TUN_MASK, TUN_GW, '1']);
    await runCmd(BIN_NETSH, ['interface', 'ip', 'set', 'dns', `name=${TUN_IF_NAME}`, 'static', '1.1.1.1', 'primary', 'validate=no']);
    await runCmd(BIN_NETSH, ['interface', 'ip', 'add', 'dns', `name=${TUN_IF_NAME}`, '1.0.0.1', 'index=2', 'validate=no']);
    await runCmd(BIN_NETSH, ['interface', 'ipv4', 'set', 'subinterface', String(tunIdx), 'mtu=1420', 'store=active']);

    await runPs(
      'Set-NetIPInterface -InterfaceIndex ([int]$env:AVPN_TUN_IDX) -AddressFamily IPv4 -InterfaceMetric 1 -ErrorAction SilentlyContinue',
      { AVPN_TUN_IDX: String(tunIdx) }
    ).catch(() => {});

    // 3. Add dual /1 IPv4 split routes
    await runCmd(BIN_ROUTE, ['ADD', '0.0.0.0', 'MASK', '128.0.0.0', TUN_GW, 'METRIC', '3', 'IF', String(tunIdx)]).catch(() =>
      runCmd(BIN_ROUTE, ['CHANGE', '0.0.0.0', 'MASK', '128.0.0.0', TUN_GW, 'METRIC', '3', 'IF', String(tunIdx)])
    );
    await runCmd(BIN_ROUTE, ['ADD', '128.0.0.0', 'MASK', '128.0.0.0', TUN_GW, 'METRIC', '3', 'IF', String(tunIdx)]).catch(() =>
      runCmd(BIN_ROUTE, ['CHANGE', '128.0.0.0', 'MASK', '128.0.0.0', TUN_GW, 'METRIC', '3', 'IF', String(tunIdx)])
    );

    // 4. Enable Windows NRPT rule -> completely blocks Windows SMHNR parallel Wi-Fi DNS leaks!
    await enableNrptDnsGuard();

    // 5. Capture IPv6 via netsh (blocks IPv6 leaks on dual-stack ISPs)
    try {
      await runCmd(BIN_NETSH, ['interface', 'ipv6', 'set', 'address', `interface=${tunIdx}`, `address=${TUN_IPV6}/126`, 'store=active']);
      await runCmd(BIN_NETSH, ['interface', 'ipv6', 'set', 'dnsservers', `name=${TUN_IF_NAME}`, 'static', '2606:4700:4700::1111', 'primary', 'validate=no']).catch(() => {});
      await runPs(
        'Set-NetIPInterface -InterfaceIndex ([int]$env:AVPN_TUN_IDX) -AddressFamily IPv6 -InterfaceMetric 1 -ErrorAction SilentlyContinue',
        { AVPN_TUN_IDX: String(tunIdx) }
      ).catch(() => {});
      await runCmd(BIN_NETSH, ['interface', 'ipv6', 'add', 'route', '::/1', `interface=${tunIdx}`, `nexthop=${TUN_IPV6_GW}`, 'metric=3', 'store=active']).catch(() => {});
      await runCmd(BIN_NETSH, ['interface', 'ipv6', 'add', 'route', '8000::/1', `interface=${tunIdx}`, `nexthop=${TUN_IPV6_GW}`, 'metric=3', 'store=active']).catch(() => {});
    } catch (_) {}

    return { tunIdx, addedRoutes };
  } catch (err) {
    await cleanupTunRoutes(addedRoutes);
    throw err;
  }
}

async function cleanupTunRoutes(addedHostIps = []) {
  await clearNrptDnsGuard();
  for (const args of [
    ['DELETE', '0.0.0.0', 'MASK', '128.0.0.0'],
    ['DELETE', '128.0.0.0', 'MASK', '128.0.0.0'],
  ]) {
    try { await runCmd(BIN_ROUTE, args, 4000); } catch (_) {}
  }
  for (const prefix of ['::/1', '8000::/1']) {
    try { await runCmd(BIN_NETSH, ['interface', 'ipv6', 'delete', 'route', prefix, `interface=${TUN_IF_NAME}`], 3000); } catch (_) {}
  }
  for (const ip of addedHostIps || []) {
    if (net.isIPv4(ip)) {
      try { await runCmd(BIN_ROUTE, ['DELETE', ip, 'MASK', '255.255.255.255'], 4000); } catch (_) {}
    }
  }
}

function cleanupTunRoutesSync(addedHostIps = []) {
  try {
    execFileSync(BIN_POWERSHELL, [
      '-NoProfile', '-NonInteractive', '-Command',
      `Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '${NRPT_COMMENT}' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue`,
    ], { windowsHide: true, timeout: 1500 });
  } catch (_) {}
  for (const args of [
    ['DELETE', '0.0.0.0', 'MASK', '128.0.0.0'],
    ['DELETE', '128.0.0.0', 'MASK', '128.0.0.0'],
  ]) {
    try { execFileSync(BIN_ROUTE, args, { windowsHide: true, timeout: 1500 }); } catch (_) {}
  }
  for (const prefix of ['::/1', '8000::/1']) {
    try { execFileSync(BIN_NETSH, ['interface', 'ipv6', 'delete', 'route', prefix, `interface=${TUN_IF_NAME}`], { windowsHide: true, timeout: 1500 }); } catch (_) {}
  }
  for (const ip of addedHostIps || []) {
    if (net.isIPv4(ip)) {
      try { execFileSync(BIN_ROUTE, ['DELETE', ip, 'MASK', '255.255.255.255'], { windowsHide: true, timeout: 1500 }); } catch (_) {}
    }
  }
}

async function runDiagnostics() {
  const admin = await isAdmin();
  let phys = null;
  try { phys = await getDefaultPhysicalRoute(); } catch (_) {}
  const proxy = await readCurrentSystemProxy();
  return {
    isAdmin: admin,
    lanIp: getLanIpv4(),
    physicalInterface: phys ? `${phys.ifAlias} (${phys.localIp} → ${phys.nextHop})` : 'не найден',
    systemProxy: proxy.enable ? `on (${proxy.server})` : 'off',
  };
}

module.exports = {
  TUN_IF_NAME,
  isAdmin,
  isSafePathForElevation,
  getMachineGuid,
  getLanIpv4,
  relaunchAsAdmin,
  killProcessTree,
  killProcessTreeSync,
  killOrphanedBinaries,
  readCurrentSystemProxy,
  setSystemProxy,
  clearSystemProxy,
  clearSystemProxySync,
  clearNrptDnsGuard,
  computeBlockedPublicRanges,
  enableKillSwitch,
  disableKillSwitch,
  disableKillSwitchSync,
  ensureLanFirewallRule,
  getDefaultPhysicalRoute,
  resolveHostsToIps,
  configureTunRoutes,
  cleanupTunRoutes,
  cleanupTunRoutesSync,
  runDiagnostics,
};
