'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('assert');
const { execFileSync } = require('child_process');
const subMod = require('./src/subscription');
const brandCrypto = require('./src/brand-crypto');
const { Storage } = require('./src/storage');
const { VpnEngine, splitDomainsAndIps, isValidCustomDns } = require('./src/vpn-engine');
const macNet = require('./src/mac-net');
const tunHelperMod = require('./src/tun-helper');
const updaterMod = require('./src/updater');

async function main() {
  console.log('=== 1. macOS Static UI security invariants (0 inline styles, 0 innerHTML, strict CSP) ===');
  const htmlRaw = fs.readFileSync(path.join(__dirname, 'renderer', 'index.html'));
  assert(!htmlRaw.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])), 'macOS index.html MUST NOT have UTF-8 BOM!');
  const html = htmlRaw.toString('utf8');
  assert(!/(?:Рџ|РЎ|Р°|вЂ|В·|Р’С…)/.test(html), 'macOS index.html contains UTF-8 mojibake!');
  assert(html.includes('Подключить') && html.includes('Отключено') && html.includes('Маршруты'), 'macOS index.html missing clean UTF-8 Russian UI text!');
  const appJs = fs.readFileSync(path.join(__dirname, 'renderer', 'app.js'), 'utf8');
  assert(!/\sstyle\s*=/i.test(html), 'macOS index.html MUST NOT contain inline style=!');
  assert(!html.includes('unsafe-inline'), 'macOS CSP MUST NOT contain unsafe-inline!');
  assert(!/\.innerHTML\b/.test(appJs), 'macOS app.js MUST NOT use .innerHTML!');
  console.log('  Strict CSP, 0 inline styles, 0 innerHTML: OK');

  console.log('=== 2. macOS Brand-lock, Ed25519 reject-forged & HWID headers ===');
  for (const bad of ['https://nosokvpn.ru/sub/123', 'https://evil-airlinesvpn.com/sub', 'http://panel.airlinesvpn.com/sub/abc']) {
    let threw = false;
    try { subMod.normalizeSubscriptionUrl(bad); } catch (_) { threw = true; }
    assert(threw, `Brand lock MUST reject: ${bad}`);
  }
  const forged = brandCrypto.verifySubscriptionSignature(Buffer.from('[]'), 'ed25519:' + Buffer.alloc(64, 2).toString('base64'));
  assert.strictEqual(forged.valid, false);
  const hwid = await subMod.getDeviceHwid('mac-fallback-seed');
  assert(/^[0-9a-f]{32}$/.test(hwid));
  assert.strictEqual(subMod.getDeviceHeaders(hwid)['x-device-os'], 'macOS');
  const sp = splitDomainsAndIps(['domain:youtube.com', 'full:api.openai.com', 'geosite:openai', '1.1.1.1/32', '2001:db8::/32']);
  assert.deepStrictEqual(sp.domains, ['domain:youtube.com', 'full:api.openai.com', 'geosite:openai']);
  assert.deepStrictEqual(sp.ips, ['1.1.1.1/32', '2001:db8::/32']);
  assert(isValidCustomDns('https://dns.quad9.net/dns-query') && !isValidCustomDns('127.0.0.1'));
  assert.strictEqual(updaterMod.compareSemver('2.1.0', '2.0.0'), 1);
  assert(updaterMod.isAllowedUpdateUrl('https://dl.airlinesvpn.com/desktop/latest.json'));
  assert(!updaterMod.isAllowedUpdateUrl('https://evil-airlinesvpn.com/latest.json'));
  assert.strictEqual(updaterMod.resolveCurrentAppBundle('/Applications/AirlinesVPN.app/Contents/MacOS/AirlinesVPN'), '/Applications/AirlinesVPN.app');
  assert.strictEqual(updaterMod.resolveInstallTargetApp('/Applications/AirlinesVPN.app/Contents/MacOS/AirlinesVPN'), '/Applications/AirlinesVPN.app');
  assert.strictEqual(updaterMod.resolveInstallTargetApp('/Volumes/AirlinesVPN 2.1.5/AirlinesVPN.app/Contents/MacOS/AirlinesVPN'), '/Applications/AirlinesVPN.app');
  assert.strictEqual(updaterMod.resolveInstallTargetApp('/private/var/folders/xx/yy/T/AppTranslocation/ABC/d/AirlinesVPN.app/Contents/MacOS/AirlinesVPN'), '/Applications/AirlinesVPN.app');
  const adminSh = updaterMod.buildAdminInstallShellScript();
  const osaSrc = updaterMod.buildAdminInstallAppleScript();
  const swapSh = updaterMod.buildSwapScript();
  const daemonSh = macNet.buildDaemonInstallShellScript();
  const daemonOsa = macNet.buildDaemonInstallAppleScript();
  const daemonPlist = macNet.buildDaemonPlistXml({ uid: 501, gid: 20 });
  assert(daemonPlist.includes('<string>501</string>') && daemonPlist.includes('<string>20</string>') && !daemonPlist.includes('>-1<'), 'macOS LaunchDaemon plist invalid uid/gid!');
  const parsedDaemonArgs = tunHelperMod.parseArgs(['AirlinesVPN', 'tun-helper.js', '--daemon', '--uid', '501', '--gid', '20']);
  assert.strictEqual(parsedDaemonArgs.daemon, '1');
  assert.strictEqual(parsedDaemonArgs.uid, '501', 'tun-helper parseArgs MUST NOT swallow --uid after boolean --daemon flag!');
  assert.strictEqual(parsedDaemonArgs.gid, '20');
  assert(daemonSh.includes('launchctl bootout') && daemonSh.includes('launchctl bootstrap') && daemonSh.includes('pgrep -f'), 'macOS LaunchDaemon installer missing clean wait/bootstrap!');
  assert(adminSh.includes('shasum -a 256 -c -') && adminSh.includes('ditto -xk') && adminSh.includes('Print :CFBundleIdentifier'), 'macOS admin swap script missing verification steps!');
  assert(!osaSrc.includes('awk') && !osaSrc.includes('\\\\'), 'macOS AppleScript must not contain fragile awk/backslash escaping!');
  assert(swapSh.includes('base64 -D') && swapSh.includes('osascript -'), 'macOS swap script must pipe Base64 AppleScript safely!');
  if (process.platform === 'darwin') {
    const osaTmp = path.join(__dirname, 'runtime-osa-check.scpt');
    const osaTmp2 = path.join(__dirname, 'runtime-daemon-osa-check.scpt');
    try {
      execFileSync('/usr/bin/osacompile', ['-o', osaTmp], { input: osaSrc, encoding: 'utf8' });
      execFileSync('/usr/bin/osacompile', ['-o', osaTmp2], { input: daemonOsa, encoding: 'utf8' });
      execFileSync('/bin/sh', ['-n'], { input: adminSh, encoding: 'utf8' });
      execFileSync('/bin/sh', ['-n'], { input: swapSh, encoding: 'utf8' });
      execFileSync('/bin/sh', ['-n'], { input: daemonSh, encoding: 'utf8' });
    } finally {
      try { fs.rmSync(osaTmp, { force: true }); } catch (_) {}
      try { fs.rmSync(osaTmp2, { force: true }); } catch (_) {}
    }
    console.log('  macOS osacompile + sh -n syntax check (updater + LaunchDaemon): OK');
  }
  let badManThrew = false;
  try {
    updaterMod.verifyAndParseManifest(JSON.stringify({ payload: '{"version":"2.1.0","assets":{}}', signature: 'ed25519:' + Buffer.alloc(64, 7).toString('base64') }));
  } catch (_) { badManThrew = true; }
  assert(badManThrew, 'macOS updater MUST reject forged Ed25519 manifest!');
  console.log('  Brand-lock, Ed25519, updater, splitRules & macOS HWID: OK');

  console.log('=== 3. Validate macOS Xray v26 stdin: configs (en0 IP_BOUND_IF, Anti-DPI, AdBlock, DoH, Hysteria2) ===');
  const synthMac = {
    remark: '🚀 Автовыбор (Европа)',
    endpoints: [{ host: 'se.airlinesvpn.com', port: 443, proto: 'tcp' }, { host: '1.2.3.4', port: 8443, proto: 'udp' }],
    config: {
      remarks: '🚀 Автовыбор (Европа)',
      burstObservatory: { subjectSelector: ['proxy-'], pingConfig: { destination: 'https://cp.cloudflare.com' } },
      dns: { servers: [{ address: '77.88.8.8', domains: ['geosite:category-ru', 'domain:ru'] }, '1.1.1.1'], queryStrategy: 'UseIP' },
      outbounds: [
        { tag: 'proxy-se', protocol: 'vless', settings: { vnext: [{ address: 'se.airlinesvpn.com', port: 443, users: [{ id: '11111111-1111-1111-1111-111111111111', encryption: 'none' }] }] }, streamSettings: { network: 'tcp', security: 'tls' } },
        { tag: 'proxy-hy', protocol: 'hysteria', settings: { version: 2, address: '1.2.3.4', port: 8443 }, streamSettings: { network: 'hysteria', hysteriaSettings: { version: 2, auth: 'pw' } } },
        { tag: 'direct', protocol: 'freedom', settings: {} },
      ],
      routing: {
        domainStrategy: 'IPIfNonMatch',
        balancers: [{ tag: 'auto', selector: ['proxy-'], strategy: { type: 'leastPing' } }],
        rules: [
          { type: 'field', outboundTag: 'direct', domain: ['geosite:category-ru', 'full:localhost', 'domain:local', 'domain:lan'] },
          { type: 'field', outboundTag: 'direct', ip: ['geoip:ru', '10.0.0.0/8', '192.168.0.0/16'] },
          { type: 'field', network: 'tcp,udp', balancerTag: 'auto' },
        ],
      },
    },
  };

  const tmpDir = path.join(__dirname, 'runtime-test');
  fs.mkdirSync(tmpDir, { recursive: true });
  const storage = new Storage(tmpDir);
  const engine = new VpnEngine({
    binDir: path.join(__dirname, 'bin', 'arm64'),
    geoDir: path.join(__dirname, 'bin', 'geo'),
    runtimeDir: tmpDir,
    storage,
    helperScriptPath: path.join(__dirname, 'src', 'tun-helper.js'),
  });

  const fakeMacPhys = { ifName: 'en0', ifAlias: 'en0', nextHop: '192.168.1.1', localIp: '192.168.1.50', netService: 'Wi-Fi', dnsServers: ['1.1.1.1', '1.0.0.1'] };
  const xrayTestBin = process.platform === 'win32'
    ? path.resolve(__dirname, '..', 'windows', 'bin', 'xray.exe')
    : path.join(__dirname, 'bin', process.arch === 'arm64' ? 'arm64' : 'x64', 'xray');
  const geoAssetDir = process.platform === 'win32'
    ? path.resolve(__dirname, '..', 'windows', 'bin')
    : path.join(__dirname, 'bin', 'geo');

  for (const combo of [
    { mode: 'tun', splitRu: true, blockAds: true, antiDpi: 'fragment', dnsPreset: 'adguard', allowLan: true },
    { mode: 'tun', splitRu: false, blockAds: false, antiDpi: 'off', dnsPreset: 'cloudflare-doh', allowLan: false },
  ]) {
    const cfg = engine._prepareXrayConfig(synthMac, { ...combo, socksPort: 18208, httpPort: 18209, apiPort: 18285, phys: fakeMacPhys });
    const dnsDirect = cfg.routing.rules.find((r) => Array.isArray(r.inboundTag) && r.inboundTag.includes('dns-module'));
    assert(dnsDirect && !dnsDirect.ip.includes('1.1.1.1'), 'DNS leak: 1.1.1.1 in direct rule!');
    for (const out of cfg.outbounds) {
      if (out.protocol !== 'blackhole' && out.protocol !== 'dns') {
        assert.strictEqual(out.streamSettings.sockopt.interface, 'en0');
      }
    }
    if (fs.existsSync(xrayTestBin)) {
      const out = execFileSync(xrayTestBin, ['run', '-test', '-c', 'stdin:'], {
        input: JSON.stringify(cfg),
        cwd: geoAssetDir,
        env: { ...process.env, XRAY_LOCATION_ASSET: geoAssetDir },
        encoding: 'utf8',
      });
      assert(out.includes('Configuration OK'), `Xray stdin test failed: ${out}`);
    }
    console.log(`  [OK] macOS Xray stdin: mode=${combo.mode} splitRu=${combo.splitRu} dns=${combo.dnsPreset}`);
  }

  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log('\nALL MACOS v2.0 SECURITY & FEATURE TESTS PASSED!');
}

main().catch((e) => {
  console.error('TEST FAILED:', e);
  process.exit(1);
});
