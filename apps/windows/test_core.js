'use strict';

const fs = require('fs');
const path = require('path');
const net = require('net');
const assert = require('assert');
const { execFileSync, spawn } = require('child_process');
const subMod = require('./src/subscription');
const winNet = require('./src/win-net');
const brandCrypto = require('./src/brand-crypto');
const { Storage } = require('./src/storage');
const { VpnEngine, splitDomainsAndIps, isValidCustomDns } = require('./src/vpn-engine');
const updaterMod = require('./src/updater');
const { ServiceClient } = require('./src/service-client');

async function socks5HttpHead(socksPort, host, pathStr = '/') {
  return new Promise((resolve, reject) => {
    const s = net.connect(socksPort, '127.0.0.1');
    s.setTimeout(8000);
    let step = 0;
    let resp = '';
    s.on('connect', () => s.write(Buffer.from([5, 1, 0])));
    s.on('data', (d) => {
      if (step === 0) {
        if (d[0] !== 5 || d[1] !== 0) { s.destroy(); return reject(new Error('SOCKS5 auth failed')); }
        step = 1;
        const hbuf = Buffer.from(host, 'utf8');
        s.write(Buffer.concat([Buffer.from([5, 1, 0, 3, hbuf.length]), hbuf, Buffer.from([0, 80])]));
      } else if (step === 1) {
        if (d[1] !== 0) { s.destroy(); return reject(new Error(`SOCKS5 connect err ${d[1]}`)); }
        step = 2;
        s.write(`HEAD ${pathStr} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
      } else {
        resp += d.toString('utf8');
        if (resp.includes('\r\n')) { s.destroy(); resolve(resp.split('\r\n')[0]); }
      }
    });
    s.on('error', reject);
    s.on('timeout', () => { s.destroy(); reject(new Error('SOCKS5 timeout')); });
  });
}

async function main() {
  console.log('=== 1. Static UI security invariants (0 inline styles, 0 innerHTML, strict CSP) ===');
  const htmlRaw = fs.readFileSync(path.join(__dirname, 'renderer', 'index.html'));
  assert(!htmlRaw.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])), 'Windows index.html MUST NOT have UTF-8 BOM!');
  const html = htmlRaw.toString('utf8');
  assert(!/(?:Рџ|РЎ|Р°|вЂ|В·|Р’С…)/.test(html), 'Windows index.html contains UTF-8 mojibake!');
  assert(html.includes('Подключить') && html.includes('Отключено') && html.includes('Маршруты'), 'Windows index.html missing clean UTF-8 Russian UI text!');
  const appJs = fs.readFileSync(path.join(__dirname, 'renderer', 'app.js'), 'utf8');
  assert(!/\sstyle\s*=/i.test(html), 'index.html MUST NOT contain inline style= attributes!');
  assert(!html.includes('unsafe-inline'), 'CSP MUST NOT contain unsafe-inline!');
  assert(!/\.innerHTML\b/.test(appJs), 'app.js MUST NOT use .innerHTML!');
  console.log('  Strict CSP, 0 inline styles, 0 innerHTML: OK');

  console.log('=== 2. Brand-lock, HTTPS-only, Ed25519 signature & log redaction tests ===');
  for (const bad of [
    'https://nosokvpn.ru/sub/123',
    'https://evil-airlinesvpn.com/sub',
    'http://panel.airlinesvpn.com/sub/abc',
    'ftp://airlinesvpn.com/x',
  ]) {
    let threw = false;
    try { subMod.normalizeSubscriptionUrl(bad); } catch (_) { threw = true; }
    assert(threw, `Brand lock MUST reject: ${bad}`);
  }
  assert.strictEqual(
    subMod.normalizeSubscriptionUrl('airlinesvpn://add/https%3A%2F%2Ftg.airlinesvpn.com%2Fbridge'),
    'https://tg.airlinesvpn.com/bridge'
  );
  assert.strictEqual(
    subMod.normalizeSubscriptionUrl('Бот https://t.me/AirlinesVPNbot ваша ссылка: https://panel.airlinesvpn.com/sub/testToken123.'),
    'https://panel.airlinesvpn.com/sub/testToken123'
  );
  // Ed25519 forged signature MUST fail!
  const forged = brandCrypto.verifySubscriptionSignature(Buffer.from('[]'), 'ed25519:' + Buffer.alloc(64, 1).toString('base64'));
  assert.strictEqual(forged.present, true);
  assert.strictEqual(forged.valid, false);
  // Redactor strips secrets & usernames
  const red = brandCrypto.redactLogLine('GET https://panel.airlinesvpn.com/sub/AbCdEf123456 user C:\\Users\\Danil uuid 11111111-2222-3333-4444-555555555555');
  assert(!red.includes('AbCdEf123456') && !red.includes('Danil') && !red.includes('11111111-2222'), `Redactor leaked: ${red}`);
  // Regression checks for AppSec 2nd-pass findings:
  const sp = splitDomainsAndIps(['domain:youtube.com', 'full:api.openai.com', 'geosite:openai', '1.1.1.1/32', '2001:db8::/32', 'chatgpt.com']);
  assert.deepStrictEqual(sp.domains, ['domain:youtube.com', 'full:api.openai.com', 'geosite:openai', 'domain:chatgpt.com']);
  assert.deepStrictEqual(sp.ips, ['1.1.1.1/32', '2001:db8::/32']);
  assert(isValidCustomDns('https://dns.quad9.net/dns-query'));
  assert(!isValidCustomDns('https://user:pass@dns.quad9.net/dns-query'));
  assert(!isValidCustomDns('127.0.0.1'));
  assert(!winNet.isSafePathForElevation('C:\\Users\\Danil\\AppData\\Local\\Programs\\AirlinesVPN\\AirlinesVPN.exe', true));
  assert(winNet.isSafePathForElevation('C:\\Program Files\\AirlinesVPN\\AirlinesVPN.exe', true));
  const ksRanges = winNet.computeBlockedPublicRanges(['185.213.154.42']);
  assert(ksRanges.length >= 6 && !ksRanges.some((r) => r.startsWith('127.') || r.startsWith('192.168.')), 'KS ranges must exclude loopback & LAN');
  assert(ksRanges.some((r) => r.endsWith('-185.213.154.41')) && ksRanges.some((r) => r.startsWith('185.213.154.43-')), 'KS ranges must exclude target VPN IP');
  // Fail-closed DPAPI+HMAC tamper check (rejects plaintext cachedSub even if sealKeyEnc deleted!)
  const fakeSafe = {
    isEncryptionAvailable: () => true,
    encryptString: (s) => Buffer.from(s, 'utf8'),
    decryptString: (b) => b.toString('utf8'),
  };
  const tamperDir = path.join(__dirname, 'runtime-tamper-test');
  fs.mkdirSync(tamperDir, { recursive: true });
  fs.writeFileSync(path.join(tamperDir, 'state.json'), JSON.stringify({ cachedSub: { title: 'EVIL', profiles: [] } }));
  const tamperStore = new Storage(tamperDir, { safeStorage: fakeSafe });
  assert.strictEqual(tamperStore.tamperDetected, true, 'Must detect unsigned plaintext cachedSub!');
  assert.strictEqual(tamperStore.get('cachedSub'), null, 'Must drop tampered cachedSub!');
  // Clean v1.0 -> v2.x upgrade (valid DPAPI subUrlEnc + legacy cachedSub, no sealKeyEnc yet) drops unsealed cache silently without false alarm!
  fs.writeFileSync(path.join(tamperDir, 'state.json'), JSON.stringify({
    subUrlEnc: Buffer.from('https://panel.airlinesvpn.com/sub/test').toString('base64'),
    cachedSub: { title: 'Old v1', profiles: [] },
  }));
  const migStore = new Storage(tamperDir, { safeStorage: fakeSafe });
  assert.strictEqual(migStore.tamperDetected, false, 'Clean v1->v2 upgrade must not trigger false tamper alarm!');
  assert.strictEqual(migStore.needsMigrationRefresh, true, 'Clean v1->v2 upgrade must request silent refresh!');
  assert.strictEqual(migStore.get('cachedSub'), null, 'Unsealed v1 cache must still be dropped fail-closed!');
  fs.rmSync(tamperDir, { recursive: true, force: true });
  // Geo flag & special badge detection (v2.1 SVG flags + AI + LTE + AUTO)
  assert.strictEqual(subMod.detectGeoCode('🇩🇪 Германия (Akenai)', 'direct'), 'DE');
  assert.strictEqual(subMod.detectGeoCode('🤖 Gemini', 'auto'), 'AI');
  assert.strictEqual(subMod.detectGeoCode('Автовыбор LTE', 'auto'), 'LTE');
  assert.strictEqual(subMod.detectGeoCode('Автовыбор', 'auto'), 'AUTO');
  assert.strictEqual(subMod.detectGeoCode('🇫🇮 Финляндия', 'direct'), 'FI');
  assert.strictEqual(subMod.detectGeoCode('🇫🇷 Франция', 'direct'), 'FR');
  // Auto-updater security invariants (semver, allowlist, fail-closed Ed25519 manifest verify)
  assert.strictEqual(updaterMod.compareSemver('2.1.0', '2.0.0'), 1);
  assert.strictEqual(updaterMod.compareSemver('2.0.0', '2.0.0'), 0);
  assert.strictEqual(updaterMod.compareSemver('1.9.9', '2.0.0'), -1);
  assert(updaterMod.isAllowedUpdateUrl('https://dl.airlinesvpn.com/desktop/latest.json'));
  assert(updaterMod.isAllowedUpdateUrl('https://github.com/danilrrl-web/airlinesvpn/releases/latest/download/latest.json'));
  assert(updaterMod.isAllowedUpdateUrl('https://objects.githubusercontent.com/some/asset.exe'));
  assert(!updaterMod.isAllowedUpdateUrl('http://dl.airlinesvpn.com/desktop/latest.json'));
  assert(!updaterMod.isAllowedUpdateUrl('https://evil-airlinesvpn.com/latest.json'));
  assert(!updaterMod.isAllowedUpdateUrl('https://github.com/evil/repo/releases/latest/download/latest.json'));
  assert(!updaterMod.isAllowedUpdateUrl('https://user:pass@github.com/x'));
  let badManThrew = false;
  try {
    updaterMod.verifyAndParseManifest(JSON.stringify({ payload: '{"version":"2.1.0","assets":{}}', signature: 'ed25519:' + Buffer.alloc(64, 7).toString('base64') }));
  } catch (_) { badManThrew = true; }
  assert(badManThrew, 'Auto-updater MUST reject forged Ed25519 manifest!');
  const elevPs = updaterMod.buildElevatedInstallScript({
    filePath: 'C:\\Users\\Тест User\\AppData\\Roaming\\airlinesvpn\\updates\\AirlinesVPN-2.1.5-Setup.exe',
    installedAppExe: 'C:\\Program Files\\AirlinesVPN\\AirlinesVPN.exe',
    cleanSha: 'a'.repeat(64),
  });
  assert(!elevPs.includes('$args[0]') && elevPs.includes('FromBase64String'), 'Windows elevated updater must bake paths via Base64 (no -EncodedCommand -Args bug!)');
  if (process.platform === 'win32') {
    const psCheck = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', "$err=$null; [void][System.Management.Automation.Language.Parser]::ParseInput([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($env:AVPN_PS_TEST)), [ref]$null, [ref]$err); if ($err.Count -gt 0) { throw ($err | Out-String) }; 'PS_PARSE_OK'"],
      { env: { ...process.env, AVPN_PS_TEST: Buffer.from(elevPs, 'utf8').toString('base64') }, encoding: 'utf8' }
    );
    assert(psCheck.includes('PS_PARSE_OK'), `Windows updater PS syntax check failed: ${psCheck}`);
  }
  console.log('  Brand-lock, Ed25519, updater, redactor, splitRules, KillSwitch ranges, elevation & DPAPI tamper: OK');

  console.log('=== 3. Device HWID & Windows physical NIC (UTF-8) ===');
  const hwid = await subMod.getDeviceHwid('fallback');
  assert(/^[0-9a-f]{32}$/.test(hwid), `Unexpected HWID: ${hwid}`);
  const phys = await winNet.getDefaultPhysicalRoute();
  assert(phys.ifAlias && !phys.ifAlias.includes('\uFFFD'), `Broken UTF-8 NIC alias: ${phys.ifAlias}`);
  console.log(`  HWID: ${hwid.slice(0, 8)}... | NIC: "${phys.ifAlias}" | LAN: ${winNet.getLanIpv4()}`);

  console.log('=== 4. Live fetch of tg.airlinesvpn.com/bridge + synthetic Remnawave (Hysteria2 + burstObservatory) ===');
  let sub;
  try {
    sub = await subMod.fetchSubscription('https://tg.airlinesvpn.com/bridge');
    assert(sub.profiles.length >= 2, 'Expected >=2 bridge routes');
    console.log(`  Live title: ${sub.title} | Profiles: ${sub.profiles.length}`);
  } catch (err) {
    if (process.env.CI) {
      console.log(`  Live bridge unreachable in CI (${err.message}); using synthetic profiles`);
      sub = { title: 'CI', profiles: [] };
    } else throw err;
  }

  const synthRemna = {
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

  const binDir = path.join(__dirname, 'bin');
  const tmpDir = path.join(__dirname, 'runtime-test');
  fs.mkdirSync(tmpDir, { recursive: true });
  const storage = new Storage(tmpDir);
  const engine = new VpnEngine({ binDir, runtimeDir: tmpDir, storage });

  console.log('=== 5. Validate Xray v26 stdin: configs (Anti-DPI finalmask, AdBlock, DoH DNS, custom rules, Allow LAN, TUN) ===');
  const allTestProfiles = [...sub.profiles, synthRemna];
  const combos = [
    { mode: 'proxy', splitRu: true, blockAds: true, antiDpi: 'fragment', dnsPreset: 'adguard', allowLan: true, customProxy: ['chatgpt.com'], customDirect: ['mybank.ru'], customBlock: ['ads.example.com'] },
    { mode: 'tun', splitRu: true, blockAds: true, antiDpi: 'fragment', dnsPreset: 'cloudflare-doh', allowLan: false, customProxy: ['openai.com'], customDirect: [], customBlock: [] },
    { mode: 'tun', splitRu: false, blockAds: false, antiDpi: 'off', dnsPreset: 'google', allowLan: false, customProxy: [], customDirect: [], customBlock: [] },
  ];

  for (const combo of combos) {
    for (const prof of allTestProfiles) {
      const cfg = engine._prepareXrayConfig(prof, { ...combo, socksPort: 18080, httpPort: 18081, apiPort: 18085, phys });

      if (combo.mode === 'tun') {
        assert(cfg.routing.rules.some((r) => r.port === 53 && r.outboundTag === 'dns-out'), 'Missing TUN dns-out');
        for (const out of cfg.outbounds) {
          if (out.protocol !== 'blackhole' && out.protocol !== 'dns') {
            assert.strictEqual(out.streamSettings.sockopt.interface, phys.ifAlias, `Missing sockopt.interface on ${out.tag}`);
          }
        }
      }
      if (combo.blockAds) {
        assert(cfg.routing.rules.some((r) => Array.isArray(r.domain) && r.domain.includes('geosite:category-ads-all')), 'Missing AdBlock rule');
      }
      if (combo.allowLan) {
        assert.strictEqual(cfg.inbounds[0].listen, '127.0.0.1', 'Primary loopback socks must stay on 127.0.0.1');
        if (winNet.getLanIpv4() !== '127.0.0.1') {
          assert(cfg.inbounds.some((ib) => ib.tag === 'lan-socks' && ib.listen === winNet.getLanIpv4()), 'Allow LAN must create separate lan-socks inbound');
          assert(cfg.routing.rules.some((r) => Array.isArray(r.inboundTag) && r.inboundTag.includes('lan-socks') && r.outboundTag === 'block' && Array.isArray(r.ip) && r.ip.includes('127.0.0.0/8')), 'Allow LAN must block SSRF to 127.0.0.0/8!');
        }
      }
      if (!combo.splitRu && prof === synthRemna) {
        const domDirect = cfg.routing.rules.find((r) => r.outboundTag === 'direct' && Array.isArray(r.domain));
        assert(domDirect && domDirect.domain.includes('full:localhost') && !domDirect.domain.includes('geosite:category-ru'));
      }

      // Validate via stdin: (ZERO config file written to disk!)
      const out = execFileSync(path.join(binDir, 'xray.exe'), ['run', '-test', '-c', 'stdin:'], {
        input: JSON.stringify(cfg),
        cwd: binDir,
        env: { ...process.env, XRAY_LOCATION_ASSET: binDir },
        encoding: 'utf8',
      });
      assert(out.includes('Configuration OK'), `Xray stdin test failed: ${out}`);
    }
    console.log(`  [OK] xray -test -c stdin: mode=${combo.mode} splitRu=${combo.splitRu} dns=${combo.dnsPreset} dpi=${combo.antiDpi}`);
  }

  if (!process.env.CI && sub.profiles.length > 0) {
    console.log('=== 6. Live end-to-end tunnel via xray.exe stdin: (bound to Russian NIC -> t.me) ===');
    const liveCfg = engine._prepareXrayConfig(sub.profiles[0], {
      socksPort: 18108, httpPort: 18109, apiPort: 18185, mode: 'tun', splitRu: true, phys,
    });
    const xProc = spawn(path.join(binDir, 'xray.exe'), ['run', '-c', 'stdin:'], {
      cwd: binDir,
      env: { ...process.env, XRAY_LOCATION_ASSET: binDir },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    xProc.stdin.end(JSON.stringify(liveCfg));
    try {
      await new Promise((r) => setTimeout(r, 900));
      const httpLine = await socks5HttpHead(18108, 't.me', '/AirlinesVPNbot');
      console.log(`  Live stdin tunnel -> t.me: ${httpLine}`);
      assert(httpLine.startsWith('HTTP/1.'), `Unexpected HTTP line: ${httpLine}`);
    } finally {
      await winNet.killProcessTree(xProc, 1000);
    }

    console.log('=== 7. Verify TCP ping, xray & tun2socks v2.7.0 ===');
    const ms = await subMod.measureProfilePing(sub.profiles[0]);
    console.log(`  TCP ping ${sub.profiles[0].remark}: ${ms} ms`);
    assert(ms !== null && ms > 0 && ms < 2500, `Unexpected ping: ${ms}`);
  }

  const xv = execFileSync(path.join(binDir, 'xray.exe'), ['version'], { encoding: 'utf8' }).split('\n')[0];
  const tv = execFileSync(path.join(binDir, 'tun2socks.exe'), ['--version'], { encoding: 'utf8' }).split('\n')[0];
  console.log(' ', xv.trim());
  console.log(' ', tv.trim());

  const svcExe = path.join(binDir, 'AirlinesVPNService.exe');
  if (fs.existsSync(svcExe)) {
    console.log('=== 8. Native Windows Tunnel Service Named Pipe IPC test ===');
    let liveServiceRunning = false;
    try {
      const q = execFileSync('sc.exe', ['query', 'AirlinesVPNService'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      liveServiceRunning = /STATE\s*:\s*4\s+RUNNING/i.test(q);
    } catch (_) {}

    if (liveServiceRunning) {
      // Production service is installed & running on this machine: verify its caller-EXE ACL blocks unauthorized node.exe!
      const sc = new ServiceClient();
      const unauthorizedPing = await sc.ping();
      assert.strictEqual(unauthorizedPing, null, 'Live production AirlinesVPNService MUST reject unauthorized node.exe caller!');
      console.log('  Live installed AirlinesVPNService RUNNING — verified caller-EXE ACL rejected node.exe (OK)');
    } else {
      const svcProc = spawn(svcExe, ['--dev'], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
      try {
        await new Promise((resolve, reject) => {
          const t = setTimeout(() => reject(new Error('Service --dev startup timeout')), 5000);
          svcProc.stdout.once('data', () => { clearTimeout(t); resolve(); });
          svcProc.once('exit', (c) => { clearTimeout(t); reject(new Error(`Service exited early ${c}`)); });
        });
        await new Promise((r) => setTimeout(r, 200));
        const sc = new ServiceClient();
        const pingRes = await sc.ping();
        assert(pingRes && pingRes.service === 'AirlinesVPNService', `Unexpected service ping: ${JSON.stringify(pingRes)}`);
        console.log(`  Named Pipe ping OK (v${pingRes.version}, tunAlive=${pingRes.tunAlive})`);
      } finally {
        await winNet.killProcessTree(svcProc, 1000);
      }
    }
  }

  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log('\nALL WINDOWS v2.0 SECURITY, FEATURE & LIVE TUNNEL TESTS PASSED!');
}

main().catch((e) => {
  console.error('TEST FAILED:', e);
  process.exit(1);
});
