'use strict';

const fs = require('fs');
const path = require('path');
const net = require('net');
const tls = require('tls');
const { spawn, execFile } = require('child_process');
const { EventEmitter } = require('events');
const macNet = require('./mac-net');
const brandCrypto = require('./brand-crypto');

const DEFAULT_SOCKS_PORT = 10808;
const DEFAULT_HTTP_PORT = 10809;

const RU_DOMAIN_PATTERNS = new Set([
  'geosite:category-ru', 'domain:ru', 'domain:su', 'domain:xn--p1ai',
  'domain:xn--80adxhks', 'domain:xn--d1acj3b', 'domain:xn--80asehdb',
  'domain:alfabank.st', 'domain:wbstatic.net', 'domain:qiwi.com',
  'domain:more.tv', 'domain:level.travel', 'domain:kaspersky.com',
]);

const DNS_PRESETS = {
  auto: { servers: ['1.1.1.1', '1.0.0.1'], hosts: {} },
  adguard: {
    servers: ['https://dns.adguard-dns.com/dns-query', '94.140.14.14'],
    hosts: { 'dns.adguard-dns.com': '94.140.14.14' },
  },
  'cloudflare-doh': { servers: ['https://1.1.1.1/dns-query', '1.0.0.1'], hosts: {} },
  google: { servers: ['https://dns.google/dns-query', '8.8.8.8'], hosts: { 'dns.google': '8.8.8.8' } },
  quad9: { servers: ['https://dns.quad9.net/dns-query', '9.9.9.9'], hosts: { 'dns.quad9.net': '9.9.9.9' } },
};

const TUNNEL_DNS_BLOCKLIST = new Set(['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '94.140.14.14', '94.140.15.15']);

function isRuDomainEntry(d) {
  const s = String(d || '').toLowerCase();
  return RU_DOMAIN_PATTERNS.has(s) || s.includes('category-ru');
}

function splitDomainsAndIps(entries) {
  const domains = [];
  const ips = [];
  for (const raw of Array.isArray(entries) ? entries : []) {
    const s = String(raw || '').trim().toLowerCase();
    if (!s || s.length > 180) continue;
    if (/^(domain:|full:|geosite:|regexp:)/.test(s)) {
      domains.push(s);
    } else if (/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(s)) {
      const [ipPart, maskPart] = s.split('/');
      const mask = maskPart === undefined ? 32 : Number(maskPart);
      if (net.isIPv4(ipPart) && Number.isInteger(mask) && mask >= 0 && mask <= 32) ips.push(s);
    } else if (s.includes(':')) {
      const [ipPart, maskPart] = s.split('/');
      const mask = maskPart === undefined ? 128 : Number(maskPart);
      if (net.isIPv6(ipPart) && Number.isInteger(mask) && mask >= 0 && mask <= 128) ips.push(s);
    } else {
      const clean = s.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^\*\./, '');
      if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(clean)) domains.push(`domain:${clean}`);
    }
  }
  return { domains: [...new Set(domains)], ips: [...new Set(ips)] };
}

function isValidCustomDns(raw) {
  const s = String(raw || '').trim();
  if (!s || s.length > 180) return false;
  if (net.isIPv4(s)) return !s.startsWith('127.') && !s.startsWith('0.') && !s.startsWith('169.254.');
  try {
    const u = new URL(s);
    if (u.protocol !== 'https:' || u.username || u.password) return false;
    const h = u.hostname.toLowerCase();
    return Boolean(h && h !== 'localhost' && h !== '::1' && !h.startsWith('127.') && !h.startsWith('0.'));
  } catch (_) {
    return false;
  }
}

function tryBindPort(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    srv.once('error', () => resolve(null));
    srv.listen(port, '127.0.0.1', () => {
      const assigned = srv.address().port;
      srv.close(() => resolve(assigned));
    });
  });
}

async function allocateFreePorts(preferredList) {
  const used = new Set();
  const out = [];
  for (const pref of preferredList) {
    let p = pref > 0 && !used.has(pref) ? await tryBindPort(pref) : null;
    while (!p || used.has(p)) p = await tryBindPort(0);
    used.add(p);
    out.push(p);
  }
  return out;
}

function waitPort(port, timeoutMs = 7000) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const probe = () => {
      const sock = new net.Socket();
      sock.setTimeout(350);
      sock.once('connect', () => { sock.destroy(); resolve(); });
      sock.once('error', () => {
        sock.destroy();
        if (Date.now() > deadline) return reject(new Error(`Ядро Xray не открыло локальный порт ${port}`));
        setTimeout(probe, 140);
      });
      sock.once('timeout', () => {
        sock.destroy();
        if (Date.now() > deadline) return reject(new Error(`Таймаут запуска ядра Xray на порту ${port}`));
        setTimeout(probe, 140);
      });
      sock.connect(port, '127.0.0.1');
    };
    probe();
  });
}

function socks5HttpsRequest(socksPort, host, pathStr = '/', method = 'HEAD', timeoutMs = 4500) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const sock = net.connect(socksPort, '127.0.0.1');
    let tlsSock = null;
    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { if (tlsSock) tlsSock.destroy(); } catch (_) {}
      try { sock.destroy(); } catch (_) {}
      if (err) reject(err);
      else resolve(val);
    };
    const timer = setTimeout(() => done(new Error('timeout')), timeoutMs);

    let step = 0;
    sock.on('connect', () => sock.write(Buffer.from([5, 1, 0])));
    sock.on('data', (d) => {
      if (step === 0) {
        if (d.length < 2 || d[0] !== 5 || d[1] !== 0) return done(new Error('socks_auth'));
        step = 1;
        const hb = Buffer.from(host, 'utf8');
        sock.write(Buffer.concat([Buffer.from([5, 1, 0, 3, hb.length]), hb, Buffer.from([1, 187])]));
      } else if (step === 1) {
        if (d.length < 2 || d[1] !== 0) return done(new Error(`socks_err_${d[1]}`));
        step = 2;
        sock.removeAllListeners('data');
        tlsSock = tls.connect({ socket: sock, servername: host, rejectUnauthorized: true, minVersion: 'TLSv1.2' }, () => {
          tlsSock.write(`${method} ${pathStr} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: AirlinesVPN/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
        });
        let resp = '';
        tlsSock.on('data', (chunk) => {
          resp += chunk.toString('utf8');
          if (method === 'HEAD' && resp.includes('\r\n')) {
            const m = resp.match(/^HTTP\/\d\.\d\s+(\d+)/);
            return done(null, { status: m ? Number(m[1]) : 0, ms: Math.max(1, Date.now() - t0), body: '' });
          }
          if (resp.length > 65536) {
            const m = resp.match(/^HTTP\/\d\.\d\s+(\d+)/);
            return done(null, { status: m ? Number(m[1]) : 0, ms: Math.max(1, Date.now() - t0), body: resp });
          }
        });
        tlsSock.on('end', () => {
          const m = resp.match(/^HTTP\/\d\.\d\s+(\d+)/);
          const sep = resp.indexOf('\r\n\r\n');
          done(null, { status: m ? Number(m[1]) : 0, ms: Math.max(1, Date.now() - t0), body: sep !== -1 ? resp.slice(sep + 4) : '' });
        });
        tlsSock.on('error', done);
      }
    });
    sock.on('error', done);
  });
}

class VpnEngine extends EventEmitter {
  constructor({ binDir, geoDir, runtimeDir, storage, helperScriptPath }) {
    super();
    this.binDir = binDir;
    this.geoDir = geoDir || binDir;
    this.runtimeDir = runtimeDir;
    this.storage = storage;
    this.helper = new macNet.TunHelperClient(helperScriptPath);

    this.state = 'disconnected';
    this.mode = storage.get('mode') || 'tun';
    this.activeRemark = '';
    this.activeProfile = null;
    this.connectedAt = 0;
    this.lastError = '';
    this.exitInfo = null;
    this.logs = [];

    this.xrayProc = null;
    this._urlTestProc = null;
    this._urlTestPromise = null;
    this.activeNetService = '';
    this.activePhys = null;
    this.ports = { socks: DEFAULT_SOCKS_PORT, http: DEFAULT_HTTP_PORT, api: 0 };

    this.statsTimer = null;
    this.netWatchTimer = null;
    this._statsInFlight = false;
    this._statsLastTs = 0;
    this.prevDown = 0;
    this.prevUp = 0;
    this.speed = { downMbps: 0, upMbps: 0, totalDown: 0, totalUp: 0 };

    this._connectSeq = 0;
  }

  _log(line) {
    const ts = new Date().toTimeString().slice(0, 8);
    const clean = brandCrypto.redactLogLine(String(line || '').trim());
    if (!clean) return;
    const entry = `[${ts}] ${clean}`;
    this.logs.push(entry);
    if (this.logs.length > 260) this.logs.shift();
    this.emit('log', entry);
  }

  _setState(next, extra = {}) {
    this.state = next;
    if (extra.error !== undefined) this.lastError = extra.error;
    this.emit('state', this.getStatus());
  }

  getStatus() {
    return {
      state: this.state,
      mode: this.mode,
      activeRemark: this.activeRemark,
      connectedAt: this.connectedAt,
      lastError: this.lastError,
      exitInfo: this.exitInfo,
      ports: { socks: this.ports.socks, http: this.ports.http },
      lanIp: macNet.getLanIpv4(),
      allowLan: Boolean(this.storage.get('allowLan')),
      killSwitchActive: Boolean(this.storage.get('dirtyKillSwitch')),
      speed: { ...this.speed },
    };
  }

  getLogs() { return this.logs.slice(-180); }
  clearLogs() { this.logs = []; }

  _prepareXrayConfig(profile, opts = {}) {
    const socksPort = opts.socksPort || DEFAULT_SOCKS_PORT;
    const httpPort = opts.httpPort || DEFAULT_HTTP_PORT;
    const apiPort = opts.apiPort || 10085;
    const mode = opts.mode || 'proxy';
    const phys = opts.phys || null;

    const splitRu = opts.splitRu !== undefined ? Boolean(opts.splitRu) : Boolean(this.storage.get('splitRu'));
    const blockAds = opts.blockAds !== undefined ? Boolean(opts.blockAds) : Boolean(this.storage.get('blockAds'));
    const antiDpiMode = opts.antiDpi || this.storage.get('antiDpi') || 'auto';
    const dnsPreset = opts.dnsPreset || this.storage.get('dnsPreset') || 'auto';
    const customDns = String(opts.customDns !== undefined ? opts.customDns : (this.storage.get('customDns') || '')).trim();
    const allowLan = opts.allowLan !== undefined ? Boolean(opts.allowLan) : Boolean(this.storage.get('allowLan'));
    const customProxy = splitDomainsAndIps(opts.customProxy || this.storage.get('customProxy'));
    const customDirect = splitDomainsAndIps(opts.customDirect || this.storage.get('customDirect'));
    const customBlock = splitDomainsAndIps(opts.customBlock || this.storage.get('customBlock'));
    const subAntiDpi = (this.storage.get('cachedSub') && this.storage.get('cachedSub').antiDpi) || {};

    const cfg = JSON.parse(JSON.stringify(profile.config));
    delete cfg.remarks;
    delete cfg.meta;

    cfg.log = { loglevel: 'warning' };
    cfg.stats = {};
    cfg.api = { tag: 'api', services: ['StatsService'] };
    cfg.policy = {
      levels: { '0': { statsUserUplink: true, statsUserDownlink: true } },
      system: {
        statsInboundUplink: true,
        statsInboundDownlink: true,
        statsOutboundUplink: true,
        statsOutboundDownlink: true,
      },
    };

    const lanBindIp = allowLan ? macNet.getLanIpv4() : '';
    const hasSeparateLan = Boolean(allowLan && lanBindIp && lanBindIp !== '127.0.0.1' && net.isIPv4(lanBindIp));

    cfg.inbounds = [
      {
        tag: 'socks',
        port: socksPort,
        listen: '127.0.0.1',
        protocol: 'socks',
        settings: { udp: true, auth: 'noauth' },
        sniffing: { enabled: true, routeOnly: false, destOverride: ['http', 'tls', 'quic'] },
      },
      {
        tag: 'http',
        port: httpPort,
        listen: '127.0.0.1',
        protocol: 'http',
        settings: { allowTransparent: false },
        sniffing: { enabled: true, routeOnly: false, destOverride: ['http', 'tls', 'quic'] },
      },
      {
        tag: 'api-in',
        port: apiPort,
        listen: '127.0.0.1',
        protocol: 'dokodemo-door',
        settings: { address: '127.0.0.1' },
      },
    ];
    if (hasSeparateLan) {
      cfg.inbounds.push(
        {
          tag: 'lan-socks',
          port: socksPort,
          listen: lanBindIp,
          protocol: 'socks',
          settings: { udp: true, auth: 'noauth' },
          sniffing: { enabled: true, routeOnly: false, destOverride: ['http', 'tls', 'quic'] },
        },
        {
          tag: 'lan-http',
          port: httpPort,
          listen: lanBindIp,
          protocol: 'http',
          settings: { allowTransparent: false },
          sniffing: { enabled: true, routeOnly: false, destOverride: ['http', 'tls', 'quic'] },
        }
      );
    }

    if (!Array.isArray(cfg.outbounds)) cfg.outbounds = [];
    if (!cfg.outbounds.some((o) => o && o.tag === 'direct')) cfg.outbounds.push({ tag: 'direct', protocol: 'freedom', settings: {} });
    if (!cfg.outbounds.some((o) => o && o.tag === 'block')) cfg.outbounds.push({ tag: 'block', protocol: 'blackhole', settings: {} });
    if (!cfg.outbounds.some((o) => o && o.tag === 'dns-out')) cfg.outbounds.push({ tag: 'dns-out', protocol: 'dns' });

    const firstProxyOut = cfg.outbounds.find((o) => o && !['freedom', 'blackhole', 'dns'].includes(o.protocol));
    const firstBalancer = cfg.routing && Array.isArray(cfg.routing.balancers) && cfg.routing.balancers[0];
    const primaryVpnTarget = firstBalancer
      ? { balancerTag: firstBalancer.tag }
      : { outboundTag: (firstProxyOut && firstProxyOut.tag) || 'proxy' };

    const wantFrag = antiDpiMode === 'fragment' || (antiDpiMode === 'auto' && Boolean(subAntiDpi.fragmentEnable));
    if (wantFrag) {
      const fragSettings = {
        packets: subAntiDpi.fragmentPackets || 'tlshello',
        length: subAntiDpi.fragmentLength || '50-100',
        interval: subAntiDpi.fragmentInterval || '5',
        maxSplit: subAntiDpi.fragmentMaxSplit || '100-200',
      };
      for (const out of cfg.outbounds) {
        if (!out || ['freedom', 'blackhole', 'dns', 'hysteria'].includes(out.protocol)) continue;
        const ss = out.streamSettings || {};
        const netType = ss.network || 'tcp';
        const sec = ss.security || '';
        if (netType === 'tcp' && (sec === 'tls' || sec === 'reality') && !ss.finalmask) {
          out.streamSettings = { ...ss, finalmask: { tcp: [{ type: 'fragment', settings: fragSettings }] } };
        }
      }
    }

    if (mode === 'tun' && phys && phys.ifName) {
      for (const out of cfg.outbounds) {
        if (!out || out.protocol === 'blackhole' || out.protocol === 'dns') continue;
        if (!out.streamSettings) out.streamSettings = {};
        if (!out.streamSettings.sockopt) out.streamSettings.sockopt = {};
        out.streamSettings.sockopt.interface = phys.ifName;
      }
    }

    if (!cfg.routing || !Array.isArray(cfg.routing.rules)) {
      cfg.routing = { domainStrategy: 'IPIfNonMatch', rules: [] };
    }

    const bootstrapDnsIp = (phys && phys.dnsServers && phys.dnsServers.find(
      (ip) => net.isIPv4(ip) && !ip.startsWith('127.') && !TUNNEL_DNS_BLOCKLIST.has(ip)
    )) || '77.88.8.8';

    const proxyHostDomains = [];
    for (const ep of profile.endpoints || []) {
      if (ep.host && !net.isIP(ep.host)) proxyHostDomains.push(`full:${ep.host}`);
    }
    proxyHostDomains.push('domain:airlinesvpn.com', 'domain:addbestair.com');

    let presetObj = DNS_PRESETS[dnsPreset] || DNS_PRESETS.auto;
    if (dnsPreset === 'custom' && isValidCustomDns(customDns)) {
      presetObj = { servers: [customDns, '1.1.1.1'], hosts: {} };
    }

    const dnsServers = [{ address: bootstrapDnsIp, domains: [...new Set(proxyHostDomains)], skipFallback: true }];
    const directDnsDomains = [];
    if (splitRu) {
      directDnsDomains.push(
        'geosite:category-ru', 'domain:ru', 'domain:su', 'domain:xn--p1ai',
        'domain:xn--80adxhks', 'domain:alfabank.st', 'domain:wbstatic.net',
        'domain:qiwi.com', 'domain:more.tv', 'domain:level.travel', 'domain:kaspersky.com'
      );
    }
    if (customDirect.domains.length) directDnsDomains.push(...customDirect.domains);
    if (directDnsDomains.length) {
      dnsServers.push({ address: '77.88.8.8', domains: [...new Set(directDnsDomains)], skipFallback: true });
    }
    dnsServers.push(...presetObj.servers);

    const existingHosts = (cfg.dns && cfg.dns.hosts && typeof cfg.dns.hosts === 'object') ? { ...cfg.dns.hosts } : {};
    cfg.dns = {
      tag: 'dns-module',
      queryStrategy: 'UseIPv4',
      hosts: { ...existingHosts, ...presetObj.hosts },
      servers: dnsServers,
    };

    if (!splitRu) {
      const cleanedRules = [];
      for (const r of cfg.routing.rules) {
        if (!r || r.outboundTag !== 'direct') { cleanedRules.push(r); continue; }
        const clone = { ...r };
        if (Array.isArray(clone.domain)) {
          clone.domain = clone.domain.filter((d) => !isRuDomainEntry(d));
          if (!clone.domain.length) delete clone.domain;
        }
        if (Array.isArray(clone.ip)) {
          clone.ip = clone.ip.filter((ip) => String(ip).toLowerCase() !== 'geoip:ru');
          if (!clone.ip.length) delete clone.ip;
        }
        if (clone.domain || clone.ip || clone.port || clone.inboundTag || clone.protocol || clone.network) cleanedRules.push(clone);
      }
      cfg.routing.rules = cleanedRules;
      cfg.routing.rules.unshift({
        type: 'field',
        outboundTag: 'direct',
        ip: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16'],
      });
    }

    const userTopRules = [];
    if (blockAds) userTopRules.push({ type: 'field', domain: ['geosite:category-ads-all'], outboundTag: 'block' });
    if (customBlock.domains.length) userTopRules.push({ type: 'field', domain: customBlock.domains, outboundTag: 'block' });
    if (customBlock.ips.length) userTopRules.push({ type: 'field', ip: customBlock.ips, outboundTag: 'block' });
    if (customDirect.domains.length) userTopRules.push({ type: 'field', domain: customDirect.domains, outboundTag: 'direct' });
    if (customDirect.ips.length) userTopRules.push({ type: 'field', ip: customDirect.ips, outboundTag: 'direct' });
    if (customProxy.domains.length) userTopRules.push({ type: 'field', domain: customProxy.domains, ...primaryVpnTarget });
    if (customProxy.ips.length) userTopRules.push({ type: 'field', ip: customProxy.ips, ...primaryVpnTarget });

    const directDnsIps = [bootstrapDnsIp];
    if (directDnsDomains.length && !directDnsIps.includes('77.88.8.8')) directDnsIps.push('77.88.8.8');

    const lanSsrfRules = hasSeparateLan
      ? [
          {
            type: 'field',
            inboundTag: ['lan-socks', 'lan-http'],
            ip: ['127.0.0.0/8', '::1/128', '169.254.0.0/16', 'fe80::/10', '0.0.0.0/8'],
            outboundTag: 'block',
          },
          {
            type: 'field',
            inboundTag: ['lan-socks', 'lan-http'],
            domain: ['localhost', 'full:localhost.localdomain'],
            outboundTag: 'block',
          },
        ]
      : [];

    const systemTopRules = [
      { type: 'field', inboundTag: ['api-in'], outboundTag: 'api' },
      ...lanSsrfRules,
      ...(mode === 'tun' ? [{ type: 'field', inboundTag: ['socks'], port: 53, outboundTag: 'dns-out' }] : []),
      { type: 'field', inboundTag: ['dns-module'], ip: directDnsIps, outboundTag: 'direct' },
      ...userTopRules,
    ];

    cfg.routing.rules = [...systemTopRules, ...cfg.routing.rules];
    return cfg;
  }

  _collectBypassHosts(profile) {
    const hosts = new Set();
    for (const ep of profile.endpoints || []) if (ep.host) hosts.add(ep.host);
    return [...hosts];
  }

  _spawnXrayWithStdin(cfg) {
    const xrayBin = path.join(this.binDir, 'xray');
    if (!fs.existsSync(xrayBin)) throw new Error('Не найден бинарник ядра xray');
    const env = { ...process.env, XRAY_LOCATION_ASSET: this.geoDir };
    const proc = spawn(xrayBin, ['run', '-c', 'stdin:'], {
      cwd: this.binDir,
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    proc.stdin.on('error', () => {});
    proc.stdin.end(JSON.stringify(cfg));
    return proc;
  }

  async urlTestProfiles(profiles) {
    if (this._urlTestPromise) return this._urlTestPromise;
    this._urlTestPromise = this._runUrlTestProfiles(profiles).finally(() => {
      this._urlTestPromise = null;
    });
    return this._urlTestPromise;
  }

  async _runUrlTestProfiles(profiles) {
    const testable = (profiles || []).filter((p) => p && !p.isStub && !p.isBalancer && Array.isArray(p.config && p.config.outbounds));
    if (!testable.length) return {};

    let phys = null;
    try { phys = await macNet.getDefaultPhysicalRoute(); } catch (_) {}

    const ports = await allocateFreePorts(testable.map(() => 0));
    const inbounds = [];
    const outbounds = [];
    const rules = [];
    const mapping = [];

    for (let i = 0; i < testable.length; i++) {
      const p = testable[i];
      const allOuts = p.config.outbounds || [];
      const byTag = new Map(allOuts.filter((o) => o && o.tag).map((o) => [o.tag, o]));
      const origOut = allOuts.find((o) => o && !['freedom', 'blackhole', 'dns'].includes(o.protocol));
      if (!origOut) continue;

      const chain = [];
      const visited = new Set();
      let cur = origOut;
      let brokenChain = false;
      while (cur) {
        const clone = JSON.parse(JSON.stringify(cur));
        clone.tag = chain.length === 0 ? `ut-out-${i}` : `ut-out-${i}-hop${chain.length}`;
        chain.push({ origTag: cur.tag, clone });
        const nextTag = cur.streamSettings && cur.streamSettings.sockopt && cur.streamSettings.sockopt.dialerProxy;
        if (nextTag) {
          if (visited.has(nextTag) || !byTag.has(nextTag)) { brokenChain = true; break; }
          visited.add(nextTag);
          cur = byTag.get(nextTag);
        } else {
          cur = null;
        }
      }
      if (brokenChain) continue;

      for (let h = 0; h < chain.length; h++) {
        const item = chain[h].clone;
        if (h + 1 < chain.length) {
          item.streamSettings.sockopt.dialerProxy = chain[h + 1].clone.tag;
        } else if (phys && phys.ifName) {
          if (!item.streamSettings) item.streamSettings = {};
          if (!item.streamSettings.sockopt) item.streamSettings.sockopt = {};
          item.streamSettings.sockopt.interface = phys.ifName;
        }
        outbounds.push(item);
      }

      const inTag = `ut-in-${i}`;
      inbounds.push({ tag: inTag, listen: '127.0.0.1', port: ports[i], protocol: 'socks', settings: { auth: 'noauth', udp: false } });
      rules.push({ type: 'field', inboundTag: [inTag], outboundTag: `ut-out-${i}` });
      mapping.push({ remark: p.remark, port: ports[i] });
    }

    if (!mapping.length) return {};
    const proc = this._spawnXrayWithStdin({ log: { loglevel: 'none' }, inbounds, outbounds, routing: { rules } });
    this._urlTestProc = proc;
    const results = Object.create(null);
    try {
      await waitPort(mapping[0].port, 4500);
      await new Promise((r) => setTimeout(r, 250));
      let idx = 0;
      async function worker() {
        while (idx < mapping.length) {
          const item = mapping[idx++];
          try {
            const r = await socks5HttpsRequest(item.port, 'cp.cloudflare.com', '/generate_204', 'HEAD', 4200);
            results[item.remark] = (r.status >= 200 && r.status < 400) ? r.ms : null;
          } catch (_) { results[item.remark] = null; }
        }
      }
      await Promise.all(Array.from({ length: Math.min(6, mapping.length) }, worker));

      // Compute honest real RTT for balancer profiles (Автовыбор / Автовыбор LTE / Gemini) from their measured member endpoints
      const hostBest = new Map();
      for (const p of testable) {
        const ms = results[p.remark];
        if (typeof ms !== 'number' || ms <= 0) continue;
        for (const ep of p.endpoints || []) {
          if (ep && ep.host) {
            const prev = hostBest.get(ep.host);
            if (!prev || ms < prev) hostBest.set(ep.host, ms);
          }
        }
      }
      for (const b of (profiles || []).filter((p) => p && !p.isStub && p.isBalancer)) {
        let best = Infinity;
        for (const ep of b.endpoints || []) {
          const m = ep && ep.host ? hostBest.get(ep.host) : null;
          if (typeof m === 'number' && m > 0 && m < best) best = m;
        }
        if (!Number.isFinite(best)) {
          const wantLte = b.geoCode === 'LTE' || /lte|мобильн|обход/i.test(b.remark || '');
          for (const p of testable) {
            const ms = results[p.remark];
            if (typeof ms !== 'number' || ms <= 0) continue;
            const isLte = p.category === 'lte' || p.geoCode === 'LTE';
            if ((wantLte && isLte) || (!wantLte && !isLte)) {
              if (ms < best) best = ms;
            }
          }
        }
        if (Number.isFinite(best)) results[b.remark] = best;
      }
    } catch (_) {
    } finally {
      if (this._urlTestProc === proc) this._urlTestProc = null;
      await macNet.killProcessTree(proc, 1200);
    }
    return results;
  }

  async fetchExitInfo() {
    if (this.state !== 'connected' || !this.ports.socks) return null;
    try {
      const r = await socks5HttpsRequest(this.ports.socks, 'api.ip.sb', '/geoip', 'GET', 5000);
      if (r.status === 200 && r.body) {
        const j = JSON.parse(r.body);
        if (j && j.ip) {
          this.exitInfo = {
            ip: String(j.ip),
            country: String(j.country || ''),
            countryCode: String(j.country_code || '').toUpperCase(),
            city: String(j.city || ''),
            isp: String(j.isp || j.organization || ''),
          };
          this.emit('state', this.getStatus());
          return this.exitInfo;
        }
      }
    } catch (_) {}
    return null;
  }

  async runFullDiagnostics() {
    const base = await macNet.runDiagnostics(this.helper);
    const checks = {
      ...base,
      vpnState: this.state,
      mode: this.mode,
      activeRemark: this.activeRemark,
      exitInfo: this.exitInfo,
      youtube: null,
      telegram: null,
      openai: null,
    };
    if (this.state === 'connected' && this.ports.socks) {
      const [exitRes, yt, tg, ai] = await Promise.all([
        this.fetchExitInfo().catch(() => null),
        socks5HttpsRequest(this.ports.socks, 'www.youtube.com', '/generate_204', 'HEAD', 4500).then((r) => ({ ok: r.status >= 200 && r.status < 400, ms: r.ms })).catch(() => ({ ok: false, ms: null })),
        socks5HttpsRequest(this.ports.socks, 't.me', '/AirlinesVPNbot', 'HEAD', 4500).then((r) => ({ ok: r.status >= 200 && r.status < 400, ms: r.ms })).catch(() => ({ ok: false, ms: null })),
        socks5HttpsRequest(this.ports.socks, 'chatgpt.com', '/', 'HEAD', 4500).then((r) => ({ ok: r.status >= 200 && r.status < 500, ms: r.ms })).catch(() => ({ ok: false, ms: null })),
      ]);
      checks.exitInfo = exitRes || this.exitInfo;
      checks.youtube = yt;
      checks.telegram = tg;
      checks.openai = ai;
    }
    return checks;
  }

  async connect(profile, opts = {}) {
    if (!profile || profile.isStub) {
      const msg = (profile && profile.remark)
        ? `Маршрут недоступен (${profile.remark}). Проверьте срок подписки или лимит устройств в @AirlinesVPNbot.`
        : 'Нет доступного маршрута для подключения.';
      this._setState('error', { error: msg });
      return this.getStatus();
    }

    const seq = ++this._connectSeq;
    const wasKillSwitch = Boolean(this.storage.get('dirtyKillSwitch'));
    await this.disconnect({ keepState: true, preserveKillSwitch: wasKillSwitch });
    if (seq !== this._connectSeq) return this.getStatus();

    const mode = opts.mode || this.storage.get('mode') || 'tun';
    const splitRu = opts.splitRu !== undefined ? Boolean(opts.splitRu) : Boolean(this.storage.get('splitRu'));
    const allowLan = opts.allowLan !== undefined ? Boolean(opts.allowLan) : Boolean(this.storage.get('allowLan'));

    this.mode = mode;
    this.activeRemark = profile.remark;
    this.activeProfile = profile;
    this.exitInfo = null;
    this.lastError = '';
    this.speed = { downMbps: 0, upMbps: 0, totalDown: 0, totalUp: 0 };
    this.prevDown = 0;
    this.prevUp = 0;

    this._setState('connecting', { error: '' });
    this._log(`Подключение: ${profile.remark} (${mode === 'tun' ? 'TUN utun' : 'Прокси macOS'}, РФ напрямую: ${splitRu ? 'да' : 'нет'})`);

    try {
      const phys = await macNet.getDefaultPhysicalRoute();
      this.activeNetService = phys.netService;
      this.activePhys = phys;
      this._log(`Сеть macOS: ${phys.netService || phys.ifName} (${phys.ifName}, ${phys.localIp} → ${phys.nextHop})`);

      if (seq !== this._connectSeq) return this.getStatus();

      let preResolvedBypassIps = null;
      if (mode === 'tun' && wasKillSwitch) {
        preResolvedBypassIps = await macNet.resolveHostsToIps(this._collectBypassHosts(profile));
        await this.helper.enableKillSwitch(phys.ifName, preResolvedBypassIps).catch(() => {});
      }

      const [socksPort, httpPort, apiPort] = await allocateFreePorts([DEFAULT_SOCKS_PORT, DEFAULT_HTTP_PORT, 0]);
      this.ports = { socks: socksPort, http: httpPort, api: apiPort };

      // Pipe Xray config via stdin: (ZERO keys written to disk!)
      const cfg = this._prepareXrayConfig(profile, { ...opts, socksPort, httpPort, apiPort, mode, phys, splitRu, allowLan });
      const xrayProc = this._spawnXrayWithStdin(cfg);
      this.xrayProc = xrayProc;

      let earlyExitReject = null;
      const earlyExitPromise = new Promise((_, rej) => { earlyExitReject = rej; });

      xrayProc.stdout.on('data', (d) => this._log('[xray] ' + d.toString('utf8')));
      xrayProc.stderr.on('data', (d) => this._log('[xray] ' + d.toString('utf8')));
      xrayProc.once('exit', (code) => {
        this._log(`xray завершился (код ${code})`);
        if (earlyExitReject) {
          earlyExitReject(new Error(`Ядро Xray завершилось при старте (код ${code}).`));
          earlyExitReject = null;
        }
        if (this.xrayProc === xrayProc && this.state === 'connected') {
          this._handleUnexpectedDrop(`Ядро Xray остановилось (код ${code}).`);
        }
      });

      await Promise.race([waitPort(socksPort, 7000), earlyExitPromise]);
      earlyExitReject = null;
      if (seq !== this._connectSeq) return this.getStatus();

      this._log(`Ядро Xray готово (SOCKS :${socksPort}, HTTP :${httpPort}${allowLan ? ', LAN ON' : ''})`);

      if (mode === 'tun') {
        const bypassIps = preResolvedBypassIps || await macNet.resolveHostsToIps(this._collectBypassHosts(profile));
        this._log(`Bypass /32 узлов: ${bypassIps.length} IP`);
        if (seq !== this._connectSeq) return this.getStatus();

        this.storage.set({ dirtyTun: true, activeNetService: phys.netService });
        const tunRes = await this.helper.startTun({
          socksPort,
          physIf: phys.ifName,
          physGw: phys.nextHop,
          netService: phys.netService,
          bypassIps,
          killSwitch: Boolean(this.storage.get('killSwitch')),
        });

        if (seq !== this._connectSeq) {
          await this.helper.stopTun();
          this.storage.set({ dirtyTun: false, addedHostRoutes: [] });
          return this.getStatus();
        }

        this.storage.set({ dirtyTun: true, addedHostRoutes: tunRes.addedRoutes || [], prevDns: tunRes.savedDns || null });
        this._log(`macOS TUN (${tunRes.utun}) поднят, маршруты IPv4/IPv6 активны`);
        this._startNetworkWatch();
      } else {
        if (!this.storage.get('dirtyProxy')) {
          const prev = await macNet.readCurrentSystemProxy(phys.netService);
          this.storage.set({ prevProxy: prev, dirtyProxy: true, activeNetService: phys.netService });
        }
        await macNet.setSystemProxy(phys.netService, httpPort, socksPort, splitRu, this.storage.get('customDirect'));
        this._log(`Системный прокси macOS (${phys.netService}) включён (127.0.0.1:${httpPort})`);
      }

      if (seq !== this._connectSeq) return this.getStatus();

      if (this.storage.get('dirtyKillSwitch')) {
        await this.helper.disableKillSwitch().catch(() => {});
        this.storage.set({ dirtyKillSwitch: false });
      }

      this.connectedAt = Date.now();
      this._startStatsPolling();
      this._setState('connected', { error: '' });
      this.fetchExitInfo().catch(() => {});
      return this.getStatus();
    } catch (err) {
      if (seq !== this._connectSeq) return this.getStatus();
      this._log(`Ошибка подключения: ${err.message}`);
      const keepKs = Boolean(this.storage.get('dirtyKillSwitch'));
      if (keepKs && this.activePhys) {
        await this.helper.enableKillSwitch(this.activePhys.ifName, []).catch(() => {});
      }
      await this.disconnect({ keepState: true, preserveKillSwitch: keepKs });
      this._setState(keepKs ? 'killswitch' : 'error', { error: err.message });
      return this.getStatus();
    }
  }

  async _handleUnexpectedDrop(reason) {
    const ksEnabled = Boolean(this.storage.get('killSwitch')) && this.mode === 'tun';
    if (ksEnabled && this.activePhys) {
      this._log(`KILL SWITCH (pf) АКТИВИРОВАН: ${reason}`);
      this.storage.set({ dirtyKillSwitch: true });
      await this.helper.enableKillSwitch(this.activePhys.ifName).catch(() => {});
      await this.disconnect({ keepState: true, preserveKillSwitch: true }).catch(() => {});
      this._setState('killswitch', { error: `Kill Switch заблокировал утечку трафика (${reason}). Переподключитесь или отключите защиту.` });
      this.emit('notify', { title: 'Kill Switch активирован', body: 'Туннель оборвался — интернет заблокирован до переподключения.' });
    } else {
      await this.disconnect({ keepState: true }).catch(() => {});
      this._setState('error', { error: `${reason} Попробуйте другой маршрут.` });
    }
  }

  _startNetworkWatch() {
    clearInterval(this.netWatchTimer);
    this.netWatchTimer = setInterval(async () => {
      if (this.state !== 'connected' || this.mode !== 'tun' || !this.activePhys || !this.activeProfile) return;
      try {
        const cur = await macNet.getDefaultPhysicalRoute();
        if (cur.ifName !== this.activePhys.ifName || cur.nextHop !== this.activePhys.nextHop || cur.localIp !== this.activePhys.localIp) {
          this._log(`Смена сети (${this.activePhys.ifName} → ${cur.ifName}) — автопереподключение TUN...`);
          this.emit('notify', { title: 'Смена сети', body: `Переподключаюсь через ${cur.netService || cur.ifName}...` });
          this.connect(this.activeProfile, { mode: 'tun' }).catch(() => {});
        }
      } catch (_) {}
    }, 7000);
  }

  _startStatsPolling() {
    clearInterval(this.statsTimer);
    this._statsInFlight = false;
    this._statsLastTs = Date.now();
    const xrayBin = path.join(this.binDir, 'xray');
    const apiPort = this.ports.api;

    this.statsTimer = setInterval(() => {
      if (this.state !== 'connected' || !this.xrayProc || this._statsInFlight) return;
      this._statsInFlight = true;
      execFile(
        xrayBin,
        ['api', 'statsquery', `--server=127.0.0.1:${apiPort}`, '-pattern', 'inbound>>>'],
        { timeout: 1500 },
        (err, stdout) => {
          this._statsInFlight = false;
          if (err || !stdout || this.state !== 'connected') return;
          try {
            const j = JSON.parse(stdout);
            let down = 0;
            let up = 0;
            for (const item of j.stat || []) {
              const name = String(item.name || '');
              if (
                !name.startsWith('inbound>>>socks>>>')
                && !name.startsWith('inbound>>>http>>>')
                && !name.startsWith('inbound>>>lan-socks>>>')
                && !name.startsWith('inbound>>>lan-http>>>')
              ) continue;
              const val = Number(item.value) || 0;
              if (name.endsWith('>>>downlink')) down += val;
              else if (name.endsWith('>>>uplink')) up += val;
            }
            const now = Date.now();
            const dtSec = Math.max(0.5, (now - this._statsLastTs) / 1000);
            this._statsLastTs = now;
            const dDown = Math.max(0, down - this.prevDown);
            const dUp = Math.max(0, up - this.prevUp);
            this.prevDown = down;
            this.prevUp = up;
            this.speed = {
              downMbps: Number(((dDown / dtSec) * 8 / 1e6).toFixed(2)),
              upMbps: Number(((dUp / dtSec) * 8 / 1e6).toFixed(2)),
              totalDown: down,
              totalUp: up,
            };
            this.emit('stats', this.speed);
          } catch (_) {}
        }
      );
    }, 2000);
  }

  async disconnect(opts = {}) {
    const keepState = Boolean(opts.keepState);
    const preserveKillSwitch = Boolean(opts.preserveKillSwitch);
    if (!keepState) this._connectSeq++;

    clearInterval(this.statsTimer);
    clearInterval(this.netWatchTimer);
    this.statsTimer = null;
    this.netWatchTimer = null;
    this._statsInFlight = false;

    const xrayP = this.xrayProc;
    const utP = this._urlTestProc;
    this.xrayProc = null;
    this._urlTestProc = null;

    // ALWAYS stop tun2socks/utun/DNS via helper (passing preserveKillSwitch so pf anchor stays armed if needed!)
    const [tunStopped] = await Promise.all([
      this.helper.stopTun({ preserveKillSwitch }),
      macNet.killProcessTree(xrayP, 1500),
      macNet.killProcessTree(utP, 1000),
    ]);

    if (!preserveKillSwitch && this.storage.get('dirtyKillSwitch')) {
      await this.helper.disableKillSwitch();
      this.storage.set({ dirtyKillSwitch: false });
    }

    const svc = this.activeNetService || this.storage.get('activeNetService');
    if (this.storage.get('dirtyProxy') || this.mode === 'proxy') {
      await macNet.clearSystemProxy(svc, this.storage.get('prevProxy'));
      this.storage.set({ dirtyProxy: false, prevProxy: null });
    }
    if (this.storage.get('dirtyTun') && tunStopped && !preserveKillSwitch) {
      this.storage.set({ dirtyTun: false, addedHostRoutes: [], prevDns: null });
    }

    this.connectedAt = 0;
    this.exitInfo = null;
    this.speed = { downMbps: 0, upMbps: 0, totalDown: 0, totalUp: 0 };

    if (!keepState && this.state !== 'disconnected') {
      this._setState('disconnected', { error: '' });
      this._log('Отключено, сетевые настройки macOS восстановлены');
    }
    return this.getStatus();
  }

  async shutdownHelper() {
    await this.helper.shutdown();
  }

  disconnectSyncForShutdown() {
    clearInterval(this.statsTimer);
    clearInterval(this.netWatchTimer);
    macNet.killProcessTreeSync(this.xrayProc);
    macNet.killProcessTreeSync(this._urlTestProc);
    this.xrayProc = null;
    this._urlTestProc = null;
    const svc = this.activeNetService || this.storage.get('activeNetService');
    if (this.storage.get('dirtyProxy') && svc) {
      macNet.clearSystemProxySync(svc);
      this.storage.set({ dirtyProxy: false, prevProxy: null });
    }
  }

  async recoverIfDirty() {
    try { fs.rmSync(path.join(this.runtimeDir, 'xray-active.json'), { force: true }); } catch (_) {}
    const svc = this.storage.get('activeNetService');
    if (this.storage.get('dirtyProxy') && svc) {
      this._log('Crash-recovery: сброс залипшего системного прокси macOS');
      await macNet.clearSystemProxy(svc, this.storage.get('prevProxy'));
      this.storage.set({ dirtyProxy: false, prevProxy: null });
    }
    if (this.storage.get('dirtyTun') && svc) {
      const curDns = await macNet.getDnsServersForService(svc).catch(() => []);
      const stillStuck = curDns.length === 2 && curDns[0] === '1.1.1.1' && curDns[1] === '1.0.0.1';
      if (stillStuck) {
        this._log(`Crash-recovery: обнаружен оставшийся DNS (1.1.1.1) на ${svc}`);
        if (await this.helper.isRunning()) {
          await this.helper.restoreDns(svc).catch(() => {});
          this.storage.set({ dirtyTun: false, addedHostRoutes: [], prevDns: null });
          this._log(`Crash-recovery: DNS на ${svc} автоматически восстановлен через фоновую службу`);
        }
      } else {
        this.storage.set({ dirtyTun: false, addedHostRoutes: [], prevDns: null });
      }
    }
    if (this.storage.get('dirtyKillSwitch')) {
      this.storage.set({ dirtyKillSwitch: false });
    }
  }
}

module.exports = { VpnEngine, splitDomainsAndIps, isValidCustomDns };
