'use strict';

const https = require('https');
const net = require('net');
const os = require('os');
const crypto = require('crypto');
const { URL } = require('url');
const winNet = require('./win-net');
const brandCrypto = require('./brand-crypto');

// Brand lock: accept ONLY official AirlinesVPN subscription hosts over strict verified HTTPS!
const ALLOWED_HOST_SUFFIXES = [
  'airlinesvpn.com',
  'addbestair.com',
];

const MAX_BODY_BYTES = 5 * 1024 * 1024; // 5 MB safety cap

let cachedHwidPromise = null;

function isAllowedHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  return ALLOWED_HOST_SUFFIXES.some((sfx) => h === sfx || h.endsWith('.' + sfx));
}

async function getDeviceHwid(fallbackId = '') {
  if (!cachedHwidPromise) {
    cachedHwidPromise = (async () => {
      const guid = await winNet.getMachineGuid().catch(() => '');
      const seed = guid || fallbackId || `${os.hostname()}:${os.userInfo().username}`;
      return crypto.createHash('sha256').update(`airlinesvpn-win:${seed}`).digest('hex').slice(0, 32);
    })();
  }
  return cachedHwidPromise;
}

function getDeviceHeaders(hwid) {
  return {
    'x-hwid': hwid,
    'x-device-os': 'Windows',
    'x-ver-os': os.release(),
    'x-device-model': `AirlinesVPN Desktop (${os.arch()})`,
  };
}

function normalizeSubscriptionUrl(rawInput) {
  let s = String(rawInput || '').trim();
  if (!s) throw new Error('Вставьте ссылку подписки из @AirlinesVPNbot или личного кабинета.');

  for (const prefix of ['airlinesvpn://add/', 'airlinesvpn://import/', 'happ://add/', 'incy://add/']) {
    if (s.toLowerCase().startsWith(prefix)) {
      s = s.slice(prefix.length).trim();
      try { s = decodeURIComponent(s); } catch (_) {}
      break;
    }
  }

  const matches = [...s.matchAll(/https?:\/\/[^\s"'<>()]+/gi)].map((m) => m[0].replace(/[.,;:!?]+$/, ''));
  if (matches.length > 0) {
    const brandMatch = matches.find((cand) => {
      try { return isAllowedHost(new URL(cand).hostname); } catch (_) { return false; }
    });
    s = brandMatch || matches[0];
  }

  let u;
  try {
    u = new URL(s);
  } catch (_) {
    throw new Error('Некорректный формат ссылки. Скопируйте ссылку целиком из @AirlinesVPNbot.');
  }

  if (u.protocol !== 'https:') {
    throw new Error('Поддерживаются только защищённые https:// ссылки подписки AirlinesVPN.');
  }
  if (!isAllowedHost(u.hostname)) {
    throw new Error('Приложение работает только с официальной подпиской AirlinesVPN (*.airlinesvpn.com).');
  }
  return u.toString();
}

function decodeHeaderBase64(val) {
  if (!val) return '';
  const s = String(val).trim();
  if (s.toLowerCase().startsWith('base64:')) {
    try { return Buffer.from(s.slice(7).trim(), 'base64').toString('utf8'); } catch (_) { return s; }
  }
  return s;
}

function parseUserinfo(headerVal) {
  const out = { upload: 0, download: 0, total: 0, expire: 0 };
  if (!headerVal) return out;
  for (const part of String(headerVal).split(';')) {
    const [k, v] = part.split('=').map((x) => (x || '').trim());
    if (k in out && v) {
      const num = Number(v);
      if (Number.isFinite(num)) out[k] = num;
    }
  }
  return out;
}

function httpGetFollow(urlStr, headers, maxRedirects = 5) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(urlStr); } catch (e) { return reject(e); }

    if (u.protocol !== 'https:') {
      return reject(new Error('Редирект на небезопасный протокол заблокирован.'));
    }
    if (!isAllowedHost(u.hostname)) {
      return reject(new Error(`Редирект на сторонний домен (${u.hostname}) заблокирован политикой AirlinesVPN.`));
    }

    const req = https.request(
      u,
      {
        method: 'GET',
        timeout: 18000,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        headers: {
          Accept: 'application/json, text/plain, */*',
          ...headers,
        },
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && maxRedirects > 0) {
          let nextUrl;
          try { nextUrl = new URL(res.headers.location, u); } catch (_) {
            res.resume();
            return reject(new Error('Некорректный адрес перенаправления от сервера подписки.'));
          }
          res.resume();
          return resolve(httpGetFollow(nextUrl.toString(), headers, maxRedirects - 1));
        }

        const chunks = [];
        let totalBytes = 0;
        let aborted = false;

        res.on('data', (chunk) => {
          if (aborted) return;
          totalBytes += chunk.length;
          if (totalBytes > MAX_BODY_BYTES) {
            aborted = true;
            req.destroy();
            return reject(new Error('Ответ сервера подписки превышает допустимый размер (5 МБ).'));
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (aborted) return;
          const rawBuf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            rawBuf,
            body: rawBuf.toString('utf8'),
          });
        });
        res.on('error', (err) => { if (!aborted) reject(err); });
      }
    );
    req.on('timeout', () => req.destroy(new Error('Таймаут загрузки подписки (18 с)')));
    req.on('error', reject);
    req.end();
  });
}

function isDummyEndpointHost(host) {
  const h = String(host || '').trim().toLowerCase();
  return !h || h === '127.0.0.1' || h === '0.0.0.0' || h === '::1' || h === 'localhost';
}

function detectGeoCode(remark, category) {
  const s = String(remark || '');
  const low = s.toLowerCase();
  if (/(?:gemini|chatgpt|openai|claude|\bai\b|нейросет)/i.test(s)) return 'AI';
  if (low.includes('lte') && (low.includes('автовыбор') || category === 'auto')) return 'LTE';
  if (category === 'auto' || low.includes('автовыбор')) return 'AUTO';
  const map = [
    ['NL', /нидерланд|амстердам|netherlands|🇳🇱/i],
    ['DE', /герман|франкфурт|берлин|germany|🇩🇪/i],
    ['SE', /швеци|стокгольм|sweden|🇸🇪/i],
    ['FI', /финлянд|хельсинки|finland|🇫🇮/i],
    ['LT', /литв|вильнюс|lithuania|🇱🇹/i],
    ['PL', /польш|варшав|poland|🇵🇱/i],
    ['AT', /австри|вен[ае]|austria|🇦🇹/i],
    ['IT', /итали|милан|рим|italy|🇮🇹/i],
    ['FR', /франц|париж|france|🇫🇷/i],
    ['GB', /британ|англи|лондон|uk\b|britain|england|🇬🇧/i],
    ['US', /сша|америк|нью-йорк|майами|лос-анджелес|usa|\bus\b|🇺🇸/i],
    ['TR', /турци|стамбул|turkey|🇹🇷/i],
    ['JP', /япони|токио|japan|🇯🇵/i],
    ['SG', /сингапур|singapore|🇸🇬/i],
    ['CH', /швейцар|цюрих|switzerland|🇨🇭/i],
    ['CZ', /чехи|праг|czech|🇨🇿/i],
    ['EE', /эстони|таллин|estonia|🇪🇪/i],
    ['LV', /латви|риг|latvia|🇱🇻/i],
    ['RU', /росси|москв|питер|спб|russia|🇷🇺/i],
    ['CA', /канад|торонто|монреал|canada|🇨🇦/i],
    ['NO', /норвеги|осло|norway|🇳🇴/i],
    ['DK', /дани|копенгаген|denmark|🇩🇰/i],
    ['BE', /бельги|брюссел|belgium|🇧🇪/i],
    ['ES', /испани|мадрид|барселон|spain|🇪🇸/i],
    ['KZ', /казахстан|алмат|астан|kazakhstan|🇰🇿/i],
    ['AE', /оаэ|дуба[йя]|emirates|dubai|🇦🇪/i],
    ['HK', /гонконг|hong\s*kong|🇭🇰/i],
    ['IL', /израил|тель-авив|israel|🇮🇱/i],
    ['IE', /ирланд|дублин|ireland|🇮🇪/i],
    ['RO', /румыни|бухарест|romania|🇷🇴/i],
    ['BG', /болгари|софи[яи]|bulgaria|🇧🇬/i],
    ['MD', /молдов|кишин|moldova|🇲🇩/i],
    ['GE', /грузи|тбилис|georgia|🇬🇪/i],
    ['AM', /армени|ереван|armenia|🇦🇲/i],
    ['BR', /бразили|сан-паул|brazil|🇧🇷/i],
    ['AU', /австрали|сидне|australia|🇦🇺/i],
    ['KR', /коре[яи]|сеул|korea|🇰🇷/i],
    ['IN', /инди[яи]|мумба|india|🇮🇳/i],
    ['PT', /португали|лиссабон|portugal|🇵🇹/i],
    ['UA', /украин|киев|ukraine|🇺🇦/i],
    ['HU', /венгри|будапешт|hungary|🇭🇺/i],
    ['LU', /люксембург|luxembourg|🇱🇺/i],
    ['ID', /индонези|джакарт|indonesia|🇮🇩/i],
  ];
  for (const [code, rx] of map) {
    if (rx.test(s)) return code;
  }
  if (category === 'lte' || low.includes('lte') || low.includes('обход')) return 'LTE';
  return 'EU';
}

function classifyProfile(cfg) {
  const remark = String(cfg.remarks || 'Маршрут AirlinesVPN');
  const desc = String((cfg.meta && cfg.meta.serverDescription) || '');
  const outbounds = Array.isArray(cfg.outbounds) ? cfg.outbounds : [];
  const proxyOuts = outbounds.filter((o) => o && o.protocol && !['freedom', 'blackhole', 'dns'].includes(o.protocol));
  const protocols = [...new Set(proxyOuts.map((o) => o.protocol))];
  const networks = [...new Set(proxyOuts.map((o) => (o.streamSettings && o.streamSettings.network) || 'tcp'))];
  const securities = [...new Set(proxyOuts.map((o) => (o.streamSettings && o.streamSettings.security) || ''))].filter(Boolean);

  const endpoints = [];
  for (const o of proxyOuts) {
    if (o.protocol === 'vless' || o.protocol === 'vmess') {
      for (const v of (o.settings && o.settings.vnext) || []) {
        if (v.address && v.port) endpoints.push({ host: String(v.address), port: Number(v.port), proto: 'tcp' });
      }
    } else if (o.protocol === 'hysteria') {
      const addr = o.settings && o.settings.address;
      const port = o.settings && o.settings.port;
      if (addr && port) endpoints.push({ host: String(addr), port: Number(port), proto: 'udp' });
    } else if (o.protocol === 'trojan' || o.protocol === 'shadowsocks') {
      for (const s of (o.settings && o.settings.servers) || []) {
        if (s.address && s.port) endpoints.push({ host: String(s.address), port: Number(s.port), proto: 'tcp' });
      }
    }
  }

  const isBalancer = Boolean(
    cfg.burstObservatory
    || cfg.observatory
    || (cfg.routing && Array.isArray(cfg.routing.balancers) && cfg.routing.balancers.length > 0)
  );

  const isStub = Boolean(
    /^(?:⌛|⏳|🚫|⛔|❌)/u.test(remark.trim())
    || (endpoints.length > 0 && endpoints.every((e) => isDummyEndpointHost(e.host)))
    || proxyOuts.length === 0
  );

  let category = 'direct';
  const low = remark.toLowerCase();
  if (isBalancer || low.includes('автовыбор') || low.includes('gemini')) category = 'auto';
  else if (low.includes('lte') || low.includes('мобильн') || low.includes('резерв')) category = 'lte';
  else if (protocols.includes('hysteria')) category = 'hysteria';

  return {
    remark,
    desc,
    category,
    geoCode: detectGeoCode(remark, category),
    protocols,
    networks,
    securities,
    endpoints,
    isBalancer,
    isStub,
    config: cfg,
  };
}

async function fetchSubscription(rawUrl, opts = {}) {
  const url = normalizeSubscriptionUrl(rawUrl);
  const hwid = opts.hwid || (await getDeviceHwid(opts.fallbackHwid || ''));

  const res = await httpGetFollow(url, {
    'User-Agent': 'Happ/1.0',
    ...getDeviceHeaders(hwid),
  });

  if (res.status < 200 || res.status >= 300) {
    throw new Error(`Сервер подписки ответил HTTP ${res.status}. Проверьте актуальность ссылки в боте.`);
  }

  const h = res.headers || {};

  // Cryptographic Brand-Lock: verify Ed25519 signature if returned by rw-postproc!
  const sigCheck = brandCrypto.verifySubscriptionSignature(res.rawBuf, h['x-airlines-signature']);
  if (sigCheck.present && !sigCheck.valid) {
    throw new Error('Подпись подписки AirlinesVPN не прошла проверку (Ed25519). Возможна подмена ответа.');
  }

  let parsed;
  try {
    parsed = JSON.parse(res.body);
  } catch (_) {
    throw new Error('Не удалось разобрать JSON подписки. Убедитесь, что вставлена именно ссылка подписки AirlinesVPN.');
  }

  const list = Array.isArray(parsed) ? parsed : [parsed];
  const profiles = list.filter((x) => x && typeof x === 'object' && Array.isArray(x.outbounds)).map(classifyProfile);
  if (!profiles.length) {
    throw new Error('В подписке нет доступных маршрутов. Возможно, срок подписки истёк.');
  }

  const realProfiles = profiles.filter((p) => !p.isStub);
  const stubWarning = realProfiles.length === 0 ? profiles.map((p) => p.remark).join(' · ') : '';

  const userinfo = parseUserinfo(h['subscription-userinfo']);
  const title = decodeHeaderBase64(h['profile-title']) || 'AirlinesVPN';
  const announce = decodeHeaderBase64(h['announce']) || '';
  const announceUrl = String(h['announce-url'] || 'https://t.me/AirlinesVPNbot');
  const updateIntervalHours = Math.max(1, Number(h['profile-update-interval']) || 4);

  // Full 10-header Anti-DPI set sent by ops/rw-postproc/postproc.py
  const antiDpi = {
    fragmentEnable: h['fragmentation-enable'] === '1',
    fragmentPackets: String(h['fragmentation-packets'] || 'tlshello'),
    fragmentLength: String(h['fragmentation-length'] || '50-100'),
    fragmentInterval: String(h['fragmentation-interval'] || '5'),
    fragmentMaxSplit: String(h['fragmentation-maxsplit'] || '100-200'),
    noisesEnable: h['noises-enable'] === '1',
    noisesPacket: String(h['noises-packet'] || ''),
    noisesPacketType: String(h['noises-packet-type'] || 'base64'),
    noisesDelay: String(h['noises-delay'] || '50'),
    noisesRand: String(h['noises-rand'] || '1-1024'),
  };

  return {
    url,
    fetchedAt: Date.now(),
    title,
    announce,
    announceUrl,
    updateIntervalHours,
    userinfo,
    antiDpi,
    ed25519Verified: Boolean(sigCheck.present && sigCheck.valid),
    stubWarning,
    profiles: realProfiles.length ? realProfiles : profiles,
  };
}

function tcpPing(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const sock = new net.Socket();
    let done = false;
    const finish = (ms) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch (_) {}
      resolve(ms);
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(Math.max(1, Date.now() - t0)));
    sock.once('timeout', () => finish(null));
    sock.once('error', () => finish(null));
    try { sock.connect(port, host); } catch (_) { finish(null); }
  });
}

async function measureProfilePing(profile) {
  if (!profile || profile.isStub) return null;
  const tcpEp = (profile.endpoints || []).find((e) => e.proto === 'tcp' && !isDummyEndpointHost(e.host));
  if (tcpEp) return tcpPing(tcpEp.host, tcpEp.port, 2500);
  const anyEp = (profile.endpoints || []).find((e) => !isDummyEndpointHost(e.host));
  if (anyEp) return tcpPing(anyEp.host, 443, 2500);
  return null;
}

module.exports = {
  normalizeSubscriptionUrl,
  isAllowedHost,
  getDeviceHwid,
  getDeviceHeaders,
  fetchSubscription,
  measureProfilePing,
  detectGeoCode,
};
