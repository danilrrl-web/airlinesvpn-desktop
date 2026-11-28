'use strict';

(function () {
  const winApp = document.getElementById('winApp');
  const authScreen = document.getElementById('authScreen');
  const appShell = document.getElementById('appShell');
  const topStatus = document.getElementById('topStatus').querySelector('span');
  const illumPill = document.getElementById('illumPill').querySelector('span');
  const crestBtn = document.getElementById('crestBtn');
  const powerBtn = document.getElementById('powerBtn');
  const powerTxt = document.getElementById('powerTxt');
  const alertBar = document.getElementById('alertBar');
  const alertText = document.getElementById('alertText');
  const alertAction = document.getElementById('alertAction');

  const SVG_NS = 'http://www.w3.org/2000/svg';

  const state = {
    platform: 'win32',
    arch: 'x64',
    isAdmin: false,
    serviceReady: false,
    helperReady: false,
    isPortable: false,
    canElevate: true,
    lanIp: '127.0.0.1',
    version: '2.1.2',
    settings: {
      mode: 'tun', splitRu: true, blockAds: false, killSwitch: false,
      antiDpi: 'auto', dnsPreset: 'auto', customDns: '', allowLan: false,
      customProxy: [], customDirect: [], customBlock: [],
      favorites: [], sortBy: 'default', theme: 'light', compactMode: false,
      notifications: true, autoLaunch: false, autoConnect: false, minimizeToTray: true,
      selectedRemark: '',
    },
    sub: null,
    vpn: { state: 'disconnected', mode: 'tun', activeRemark: '', connectedAt: 0, lastError: '', exitInfo: null, ports: { socks: 10808, http: 10809 }, speed: { downMbps: 0, upMbps: 0, totalDown: 0, totalUp: 0 } },
    pings: Object.create(null),
    pingMode: 'tcp',
    quickMode: 'all',
    quickQuery: '',
    ruleTab: 'customProxy',
    logFilter: 'all',
    filterCat: 'all',
    filterQuery: '',
    maskIp: false,
    expiryDismissed: false,
    logs: [],
    sparkDown: new Array(28).fill(0),
    sparkUp: new Array(28).fill(0),
  };

  let timerHandle = null;
  let prevVpnState = 'disconnected';
  let clipDetectedUrl = '';

  /* ===== SAFE DOM HELPERS (ZERO innerHTML!) ===== */
  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs = {}) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function svgIcon(id, cls = 'ic-xs') {
    const s = svgEl('svg', { class: cls });
    s.appendChild(svgEl('use', { href: `#${id}` }));
    return s;
  }

  /* ===== CRISP OFFLINE INLINE SVG FLAGS & SPECIAL BADGES (100% CSP-SAFE, ZERO innerHTML!) ===== */
  const H3_FLAGS = {
    DE: ['#1A1A1A', '#DD0000', '#FFCE00'],
    NL: ['#AE1C28', '#FFFFFF', '#21468B'],
    AT: ['#ED2939', '#FFFFFF', '#ED2939'],
    LT: ['#FDB913', '#006A44', '#C1272D'],
    EE: ['#0072CE', '#1A1A1A', '#FFFFFF'],
    RU: ['#FFFFFF', '#0039A6', '#D52B1E'],
    BG: ['#FFFFFF', '#00966E', '#D62612'],
    HU: ['#CD2A3E', '#FFFFFF', '#436F4D'],
    AM: ['#D90012', '#0033A0', '#F2A800'],
    LU: ['#EA141D', '#FFFFFF', '#51ADDA'],
  };
  const H2_FLAGS = {
    PL: ['#FFFFFF', '#DC143C'],
    UA: ['#0057B7', '#FFD700'],
    ID: ['#CE1126', '#FFFFFF'],
  };
  const V3_FLAGS = {
    FR: ['#002395', '#FFFFFF', '#ED2939'],
    IT: ['#009246', '#FFFFFF', '#CE2B37'],
    BE: ['#1A1A1A', '#FDDA24', '#EF3340'],
    RO: ['#002B7F', '#FCD116', '#CE1126'],
    IE: ['#169B62', '#FFFFFF', '#FF883E'],
    MD: ['#0046AE', '#FFD200', '#CC092F'],
  };

  function buildCountryFlagSvg(rawCode) {
    const code = String(rawCode || '').toUpperCase();
    const s = svgEl('svg', { class: 'flag-svg', viewBox: '0 0 28 20', 'aria-hidden': 'true' });

    if (H3_FLAGS[code]) {
      const [c1, c2, c3] = H3_FLAGS[code];
      s.append(
        svgEl('rect', { x: 0, y: 0, width: 28, height: 6.7, fill: c1 }),
        svgEl('rect', { x: 0, y: 6.6, width: 28, height: 6.8, fill: c2 }),
        svgEl('rect', { x: 0, y: 13.3, width: 28, height: 6.7, fill: c3 })
      );
      return s;
    }
    if (H2_FLAGS[code]) {
      const [c1, c2] = H2_FLAGS[code];
      s.append(
        svgEl('rect', { x: 0, y: 0, width: 28, height: 10, fill: c1 }),
        svgEl('rect', { x: 0, y: 10, width: 28, height: 10, fill: c2 })
      );
      return s;
    }
    if (V3_FLAGS[code]) {
      const [c1, c2, c3] = V3_FLAGS[code];
      s.append(
        svgEl('rect', { x: 0, y: 0, width: 9.4, height: 20, fill: c1 }),
        svgEl('rect', { x: 9.3, y: 0, width: 9.4, height: 20, fill: c2 }),
        svgEl('rect', { x: 18.6, y: 0, width: 9.4, height: 20, fill: c3 })
      );
      return s;
    }

    if (code === 'FI') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#FFFFFF' }),
        svgEl('rect', { x: 7.5, y: 0, width: 4.5, height: 20, fill: '#003580' }),
        svgEl('rect', { x: 0, y: 7.75, width: 28, height: 4.5, fill: '#003580' })
      );
      return s;
    }
    if (code === 'SE') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#006AA7' }),
        svgEl('rect', { x: 8, y: 0, width: 3.8, height: 20, fill: '#FECC00' }),
        svgEl('rect', { x: 0, y: 8.1, width: 28, height: 3.8, fill: '#FECC00' })
      );
      return s;
    }
    if (code === 'NO') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#BA0C2F' }),
        svgEl('rect', { x: 7, y: 0, width: 5.2, height: 20, fill: '#FFFFFF' }),
        svgEl('rect', { x: 0, y: 7.4, width: 28, height: 5.2, fill: '#FFFFFF' }),
        svgEl('rect', { x: 8.3, y: 0, width: 2.6, height: 20, fill: '#00205B' }),
        svgEl('rect', { x: 0, y: 8.7, width: 28, height: 2.6, fill: '#00205B' })
      );
      return s;
    }
    if (code === 'DK') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#C8102E' }),
        svgEl('rect', { x: 8, y: 0, width: 3.2, height: 20, fill: '#FFFFFF' }),
        svgEl('rect', { x: 0, y: 8.4, width: 28, height: 3.2, fill: '#FFFFFF' })
      );
      return s;
    }
    if (code === 'LV') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#9E3039' }),
        svgEl('rect', { x: 0, y: 8, width: 28, height: 4, fill: '#FFFFFF' })
      );
      return s;
    }
    if (code === 'ES') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#AA151B' }),
        svgEl('rect', { x: 0, y: 5, width: 28, height: 10, fill: '#F1BF00' })
      );
      return s;
    }
    if (code === 'CH') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#D52B1E' }),
        svgEl('rect', { x: 12, y: 4, width: 4, height: 12, fill: '#FFFFFF' }),
        svgEl('rect', { x: 8, y: 8, width: 12, height: 4, fill: '#FFFFFF' })
      );
      return s;
    }
    if (code === 'CZ') {
      s.append(
        svgEl('rect', { x: 0, y: 0, width: 28, height: 10, fill: '#FFFFFF' }),
        svgEl('rect', { x: 0, y: 10, width: 28, height: 10, fill: '#D7141A' }),
        svgEl('polygon', { points: '0,0 13,10 0,20', fill: '#11457E' })
      );
      return s;
    }
    if (code === 'US') {
      s.append(svgEl('rect', { width: 28, height: 20, fill: '#FFFFFF' }));
      for (let i = 0; i < 7; i += 1) {
        s.append(svgEl('rect', { x: 0, y: i * 3.08, width: 28, height: 1.54, fill: '#B22234' }));
      }
      s.append(svgEl('rect', { x: 0, y: 0, width: 12.6, height: 10.8, fill: '#3C3B6E' }));
      for (const [cx, cy] of [[2.6, 2.4], [6.3, 2.4], [10, 2.4], [4.4, 5.4], [8.2, 5.4], [2.6, 8.4], [6.3, 8.4], [10, 8.4]]) {
        s.append(svgEl('circle', { cx, cy, r: 0.75, fill: '#FFFFFF' }));
      }
      return s;
    }
    if (code === 'GB' || code === 'UK') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#012169' }),
        svgEl('path', { d: 'M0,0 L28,20 M28,0 L0,20', stroke: '#FFFFFF', 'stroke-width': 3.6 }),
        svgEl('path', { d: 'M0,0 L28,20 M28,0 L0,20', stroke: '#C8102E', 'stroke-width': 1.6 }),
        svgEl('path', { d: 'M14,0 V20 M0,10 H28', stroke: '#FFFFFF', 'stroke-width': 5.6 }),
        svgEl('path', { d: 'M14,0 V20 M0,10 H28', stroke: '#C8102E', 'stroke-width': 3.2 })
      );
      return s;
    }
    if (code === 'JP') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 14, cy: 10, r: 5.2, fill: '#BC002D' })
      );
      return s;
    }
    if (code === 'TR') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#E30A17' }),
        svgEl('circle', { cx: 11.4, cy: 10, r: 5, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 12.8, cy: 10, r: 4, fill: '#E30A17' }),
        svgEl('polygon', { points: '17.6,7.6 18.4,9.6 20.5,9.6 18.8,10.8 19.4,12.8 17.6,11.6 15.8,12.8 16.4,10.8 14.7,9.6 16.8,9.6', fill: '#FFFFFF' })
      );
      return s;
    }
    if (code === 'SG') {
      s.append(
        svgEl('rect', { x: 0, y: 0, width: 28, height: 10, fill: '#EF3340' }),
        svgEl('rect', { x: 0, y: 10, width: 28, height: 10, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 6.5, cy: 5, r: 3.1, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 7.7, cy: 5, r: 2.7, fill: '#EF3340' }),
        svgEl('circle', { cx: 10.6, cy: 3.8, r: 0.7, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 12, cy: 5.4, r: 0.7, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 9.8, cy: 6.2, r: 0.7, fill: '#FFFFFF' })
      );
      return s;
    }
    if (code === 'CA') {
      s.append(
        svgEl('rect', { x: 0, y: 0, width: 7, height: 20, fill: '#FF0000' }),
        svgEl('rect', { x: 7, y: 0, width: 14, height: 20, fill: '#FFFFFF' }),
        svgEl('rect', { x: 21, y: 0, width: 7, height: 20, fill: '#FF0000' }),
        svgEl('polygon', { points: '14,4.2 15.4,7.8 18.2,7 16.6,10.2 18.4,11.4 15,12.6 14.7,15.5 13.3,15.5 13,12.6 9.6,11.4 11.4,10.2 9.8,7 12.6,7.8', fill: '#FF0000' })
      );
      return s;
    }
    if (code === 'KZ') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#00AFCA' }),
        svgEl('rect', { x: 1.6, y: 2, width: 2, height: 16, fill: '#FEC50C', opacity: 0.85 }),
        svgEl('circle', { cx: 15, cy: 9.2, r: 3.4, fill: '#FEC50C' }),
        svgEl('path', { d: 'M10.5,14.2 Q15,12.2 19.5,14.2', stroke: '#FEC50C', 'stroke-width': 1.5, fill: 'none', 'stroke-linecap': 'round' })
      );
      return s;
    }
    if (code === 'AE') {
      s.append(
        svgEl('rect', { x: 7, y: 0, width: 21, height: 6.7, fill: '#00732F' }),
        svgEl('rect', { x: 7, y: 6.6, width: 21, height: 6.8, fill: '#FFFFFF' }),
        svgEl('rect', { x: 7, y: 13.3, width: 21, height: 6.7, fill: '#1A1A1A' }),
        svgEl('rect', { x: 0, y: 0, width: 7, height: 20, fill: '#FF0000' })
      );
      return s;
    }
    if (code === 'IL') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#FFFFFF' }),
        svgEl('rect', { x: 0, y: 2.2, width: 28, height: 2.6, fill: '#0038B8' }),
        svgEl('rect', { x: 0, y: 15.2, width: 28, height: 2.6, fill: '#0038B8' }),
        svgEl('polygon', { points: '14,6.4 17.2,12 10.8,12', fill: 'none', stroke: '#0038B8', 'stroke-width': 1.1 }),
        svgEl('polygon', { points: '14,13.6 17.2,8 10.8,8', fill: 'none', stroke: '#0038B8', 'stroke-width': 1.1 })
      );
      return s;
    }
    if (code === 'HK') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#DE2910' }),
        svgEl('circle', { cx: 14, cy: 10, r: 4.2, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 14, cy: 10, r: 1.5, fill: '#DE2910' })
      );
      return s;
    }
    if (code === 'KR') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 14, cy: 10, r: 4.5, fill: '#CD2E3A' }),
        svgEl('path', { d: 'M9.5,10 A4.5,4.5 0 0 0 18.5,10 A2.25,2.25 0 0 1 14,10 A2.25,2.25 0 0 0 9.5,10 Z', fill: '#0047A0' })
      );
      return s;
    }
    if (code === 'BR') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#009B3A' }),
        svgEl('polygon', { points: '14,2.5 25,10 14,17.5 3,10', fill: '#FFDF00' }),
        svgEl('circle', { cx: 14, cy: 10, r: 3.8, fill: '#002776' })
      );
      return s;
    }
    if (code === 'IN') {
      s.append(
        svgEl('rect', { x: 0, y: 0, width: 28, height: 6.7, fill: '#FF9933' }),
        svgEl('rect', { x: 0, y: 6.6, width: 28, height: 6.8, fill: '#FFFFFF' }),
        svgEl('rect', { x: 0, y: 13.3, width: 28, height: 6.7, fill: '#138808' }),
        svgEl('circle', { cx: 14, cy: 10, r: 2.2, fill: 'none', stroke: '#000080', 'stroke-width': 0.9 })
      );
      return s;
    }
    if (code === 'PT') {
      s.append(
        svgEl('rect', { x: 0, y: 0, width: 11, height: 20, fill: '#006600' }),
        svgEl('rect', { x: 11, y: 0, width: 17, height: 20, fill: '#FF0000' }),
        svgEl('circle', { cx: 11, cy: 10, r: 3, fill: '#FFCC00' })
      );
      return s;
    }
    if (code === 'GE') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#FFFFFF' }),
        svgEl('rect', { x: 12, y: 0, width: 4, height: 20, fill: '#FF0000' }),
        svgEl('rect', { x: 0, y: 8, width: 28, height: 4, fill: '#FF0000' }),
        svgEl('circle', { cx: 6, cy: 4, r: 1.3, fill: '#FF0000' }),
        svgEl('circle', { cx: 22, cy: 4, r: 1.3, fill: '#FF0000' }),
        svgEl('circle', { cx: 6, cy: 16, r: 1.3, fill: '#FF0000' }),
        svgEl('circle', { cx: 22, cy: 16, r: 1.3, fill: '#FF0000' })
      );
      return s;
    }
    if (code === 'AU') {
      s.append(
        svgEl('rect', { width: 28, height: 20, fill: '#00008B' }),
        svgEl('rect', { x: 0, y: 0, width: 13, height: 10, fill: '#012169' }),
        svgEl('path', { d: 'M6.5,0 V10 M0,5 H13', stroke: '#FFFFFF', 'stroke-width': 2.4 }),
        svgEl('path', { d: 'M6.5,0 V10 M0,5 H13', stroke: '#C8102E', 'stroke-width': 1.2 }),
        svgEl('circle', { cx: 21, cy: 6, r: 1.1, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 23, cy: 11, r: 1.1, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 19, cy: 14.5, r: 1.1, fill: '#FFFFFF' }),
        svgEl('circle', { cx: 6.5, cy: 14.8, r: 1.6, fill: '#FFFFFF' })
      );
      return s;
    }
    if (code === 'EU') {
      s.append(svgEl('rect', { width: 28, height: 20, fill: '#003399' }));
      for (let i = 0; i < 8; i += 1) {
        const a = (i * Math.PI) / 4;
        s.append(svgEl('circle', {
          cx: (14 + Math.cos(a) * 5.6).toFixed(1),
          cy: (10 + Math.sin(a) * 5.6).toFixed(1),
          r: 0.95,
          fill: '#FFCC00',
        }));
      }
      return s;
    }
    return null;
  }

  function buildAiSparkleSvg() {
    const s = svgEl('svg', { width: 15, height: 15, viewBox: '0 0 24 24', fill: 'currentColor', 'aria-hidden': 'true' });
    s.append(
      svgEl('path', { d: 'M10.5 2.5C11.2 7.2 13.8 9.8 18.5 10.5C13.8 11.2 11.2 13.8 10.5 18.5C9.8 13.8 7.2 11.2 2.5 10.5C7.2 9.8 9.8 7.2 10.5 2.5Z' }),
      svgEl('path', { d: 'M18.5 14C18.9 16.2 20.1 17.4 22.3 17.8C20.1 18.2 18.9 19.4 18.5 21.6C18.1 19.4 16.9 18.2 14.7 17.8C16.9 17.4 18.1 16.2 18.5 14Z', opacity: 0.88 })
    );
    return s;
  }

  function buildAutoBoltSvg() {
    const s = svgEl('svg', { width: 13, height: 13, viewBox: '0 0 24 24', fill: 'currentColor', 'aria-hidden': 'true' });
    s.append(svgEl('polygon', { points: '13 2 3 14 11 14 10 22 21 10 13 10 13 2' }));
    return s;
  }

  function createGeoBadgeEl(rawCode, category) {
    const code = String(rawCode || 'EU').toUpperCase();

    // 1. AI (Gemini / ChatGPT / OpenAI): purple badge with crisp AI sparkle graphic
    if (code === 'AI') {
      const b = el('span', 'geo-badge cat-ai');
      b.title = 'AI маршрут';
      b.appendChild(buildAiSparkleSvg());
      return b;
    }

    // 2. LTE: keep crisp emerald "LTE" badge as requested
    if (code === 'LTE' || (category === 'lte' && !buildCountryFlagSvg(code))) {
      const b = el('span', 'geo-badge cat-lte', 'LTE');
      b.title = 'Мобильный LTE-обход';
      return b;
    }

    // 3. AUTO: crisp cobalt bolt icon badge
    if (code === 'AUTO') {
      const b = el('span', 'geo-badge cat-auto');
      b.title = 'Автовыбор';
      b.appendChild(buildAutoBoltSvg());
      return b;
    }

    // 4. Country flag SVG (DE, FI, FR, NL, SE, AT, US, GB, LT, etc.)
    const flagSvg = buildCountryFlagSvg(code);
    if (flagSvg) {
      const b = el('span', 'geo-badge is-flag');
      b.title = code;
      b.appendChild(flagSvg);
      return b;
    }

    // 5. Fallback ISO pill
    return el('span', 'geo-badge', code.slice(0, 3));
  }

  function cleanIpcError(e) {
    const raw = (e && e.message) ? String(e.message) : String(e || 'Неизвестная ошибка');
    return raw.replace(/^Error invoking remote method[^:]+:\s*(Error:\s*)?/i, '').trim();
  }

  function fmtDur(ms) {
    const s = Math.max(0, Math.floor(ms / 1000));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    const pad = (n) => (n < 10 ? '0' + n : String(n));
    return h > 0 ? `${pad(h)}:${pad(m)}:${pad(r)}` : `${pad(m)}:${pad(r)}`;
  }

  function fmtBytes(b) {
    if (!b || b <= 0) return '0 МБ';
    const gb = b / (1024 * 1024 * 1024);
    if (gb >= 1) return `${gb.toFixed(2)} ГБ`;
    const mb = b / (1024 * 1024);
    return mb >= 1 ? `${mb.toFixed(1)} МБ` : `${Math.max(1, Math.round(b / 1024))} КБ`;
  }

  function fmtDays(expireSec) {
    if (!expireSec) return { days: 999, daysText: 'Активна', dateText: 'Подписка активна', sideLabel: 'Подписка активна', pct: 85, expired: false };
    const now = Date.now() / 1000;
    const diffDays = Math.ceil((expireSec - now) / 86400);
    const d = new Date(expireSec * 1000);
    const dd = String(d.getDate()).padStart(2, '0');
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const yyyy = d.getFullYear();
    if (diffDays <= 0) {
      return { days: 0, daysText: 'Истекла', dateText: `Истекла ${dd}.${mm}.${yyyy}`, sideLabel: 'Истекла', pct: 0, expired: true };
    }
    return {
      days: diffDays,
      daysText: `${diffDays} дн.`,
      dateText: `Активна до ${dd}.${mm}.${yyyy}`,
      sideLabel: diffDays <= 3 ? 'Скоро истечёт' : 'Активна',
      pct: Math.max(8, Math.min(100, Math.round((diffDays / 180) * 100))),
      expired: false,
    };
  }

  function setSpeedCell(id, numStr) {
    const node = document.getElementById(id);
    if (!node) return;
    node.replaceChildren(document.createTextNode(`${numStr} `), el('small', '', 'Мбит/с'));
  }

  function setPingCell(val) {
    const node = document.getElementById('tPing');
    if (!node) return;
    if (typeof val === 'number' && val > 0) {
      node.replaceChildren(document.createTextNode(`${val} `), el('small', '', 'ms'));
    } else if (val === 'OK') {
      node.replaceChildren(document.createTextNode('OK'));
    } else {
      node.replaceChildren(document.createTextNode('—'));
    }
  }

  /* ===== THEME ENGINE (PORCELAIN LIGHT / COCKPIT NIGHT / SYSTEM) ===== */
  function resolveIsDark(themePref) {
    if (themePref === 'cockpit') return true;
    if (themePref === 'auto') return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    return false;
  }

  function applyTheme(themePref) {
    const isDark = resolveIsDark(themePref);
    if (isDark) document.documentElement.setAttribute('data-theme', 'cockpit');
    else document.documentElement.removeAttribute('data-theme');
    const useEl = document.getElementById('themeIc').querySelector('use');
    if (useEl) useEl.setAttribute('href', isDark ? '#ic-sun' : '#ic-moon');
    if (window.avpn && window.avpn.setThemeBg) window.avpn.setThemeBg(isDark).catch(() => {});
  }

  function showAlert(msg, kind = 'err', actionLabel = '', actionFn = null) {
    if (!msg) {
      alertBar.hidden = true;
      alertBar.classList.remove('warn');
      return;
    }
    alertText.textContent = msg;
    alertBar.classList.toggle('warn', kind === 'warn');
    alertBar.hidden = false;
    if (actionLabel && actionFn) {
      alertAction.textContent = actionLabel;
      alertAction.hidden = false;
      alertAction.onclick = actionFn;
    } else {
      alertAction.hidden = true;
      alertAction.onclick = null;
    }
  }

  async function safeElevateOrAuth() {
    try {
      if (state.platform === 'darwin' && window.avpn.authorizeTun) {
        await window.avpn.authorizeTun();
        state.helperReady = true;
        renderSettings();
        showAlert('');
      } else if (window.avpn.relaunchAsAdmin) {
        await window.avpn.relaunchAsAdmin();
      }
    } catch (e) {
      showAlert(cleanIpcError(e), 'warn');
    }
  }

  /* ===== SPARKLINE RENDERER (PURE SVG ATTRIBUTES) ===== */
  function renderSparkline() {
    const maxVal = Math.max(2, ...state.sparkDown, ...state.sparkUp);
    const n = state.sparkDown.length;
    const toPts = (arr) => arr.map((v, i) => {
      const x = ((i / (n - 1)) * 180).toFixed(1);
      const y = (22 - (Math.min(v, maxVal) / maxVal) * 18).toFixed(1);
      return `${x},${y}`;
    }).join(' ');
    const downPts = toPts(state.sparkDown);
    document.getElementById('sparkDown').setAttribute('points', downPts);
    document.getElementById('sparkUp').setAttribute('points', toPts(state.sparkUp));
    document.getElementById('sparkArea').setAttribute('d', `M0,24 L${downPts.replace(/ /g, ' L')} L180,24 Z`);
  }

  /* ===== ROUTES RENDERING (100% PURE DOM API — ZERO innerHTML!) ===== */
  function makePingBadge(remark, category, isStub) {
    if (isStub) return el('span', 'rr-ping bad', 'недоступно');
    const p = state.pings[remark];
    if (p === undefined) {
      if (category === 'lte') return el('span', 'rr-ping lte', 'LTE');
      if (category === 'auto') return el('span', 'rr-ping idle', 'AUTO');
      return el('span', 'rr-ping idle', '—');
    }
    if (p === null) return el('span', 'rr-ping bad', 'таймаут');
    if (typeof p !== 'number') return el('span', 'rr-ping idle', '—');
    const cls = p <= 210 ? '' : (p <= 420 ? 'ok' : (p <= 600 ? 'slow' : 'bad'));
    return el('span', `rr-ping ${cls}`, `${p} ms`);
  }

  function cleanRouteTitle(remark, geoCode) {
    let s = String(remark || '')
      .replace(/^(?:[\u{1F1E6}-\u{1F1FF}]{2}\s*)+/u, '')
      .trim();
    if (geoCode === 'AI') {
      s = s.replace(/^(?:🤖|✨|🧠)\s*/u, '').trim();
    } else if (geoCode === 'AUTO') {
      s = s.replace(/^(?:🚀|⚡)\s*/u, '').trim();
    }
    return s || String(remark || '');
  }

  function cleanRouteDesc(desc) {
    return String(desc || '')
      .replace(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}]/gu, '')
      .replace(/\s{2,}/g, ' ')
      .trim();
  }

  function buildRouteRow(p, sel, favSet) {
    const row = el('div', `route-row${p.remark === sel ? ' selected' : ''}`);
    const left = el('div', 'rr-left');

    const starBtn = el('button', `rr-star${favSet.has(p.remark) ? ' fav' : ''}`);
    starBtn.type = 'button';
    starBtn.title = favSet.has(p.remark) ? 'Убрать из избранного' : 'В избранное';
    starBtn.appendChild(svgIcon(favSet.has(p.remark) ? 'ic-star-fill' : 'ic-star', 'ic-xs'));
    starBtn.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      const nextFavs = new Set(state.settings.favorites || []);
      if (nextFavs.has(p.remark)) nextFavs.delete(p.remark);
      else nextFavs.add(p.remark);
      state.settings.favorites = [...nextFavs];
      renderRoutes();
      try { await window.avpn.updateSettings({ favorites: state.settings.favorites }); } catch (_) {}
    });

    const meta = el('div', 'rr-meta');
    meta.appendChild(el('div', 'rr-name', cleanRouteTitle(p.remark, p.geoCode)));
    const protoStr = p.isBalancer
      ? 'Автовыбор лучшего узла'
      : [((p.protocols || []).join(' / ') || 'VLESS').toUpperCase(), (p.networks || []).filter((n) => n !== 'tcp').join(', ')].filter(Boolean).join(' · ');
    meta.appendChild(el('div', 'rr-sub', cleanRouteDesc(p.desc) || protoStr));

    left.append(starBtn, createGeoBadgeEl(p.geoCode, p.category), meta);

    const right = el('div', 'rr-right');
    right.appendChild(makePingBadge(p.remark, p.category, p.isStub));

    row.append(left, right);
    row.addEventListener('click', async () => {
      state.settings.selectedRemark = p.remark;
      renderRoutes();
      renderFlightStrip();
      try {
        await window.avpn.updateSettings({ selectedRemark: p.remark });
        if (state.vpn.state === 'connected' && state.vpn.activeRemark !== p.remark) {
          await window.avpn.connect(p.remark);
        }
      } catch (e) {
        showAlert(cleanIpcError(e), 'err');
      }
    });
    return row;
  }

  function renderRoutes() {
    const profiles = (state.sub && state.sub.profiles) || [];
    document.getElementById('routeCountBadge').textContent = String(profiles.length);

    const sel = state.settings.selectedRemark || (profiles[0] && profiles[0].remark) || '';
    const favSet = new Set(state.settings.favorites || []);

    // Quick List on Main Flight Pane: default "Все" (all) or "Лучшие по пингу" (ping) + instant search
    const quickEl = document.getElementById('quickRoutes');
    const qq = state.quickQuery.trim().toLowerCase();
    let quickList = profiles.filter((p) => {
      if (!qq) return true;
      return p.remark.toLowerCase().includes(qq)
        || (p.desc || '').toLowerCase().includes(qq)
        || (p.geoCode || '').toLowerCase().includes(qq);
    });
    if (state.quickMode === 'ping') {
      quickList = [...quickList].sort((a, b) => {
        const pa = typeof state.pings[a.remark] === 'number' ? state.pings[a.remark] : 99999;
        const pb = typeof state.pings[b.remark] === 'number' ? state.pings[b.remark] : 99999;
        return pa - pb;
      });
    }
    if (quickList.length) {
      quickEl.replaceChildren(...quickList.map((p) => buildRouteRow(p, sel, favSet)));
    } else {
      quickEl.replaceChildren(el('div', 'empty-state', 'Маршруты не найдены'));
    }

    // All Routes Pane with search, category & sort
    const q = state.filterQuery.toLowerCase();
    let filtered = profiles.filter((p) => {
      if (state.filterCat === 'fav' && !favSet.has(p.remark)) return false;
      else if (state.filterCat === 'auto' && p.category !== 'auto' && p.geoCode !== 'AI') return false;
      else if (state.filterCat !== 'all' && state.filterCat !== 'fav' && state.filterCat !== 'auto' && p.category !== state.filterCat) return false;
      if (q && !p.remark.toLowerCase().includes(q) && !(p.desc || '').toLowerCase().includes(q) && !(p.geoCode || '').toLowerCase().includes(q)) return false;
      return true;
    });

    if (state.settings.sortBy === 'ping') {
      filtered = [...filtered].sort((a, b) => {
        const pa = typeof state.pings[a.remark] === 'number' ? state.pings[a.remark] : 99999;
        const pb = typeof state.pings[b.remark] === 'number' ? state.pings[b.remark] : 99999;
        return pa - pb;
      });
    } else if (state.settings.sortBy === 'name') {
      filtered = [...filtered].sort((a, b) => a.remark.localeCompare(b.remark, 'ru'));
    }

    const allEl = document.getElementById('allRoutes');
    if (filtered.length) {
      allEl.replaceChildren(...filtered.map((p) => buildRouteRow(p, sel, favSet)));
    } else {
      allEl.replaceChildren(el('div', 'empty-state', 'Маршруты по фильтру не найдены'));
    }
  }

  function renderFlightStrip() {
    const profiles = (state.sub && state.sub.profiles) || [];
    const activeName = (state.vpn.state === 'connected' && state.vpn.activeRemark) || state.settings.selectedRemark || (profiles[0] && profiles[0].remark) || '';
    const exit = state.vpn.exitInfo;

    const ipBar = document.getElementById('exitIpBar');
    const ipEl = document.getElementById('flightExitIp');
    const btnMask = document.getElementById('btnMaskIp');
    if (ipBar && ipEl) {
      if (state.vpn.state === 'connected' && exit && exit.ip) {
        ipBar.hidden = false;
        ipEl.textContent = state.maskIp ? exit.ip.replace(/\.\d+\.\d+$/, '.•••.•••') : exit.ip;
        const maskUse = btnMask && btnMask.querySelector('use');
        if (maskUse) maskUse.setAttribute('href', state.maskIp ? '#ic-eye-off' : '#ic-eye');
      } else {
        ipBar.hidden = true;
      }
    }

    const selPing = state.pings[activeName];
    if (state.vpn.state === 'connected') {
      setPingCell(typeof selPing === 'number' ? selPing : 'OK');
    } else {
      setPingCell(typeof selPing === 'number' ? selPing : null);
    }
  }

  function renderSubInfo() {
    if (!state.sub) return;
    const info = fmtDays(state.sub.userinfo && state.sub.userinfo.expire);

    document.getElementById('sideTitle').textContent = state.sub.title || 'AirlinesVPN';
    document.getElementById('sideExpLabel').textContent = info.sideLabel;
    document.getElementById('sideDaysLeft').textContent = info.daysText;
    document.getElementById('sideDaysBar').value = info.pct;
    document.getElementById('sideSubCard').classList.toggle('exp-warn', info.days <= 3);

    const statusTag = document.getElementById('subStatusTag');
    statusTag.textContent = info.expired ? 'Подписка истекла' : (info.days <= 3 ? `Осталось ${info.daysText}` : 'Подписка активна');
    statusTag.className = `status-tag${info.expired ? ' bad' : (info.days <= 3 ? ' warn' : '')}`;

    document.getElementById('subHeroTitle').textContent = info.dateText;
    document.getElementById('stDays').textContent = info.daysText;
    document.getElementById('btnAlreadyPaid').hidden = !info.expired && !state.sub.stubWarning;

    const expBar = document.getElementById('expiryBar');
    if (!state.expiryDismissed && info.days > 0 && info.days <= 3) {
      document.getElementById('expiryBarText').textContent = `Подписка закончится через ${info.daysText} — продлите заранее, чтобы не прерывать работу.`;
      expBar.hidden = false;
    } else {
      expBar.hidden = true;
    }

    const used = ((state.sub.userinfo && state.sub.userinfo.upload) || 0) + ((state.sub.userinfo && state.sub.userinfo.download) || 0);
    document.getElementById('stTraffic').textContent = state.sub.userinfo && state.sub.userinfo.total > 0
      ? `${fmtBytes(used)} / ${fmtBytes(state.sub.userinfo.total)}`
      : '∞ Безлимит';

    document.getElementById('stSecurity').textContent = state.sub.ed25519Verified
      ? 'Ed25519 · HWID ✓'
      : (state.platform === 'win32' ? 'DPAPI · HWID ✓' : 'TLS · HWID ✓');

    const annEl = document.getElementById('subAnnounce');
    if (state.sub.stubWarning) {
      annEl.textContent = `${state.sub.stubWarning} — продлите подписку или сбросьте лишние устройства в @AirlinesVPNbot.`;
      annEl.hidden = false;
    } else if (state.sub.announce) {
      annEl.textContent = state.sub.announce;
      annEl.hidden = false;
    } else {
      annEl.hidden = true;
    }

    if (state.sub.fetchedAt) {
      const d = new Date(state.sub.fetchedAt);
      document.getElementById('stLastSync').textContent =
        `Обновлено в ${d.toTimeString().slice(0, 5)} (авто каждые ${state.sub.updateIntervalHours || 4} ч)`;
    }

    const dpiBadge = document.getElementById('serverDpiTag');
    dpiBadge.textContent = (state.sub.antiDpi && state.sub.antiDpi.fragmentEnable)
      ? `Сервер: ${state.sub.antiDpi.fragmentLength}`
      : 'finalmask';
  }

  function renderRuleChips() {
    const list = state.settings[state.ruleTab] || [];
    const wrap = document.getElementById('ruleChips');
    if (!list.length) {
      wrap.replaceChildren(el('span', 'card-note', 'Список пуст — добавьте домен или IP выше'));
      return;
    }
    const nodes = list.map((item) => {
      const chip = el('span', 'rule-tag');
      chip.appendChild(el('span', '', item));
      const rm = el('button', '', '✕');
      rm.type = 'button';
      rm.addEventListener('click', async () => {
        const next = (state.settings[state.ruleTab] || []).filter((x) => x !== item);
        state.settings[state.ruleTab] = next;
        renderRuleChips();
        try { await window.avpn.updateSettings({ [state.ruleTab]: next }); } catch (e) { showAlert(cleanIpcError(e), 'err'); }
      });
      chip.appendChild(rm);
      return chip;
    });
    wrap.replaceChildren(...nodes);
  }

  function setSwitch(id, on) {
    const node = document.getElementById(id);
    if (!node) return;
    node.classList.toggle('on', Boolean(on));
    node.setAttribute('aria-checked', on ? 'true' : 'false');
  }

  function renderSettings() {
    const s = state.settings;
    applyTheme(s.theme);

    document.querySelectorAll('.mode-opt').forEach((b) => {
      b.classList.toggle('active', b.getAttribute('data-mode') === s.mode);
    });

    setSwitch('qtSplitRu', s.splitRu);
    setSwitch('swSplitRu', s.splitRu);
    setSwitch('qtKillSwitch', s.killSwitch);
    setSwitch('swKillSwitch', s.killSwitch);
    setSwitch('qtAntiDpi', s.antiDpi !== 'off');
    setSwitch('qtAdBlock', s.blockAds || s.dnsPreset === 'adguard');
    setSwitch('swBlockAds', s.blockAds);
    setSwitch('swAllowLan', s.allowLan);
    setSwitch('swAutoConnect', s.autoConnect);
    setSwitch('swMinTray', s.minimizeToTray);
    setSwitch('swNotify', s.notifications);

    const swAuto = document.getElementById('swAutoLaunch');
    setSwitch('swAutoLaunch', s.autoLaunch && !state.isPortable);
    swAuto.disabled = state.isPortable;
    if (state.isPortable) {
      document.getElementById('autoLaunchHint').textContent = 'Доступно в установленной версии (AirlinesVPN-Setup.exe)';
    }

    document.querySelectorAll('#dnsPresetGrid .preset-tile').forEach((b) => {
      b.classList.toggle('active', b.getAttribute('data-dns') === s.dnsPreset);
    });
    document.getElementById('customDnsRow').hidden = s.dnsPreset !== 'custom';
    if (document.activeElement !== document.getElementById('customDnsInput')) {
      document.getElementById('customDnsInput').value = s.customDns || '';
    }

    document.querySelectorAll('#antiDpiSeg .seg-opt').forEach((b) => {
      b.classList.toggle('active', b.getAttribute('data-dpi') === s.antiDpi);
    });

    document.querySelectorAll('#themeSeg .seg-opt').forEach((b) => {
      b.classList.toggle('active', b.getAttribute('data-theme-val') === s.theme);
    });

    document.getElementById('routeSort').value = s.sortBy || 'default';
    document.getElementById('btnCompactToggle').classList.toggle('active', Boolean(s.compactMode));

    const lanBox = document.getElementById('lanInfoBox');
    lanBox.hidden = !s.allowLan;
    const hp = (state.vpn.ports && state.vpn.ports.http) || 10809;
    const sp = (state.vpn.ports && state.vpn.ports.socks) || 10808;
    document.getElementById('lanAddrText').textContent = `HTTP ${state.lanIp}:${hp} · SOCKS5 ${state.lanIp}:${sp}`;

    const osLabel = state.platform === 'darwin'
      ? (state.arch === 'arm64' ? 'M-Series' : 'Intel')
      : (state.serviceReady ? 'Служба' : (state.isAdmin ? 'Admin' : 'User'));
    document.getElementById('verTag').textContent = `v${state.version} · ${s.mode === 'tun' ? 'TUN' : 'Proxy'} · ${osLabel}`;

    const elevBtn = document.getElementById('btnElevAdmin');
    if (state.platform === 'darwin') {
      elevBtn.textContent = 'Активировать utun';
      elevBtn.hidden = state.helperReady;
    } else {
      elevBtn.textContent = 'Запустить от админа';
      elevBtn.hidden = state.isAdmin || !state.canElevate;
    }

    renderRuleChips();
    renderFlightStrip();
  }

  function renderVpnState(preserveAlert = false) {
    const v = state.vpn;
    const stateChanged = v.state !== prevVpnState;
    prevVpnState = v.state;

    const statusLabel = document.getElementById('tStatusLabel');
    const metaSep = document.getElementById('tMetaSep');
    const timeEl = document.getElementById('tTime');
    const sessSep = document.getElementById('tSessSep');
    const sessEl = document.getElementById('tSess');

    winApp.classList.remove('is-on', 'is-connecting', 'is-err', 'is-ks');
    clearInterval(timerHandle);

    if (v.state === 'connected') {
      winApp.classList.add('is-on');
      powerBtn.disabled = false;
      powerTxt.textContent = 'Отключить';
      topStatus.textContent = `Подключено · ${cleanRouteTitle(v.activeRemark)}`;
      illumPill.textContent = 'Подключено';
      statusLabel.textContent = 'Подключено';
      metaSep.hidden = false;
      timeEl.hidden = false;
      sessSep.hidden = false;
      sessEl.hidden = false;
      if (stateChanged && !preserveAlert) showAlert('');

      timerHandle = setInterval(() => {
        timeEl.textContent = fmtDur(Date.now() - v.connectedAt);
      }, 1000);
      timeEl.textContent = fmtDur(Date.now() - v.connectedAt);
    } else if (v.state === 'connecting') {
      winApp.classList.add('is-connecting');
      powerBtn.disabled = false;
      powerTxt.textContent = 'Отменить';
      topStatus.textContent = `Подключение · ${cleanRouteTitle(v.activeRemark)}`;
      illumPill.textContent = 'Подключаю…';
      statusLabel.textContent = 'Запуск туннеля…';
      metaSep.hidden = true;
      timeEl.hidden = true;
      sessSep.hidden = true;
      sessEl.hidden = true;
    } else if (v.state === 'killswitch') {
      winApp.classList.add('is-ks');
      powerBtn.disabled = false;
      powerTxt.textContent = 'Снять Kill Switch';
      topStatus.textContent = 'KILL SWITCH · Утечка заблокирована';
      illumPill.textContent = 'Kill Switch';
      statusLabel.textContent = 'Сеть заблокирована после обрыва';
      metaSep.hidden = true;
      timeEl.hidden = true;
      sessSep.hidden = true;
      sessEl.hidden = true;
      showAlert(v.lastError || 'Kill Switch заблокировал сеть после обрыва.', 'err', 'Переподключить', () => window.avpn.connect(state.settings.selectedRemark));
    } else {
      powerBtn.disabled = false;
      powerTxt.textContent = 'Подключить';
      topStatus.textContent = v.state === 'error' ? 'Ошибка подключения' : 'Отключено';
      illumPill.textContent = 'Отключено';
      statusLabel.textContent = v.state === 'error' ? 'Подключение прервано' : 'Готов к подключению';
      metaSep.hidden = true;
      timeEl.hidden = true;
      sessSep.hidden = true;
      sessEl.hidden = true;
      setSpeedCell('tDown', '0.0');
      setSpeedCell('tUp', '0.0');
      timeEl.textContent = '00:00';
      sessEl.textContent = '0 МБ';
      state.sparkDown.fill(0);
      state.sparkUp.fill(0);
      renderSparkline();

      if (v.state === 'error' && v.lastError) {
        winApp.classList.add('is-err');
        if (v.lastError.startsWith('NEED_ADMIN:')) {
          if (state.platform === 'darwin') {
            showAlert(v.lastError.replace(/^NEED_ADMIN:\s*/, ''), 'warn', 'Включить Прокси', async () => {
              state.settings.mode = 'proxy';
              renderSettings();
              await window.avpn.updateSettings({ mode: 'proxy' });
              await window.avpn.connect(state.settings.selectedRemark);
            });
          } else if (state.canElevate) {
            showAlert('Для полного TUN-режима нужны права администратора Windows.', 'warn', 'Перезапустить от админа', safeElevateOrAuth);
          } else {
            showAlert('В Portable-версии TUN отключён ради безопасности — используйте Системный прокси или AirlinesVPN-Setup.exe.', 'warn', 'Включить Прокси', async () => {
              state.settings.mode = 'proxy';
              renderSettings();
              await window.avpn.updateSettings({ mode: 'proxy' });
              await window.avpn.connect(state.settings.selectedRemark);
            });
          }
        } else {
          showAlert(v.lastError, 'err');
        }
      }
    }
    renderFlightStrip();
  }

  function renderLogs() {
    const lb = document.getElementById('logBox');
    const items = state.logFilter === 'err'
      ? state.logs.filter((l) => /ошибк|error|fail|kill switch|завершился/i.test(l))
      : state.logs;
    if (!items.length) {
      lb.replaceChildren(el('div', 'log-line', 'Ожидание подключения...'));
      return;
    }
    const frag = document.createDocumentFragment();
    for (const line of items) {
      let cls = 'log-line';
      if (/ошибк|error|fail|kill switch/i.test(line)) cls += ' log-err';
      else if (/готов|поднят|включён|активны/i.test(line)) cls += ' log-ok';
      else if (/warn|смена сети|recovery/i.test(line)) cls += ' log-warn';
      frag.appendChild(el('div', cls, line));
    }
    lb.replaceChildren(frag);
    lb.scrollTop = lb.scrollHeight;
  }

  function renderScreenMode() {
    const hasSub = Boolean(state.sub && state.sub.profiles && state.sub.profiles.length);
    authScreen.classList.toggle('active', !hasSub);
    appShell.classList.toggle('active', hasSub);
    if (hasSub) {
      renderSubInfo();
      renderRoutes();
      renderSettings();
      renderVpnState(true);
    } else {
      checkClipboardForSub();
    }
  }

  async function checkClipboardForSub() {
    if (!window.avpn.detectClipboardSub) return;
    try {
      const res = await window.avpn.detectClipboardSub();
      const banner = document.getElementById('clipBanner');
      if (res && res.found && res.url) {
        clipDetectedUrl = res.url;
        banner.hidden = false;
      } else {
        clipDetectedUrl = '';
        banner.hidden = true;
      }
    } catch (_) {}
  }

  /* ===== NAVIGATION & SHORTCUTS ===== */
  function switchPane(target) {
    document.querySelectorAll('.nav-item').forEach((x) => x.classList.toggle('active', x.getAttribute('data-pane') === target));
    document.querySelectorAll('.pane').forEach((p) => p.classList.toggle('active', p.id === 'pane-' + target));
  }
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchPane(btn.getAttribute('data-pane')));
  });
  document.getElementById('btnSideRenew').addEventListener('click', () => switchPane('sub'));
  document.getElementById('btnGoRules').addEventListener('click', () => switchPane('rules'));
  const goAllBtn = document.getElementById('btnGoAllRoutes');
  if (goAllBtn) goAllBtn.addEventListener('click', () => switchPane('routes'));

  window.addEventListener('keydown', (e) => {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key >= '1' && e.key <= '5') {
      const map = ['flight', 'routes', 'rules', 'sub', 'settings'];
      switchPane(map[Number(e.key) - 1]);
    } else if (mod && e.key.toLowerCase() === 'f') {
      if (document.getElementById('pane-flight').classList.contains('active')) {
        document.getElementById('quickRouteSearch').focus();
      } else {
        switchPane('routes');
        document.getElementById('routeSearch').focus();
      }
    }
  });

  /* ===== TITLEBAR CONTROLS ===== */
  if (window.avpn.minimize) document.getElementById('btnMin').addEventListener('click', () => window.avpn.minimize());
  if (window.avpn.closeToTray) document.getElementById('btnClose').addEventListener('click', () => window.avpn.closeToTray());

  document.getElementById('btnThemeToggle').addEventListener('click', async () => {
    const next = resolveIsDark(state.settings.theme) ? 'light' : 'cockpit';
    state.settings.theme = next;
    renderSettings();
    try { await window.avpn.updateSettings({ theme: next }); } catch (_) {}
  });

  document.getElementById('btnCompactToggle').addEventListener('click', async () => {
    const next = !state.settings.compactMode;
    state.settings.compactMode = next;
    renderSettings();
    try { await window.avpn.setCompact(next); } catch (_) {}
  });

  document.querySelectorAll('[data-ext]').forEach((node) => {
    node.addEventListener('click', () => window.avpn.openExternal(node.getAttribute('data-ext')).catch(() => {}));
  });

  /* ===== AUTH SCREEN ===== */
  const subUrlInput = document.getElementById('subUrlInput');
  const authErr = document.getElementById('authErr');
  const authRecognized = document.getElementById('authRecognized');
  const importSteps = document.getElementById('importSteps');

  function updateInputRecognition() {
    const val = subUrlInput.value || '';
    const looksOfficial = /https:\/\/[a-z0-9.-]*(?:airlinesvpn\.com|addbestair\.com)\/[^\s]+/i.test(val)
      || /^airlinesvpn:\/\//i.test(val.trim());
    authRecognized.hidden = !looksOfficial;
  }
  subUrlInput.addEventListener('input', updateInputRecognition);

  document.getElementById('btnPasteSub').addEventListener('click', async () => {
    try {
      subUrlInput.value = (await window.avpn.readClipboard()).trim();
      updateInputRecognition();
      subUrlInput.focus();
    } catch (_) {}
  });

  function setImportStep(stepNum) {
    importSteps.hidden = stepNum === 0;
    importSteps.querySelectorAll('.imp-step').forEach((s) => {
      const n = Number(s.getAttribute('data-step'));
      s.classList.toggle('done', n < stepNum);
      s.classList.toggle('active', n === stepNum);
    });
  }

  async function doImport(urlOverride) {
    authErr.hidden = true;
    const btn = document.getElementById('btnImportSub');
    const txt = document.getElementById('btnImportTxt');
    btn.disabled = true;
    txt.textContent = 'Подключаю подписку...';
    setImportStep(1);
    try {
      setTimeout(() => { if (btn.disabled) setImportStep(2); }, 450);
      const res = await window.avpn.importSubscription(urlOverride || subUrlInput.value);
      setImportStep(3);
      state.sub = res.subscription;
      state.settings.selectedRemark = res.selectedRemark;
      showAlert(''); // Clear any previous tamper/error banner once re-authenticated cleanly!
      renderScreenMode();
      window.avpn.pingRoutes(state.sub.profiles.slice(0, 8).map((p) => p.remark)).then((p) => {
        Object.assign(state.pings, p);
        renderRoutes();
        renderFlightStrip();
      }).catch(() => {});
    } catch (e) {
      authErr.textContent = cleanIpcError(e);
      authErr.hidden = false;
    } finally {
      setImportStep(0);
      btn.disabled = false;
      txt.textContent = 'Подключить подписку';
    }
  }
  document.getElementById('btnImportSub').addEventListener('click', () => doImport());
  document.getElementById('btnClipImport').addEventListener('click', () => doImport(clipDetectedUrl));
  subUrlInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') doImport(); });

  /* ===== FLIGHT CONTROLS (BOTH CIRCLE & CONNECT BUTTON TOGGLE VPN) ===== */
  async function handlePowerToggle() {
    try {
      if (['connected', 'connecting', 'killswitch'].includes(state.vpn.state)) {
        await window.avpn.disconnect();
      } else {
        showAlert('');
        await window.avpn.connect(state.settings.selectedRemark);
      }
    } catch (e) {
      showAlert(cleanIpcError(e), 'err');
    }
  }
  powerBtn.addEventListener('click', handlePowerToggle);
  crestBtn.addEventListener('click', handlePowerToggle);

  document.getElementById('btnMaskIp').addEventListener('click', () => {
    state.maskIp = !state.maskIp;
    renderFlightStrip();
  });
  document.getElementById('btnCopyIp').addEventListener('click', () => {
    if (state.vpn.exitInfo && state.vpn.exitInfo.ip) {
      navigator.clipboard.writeText(state.vpn.exitInfo.ip).catch(() => {});
      showAlert(`IP ${state.vpn.exitInfo.ip} скопирован`, 'warn');
      setTimeout(() => showAlert(''), 1500);
    }
  });

  const modeTipEl = document.getElementById('modeTip');
  document.querySelectorAll('.mode-opt').forEach((btn) => {
    btn.addEventListener('mouseenter', () => {
      if (!modeTipEl) return;
      const tip = btn.getAttribute('data-tip') || '';
      if (tip) {
        modeTipEl.textContent = tip;
        modeTipEl.classList.add('show');
      }
    });
    btn.addEventListener('mouseleave', () => {
      if (modeTipEl) modeTipEl.classList.remove('show');
    });
    btn.addEventListener('focus', () => {
      if (!modeTipEl) return;
      const tip = btn.getAttribute('data-tip') || '';
      if (tip) {
        modeTipEl.textContent = tip;
        modeTipEl.classList.add('show');
      }
    });
    btn.addEventListener('blur', () => {
      if (modeTipEl) modeTipEl.classList.remove('show');
    });
    btn.addEventListener('click', async () => {
      const mode = btn.getAttribute('data-mode');
      if (mode === state.settings.mode) return;
      state.settings.mode = mode;
      renderSettings();
      if (mode === 'tun' && state.platform === 'win32' && !state.isAdmin) {
        if (state.canElevate) {
          showAlert('Выбран режим TUN. Перезапустите приложение от админа (текущий прокси не сбросится при отмене).', 'warn', 'Перезапустить от админа', safeElevateOrAuth);
        } else {
          showAlert('В Portable-версии TUN отключён ради безопасности — используйте Системный прокси или AirlinesVPN-Setup.exe.', 'warn');
        }
      } else {
        showAlert('');
      }
      try { await window.avpn.updateSettings({ mode }); } catch (e) { showAlert(cleanIpcError(e), 'err'); }
    });
  });

  /* ===== QUICK TOGGLES & SETTINGS BINDINGS ===== */
  async function toggleSetting(key) {
    if (key === 'autoLaunch' && state.isPortable) {
      showAlert('Автозапуск доступен только в установленной версии (AirlinesVPN-Setup.exe).', 'warn');
      return;
    }
    state.settings[key] = !state.settings[key];
    renderSettings();
    try { await window.avpn.updateSettings({ [key]: state.settings[key] }); } catch (e) { showAlert(cleanIpcError(e), 'err'); }
  }
  ['qtSplitRu', 'swSplitRu'].forEach((id) => document.getElementById(id).addEventListener('click', () => toggleSetting('splitRu')));
  ['qtKillSwitch', 'swKillSwitch'].forEach((id) => document.getElementById(id).addEventListener('click', () => toggleSetting('killSwitch')));
  document.getElementById('swBlockAds').addEventListener('click', () => toggleSetting('blockAds'));
  document.getElementById('swAllowLan').addEventListener('click', () => toggleSetting('allowLan'));
  document.getElementById('swAutoLaunch').addEventListener('click', () => toggleSetting('autoLaunch'));
  document.getElementById('swAutoConnect').addEventListener('click', () => toggleSetting('autoConnect'));
  document.getElementById('swMinTray').addEventListener('click', () => toggleSetting('minimizeToTray'));
  document.getElementById('swNotify').addEventListener('click', () => toggleSetting('notifications'));

  document.getElementById('qtAntiDpi').addEventListener('click', async () => {
    const next = state.settings.antiDpi === 'off' ? 'auto' : 'off';
    state.settings.antiDpi = next;
    renderSettings();
    try { await window.avpn.updateSettings({ antiDpi: next }); } catch (e) { showAlert(cleanIpcError(e), 'err'); }
  });

  document.getElementById('qtAdBlock').addEventListener('click', async () => {
    const active = state.settings.blockAds || state.settings.dnsPreset === 'adguard';
    const next = !active;
    state.settings.blockAds = next;
    state.settings.dnsPreset = next ? 'adguard' : 'auto';
    renderSettings();
    try { await window.avpn.updateSettings({ blockAds: next, dnsPreset: state.settings.dnsPreset }); } catch (e) { showAlert(cleanIpcError(e), 'err'); }
  });

  // Clicking anywhere on a Quick Protection tile toggles its switch smoothly
  document.querySelectorAll('.qt-tile[data-qt]').forEach((tile) => {
    tile.addEventListener('click', (ev) => {
      if (ev.target.closest('button')) return;
      const sw = document.getElementById(tile.getAttribute('data-qt'));
      if (sw) sw.click();
    });
  });

  document.querySelectorAll('#dnsPresetGrid .preset-tile').forEach((b) => {
    b.addEventListener('click', async () => {
      const dns = b.getAttribute('data-dns');
      state.settings.dnsPreset = dns;
      renderSettings();
      if (dns !== 'custom') {
        try { await window.avpn.updateSettings({ dnsPreset: dns }); } catch (e) { showAlert(cleanIpcError(e), 'err'); }
      }
    });
  });

  document.getElementById('btnSaveCustomDns').addEventListener('click', async () => {
    const val = document.getElementById('customDnsInput').value.trim();
    state.settings.customDns = val;
    try {
      await window.avpn.updateSettings({ dnsPreset: 'custom', customDns: val });
      showAlert('Пользовательский DNS сохранён', 'warn');
      setTimeout(() => showAlert(''), 1600);
    } catch (e) { showAlert(cleanIpcError(e), 'err'); }
  });

  document.querySelectorAll('#antiDpiSeg .seg-opt').forEach((b) => {
    b.addEventListener('click', async () => {
      state.settings.antiDpi = b.getAttribute('data-dpi');
      renderSettings();
      try { await window.avpn.updateSettings({ antiDpi: state.settings.antiDpi }); } catch (e) { showAlert(cleanIpcError(e), 'err'); }
    });
  });

  document.querySelectorAll('#themeSeg .seg-opt').forEach((b) => {
    b.addEventListener('click', async () => {
      state.settings.theme = b.getAttribute('data-theme-val');
      renderSettings();
      try { await window.avpn.updateSettings({ theme: state.settings.theme }); } catch (_) {}
    });
  });

  document.getElementById('btnCopyLan').addEventListener('click', function () {
    navigator.clipboard.writeText(document.getElementById('lanAddrText').textContent).catch(() => {});
    this.textContent = '✓ Скопировано';
    setTimeout(() => { this.textContent = 'Копировать'; }, 1500);
  });

  /* ===== CUSTOM DOMAIN RULES ===== */
  document.querySelectorAll('[data-rtab]').forEach((b) => {
    b.addEventListener('click', () => {
      state.ruleTab = b.getAttribute('data-rtab');
      document.querySelectorAll('[data-rtab]').forEach((x) => x.classList.toggle('active', x === b));
      renderRuleChips();
    });
  });

  async function addCustomRule() {
    const inp = document.getElementById('ruleDomainInput');
    const parts = (inp.value || '').split(/[\s,;]+/).map((s) => s.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '')).filter(Boolean);
    if (!parts.length) return;
    const next = [...new Set([...(state.settings[state.ruleTab] || []), ...parts])].slice(0, 100);
    state.settings[state.ruleTab] = next;
    inp.value = '';
    renderRuleChips();
    try { await window.avpn.updateSettings({ [state.ruleTab]: next }); } catch (e) { showAlert(cleanIpcError(e), 'err'); }
  }
  document.getElementById('btnAddRule').addEventListener('click', addCustomRule);
  document.getElementById('ruleDomainInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') addCustomRule(); });

  /* ===== ROUTES TOOLBAR: QUICK TABS, SEARCH, SORT, URL-TEST, AUTO-FASTEST ===== */
  document.querySelectorAll('[data-qmode]').forEach((b) => {
    b.addEventListener('click', () => {
      state.quickMode = b.getAttribute('data-qmode');
      document.querySelectorAll('[data-qmode]').forEach((x) => x.classList.toggle('active', x === b));
      renderRoutes();
    });
  });

  const quickSearchIn = document.getElementById('quickRouteSearch');
  const clearQuickSearchBtn = document.getElementById('btnClearQuickSearch');
  quickSearchIn.addEventListener('input', () => {
    state.quickQuery = quickSearchIn.value || '';
    clearQuickSearchBtn.hidden = !state.quickQuery;
    renderRoutes();
  });
  clearQuickSearchBtn.addEventListener('click', () => {
    quickSearchIn.value = '';
    state.quickQuery = '';
    clearQuickSearchBtn.hidden = true;
    renderRoutes();
  });

  const searchIn = document.getElementById('routeSearch');
  const clearSearchBtn = document.getElementById('btnClearSearch');
  searchIn.addEventListener('input', () => {
    state.filterQuery = searchIn.value || '';
    clearSearchBtn.hidden = !state.filterQuery;
    renderRoutes();
  });
  clearSearchBtn.addEventListener('click', () => {
    searchIn.value = '';
    state.filterQuery = '';
    clearSearchBtn.hidden = true;
    renderRoutes();
  });

  document.querySelectorAll('.chip-btn').forEach((b) => {
    b.addEventListener('click', () => {
      state.filterCat = b.getAttribute('data-cat');
      document.querySelectorAll('.chip-btn').forEach((x) => x.classList.toggle('active', x === b));
      renderRoutes();
    });
  });

  document.getElementById('routeSort').addEventListener('change', async (e) => {
    state.settings.sortBy = e.target.value;
    renderRoutes();
    try { await window.avpn.updateSettings({ sortBy: state.settings.sortBy }); } catch (_) {}
  });

  async function runUrlTest(btn, subset, autoPickFastest = false) {
    const orig = btn.textContent;
    btn.disabled = true;
    try {
      const res = await window.avpn.urlTestRoutes(subset);
      Object.assign(state.pings, res);
      state.pingMode = 'url';
      renderRoutes();
      renderVpnState(true);

      if (autoPickFastest) {
        let bestRemark = '';
        let bestMs = Infinity;
        for (const [rem, ms] of Object.entries(res)) {
          if (typeof ms === 'number' && ms > 0 && ms < bestMs) { bestMs = ms; bestRemark = rem; }
        }
        if (bestRemark) {
          state.settings.selectedRemark = bestRemark;
          await window.avpn.updateSettings({ selectedRemark: bestRemark });
          renderRoutes();
          renderFlightStrip();
          await window.avpn.connect(bestRemark);
          switchPane('flight');
        } else {
          showAlert('Не удалось определить быстрейший сервер — попробуйте «Автовыбор».', 'warn');
        }
      }
    } catch (e) {
      showAlert(cleanIpcError(e), 'err');
    } finally {
      btn.disabled = false;
      if (btn.querySelector('span')) btn.querySelector('span').textContent = orig.trim();
    }
  }
  document.getElementById('btnQuickUrlTest').addEventListener('click', function () {
    const list = ((state.sub && state.sub.profiles) || []).slice(0, 10).map((p) => p.remark);
    runUrlTest(this, list, false);
  });
  document.getElementById('btnUrlTestAll').addEventListener('click', function () { runUrlTest(this, null, false); });
  document.getElementById('btnAutoFastest').addEventListener('click', function () { runUrlTest(this, null, true); });

  async function doRefresh(btn) {
    btn.disabled = true;
    btn.classList.add('spinning');
    try {
      const res = await window.avpn.refreshSubscription();
      state.sub = res.subscription;
      state.settings.selectedRemark = res.selectedRemark;
      showAlert('');
      renderSubInfo();
      renderRoutes();
      renderFlightStrip();
    } catch (e) {
      showAlert(cleanIpcError(e), 'err');
    } finally {
      btn.disabled = false;
      btn.classList.remove('spinning');
    }
  }
  ['btnQuickRefreshSub', 'btnRefreshRoutes', 'btnRefreshSub', 'btnAlreadyPaid'].forEach((id) => {
    const node = document.getElementById(id);
    if (node) node.addEventListener('click', function () { doRefresh(this); });
  });

  document.getElementById('btnDismissExpiry').addEventListener('click', () => {
    state.expiryDismissed = true;
    document.getElementById('expiryBar').hidden = true;
  });

  /* ===== 2-CLICK LOGOUT CONFIRMATION ===== */
  const btnLogout = document.getElementById('btnLogout');
  const btnLogoutConfirm = document.getElementById('btnLogoutConfirm');
  const btnLogoutCancel = document.getElementById('btnLogoutCancel');
  btnLogout.addEventListener('click', () => {
    btnLogout.hidden = true;
    btnLogoutConfirm.hidden = false;
    btnLogoutCancel.hidden = false;
  });
  btnLogoutCancel.addEventListener('click', () => {
    btnLogout.hidden = false;
    btnLogoutConfirm.hidden = true;
    btnLogoutCancel.hidden = true;
  });
  btnLogoutConfirm.addEventListener('click', async () => {
    try {
      await window.avpn.logoutSubscription();
      state.sub = null;
      state.pings = Object.create(null);
      subUrlInput.value = '';
      btnLogout.hidden = false;
      btnLogoutConfirm.hidden = true;
      btnLogoutCancel.hidden = true;
      showAlert('');
      renderScreenMode();
    } catch (e) { showAlert(cleanIpcError(e), 'err'); }
  });

  /* ===== DIAGNOSTICS & LOGS ===== */
  document.getElementById('btnElevAdmin').addEventListener('click', safeElevateOrAuth);
  document.getElementById('btnFullDiag').addEventListener('click', async function () {
    this.disabled = true;
    this.textContent = 'Проверяю...';
    try {
      const d = await window.avpn.runFullDiagnostics();
      const setPill = (id, txt, ok) => {
        const node = document.getElementById(id);
        node.textContent = txt;
        node.parentElement.classList.toggle('ok', ok === true);
        node.parentElement.classList.toggle('bad', ok === false);
      };
      setPill('dpIp', d.exitInfo ? `${d.exitInfo.countryCode || ''} ${d.exitInfo.ip}` : (d.vpnState === 'connected' ? 'Не ответил' : 'VPN выкл'), Boolean(d.exitInfo));
      setPill('dpYt', d.youtube ? (d.youtube.ok ? `OK · ${d.youtube.ms} ms` : 'Недоступен') : 'Включите VPN', d.youtube ? d.youtube.ok : null);
      setPill('dpTg', d.telegram ? (d.telegram.ok ? `OK · ${d.telegram.ms} ms` : 'Недоступен') : 'Включите VPN', d.telegram ? d.telegram.ok : null);
      setPill('dpNet', `${d.isAdmin ? 'TUN OK' : 'Proxy'} · ${d.physicalInterface.split('(')[0].trim()}`, true);
    } catch (e) {
      showAlert(cleanIpcError(e), 'err');
    } finally {
      this.disabled = false;
      this.textContent = 'Проверить сеть';
    }
  });

  document.getElementById('btnExportSupport').addEventListener('click', async function () {
    this.disabled = true;
    try {
      await window.avpn.exportSupportReport();
      this.textContent = '✓ Отчёт в буфере';
      setTimeout(() => { this.textContent = 'Отчёт для поддержки'; }, 2200);
    } catch (e) { showAlert(cleanIpcError(e), 'err'); }
    finally { this.disabled = false; }
  });

  document.querySelectorAll('[data-logf]').forEach((b) => {
    b.addEventListener('click', () => {
      state.logFilter = b.getAttribute('data-logf');
      document.querySelectorAll('[data-logf]').forEach((x) => x.classList.toggle('active', x === b));
      renderLogs();
    });
  });

  document.getElementById('btnClearLogs').addEventListener('click', async () => {
    state.logs = [];
    renderLogs();
    try { await window.avpn.clearLogs(); } catch (_) {}
  });

  document.getElementById('btnCopyLogs').addEventListener('click', function () {
    navigator.clipboard.writeText(state.logs.join('\n')).catch(() => {});
    this.textContent = '✓ Скопировано';
    setTimeout(() => { this.textContent = 'Копировать'; }, 1600);
  });

  /* ===== IN-APP AUTO-UPDATER (ED25519 + SHA-256) ===== */
  let updateDismissed = false;
  let updateState = null;

  function renderUpdateState(u) {
    if (!u) return;
    updateState = u;
    const bar = document.getElementById('updateBar');
    const titleEl = document.getElementById('updateBarTitle');
    const subEl = document.getElementById('updateBarSub');
    const progEl = document.getElementById('updateBarProgress');
    const actBtn = document.getElementById('btnUpdateBarAct');
    const disBtn = document.getElementById('btnDismissUpdate');

    const rowTitle = document.getElementById('updRowTitle');
    const rowSub = document.getElementById('updRowSub');
    const rowBtn = document.getElementById('btnCheckUpdates');
    const rowBtnTxt = document.getElementById('btnCheckUpdatesTxt');
    const topPill = document.getElementById('btnTopUpdate');
    const topPillTxt = document.getElementById('topUpdateTxt');
    const navDot = document.getElementById('settingsUpdDot');

    rowTitle.textContent = `Обновление приложения (v${state.version})`;

    if (u.status === 'checking') {
      rowSub.textContent = 'Проверяю наличие новой версии (Ed25519)...';
      rowBtn.disabled = true;
      rowBtnTxt.textContent = 'Проверка...';
      return;
    }

    rowBtn.disabled = false;
    if (u.status === 'up-to-date') {
      rowSub.textContent = `У вас актуальная версия v${state.version} · Проверено только что`;
      rowBtnTxt.textContent = 'Проверить';
      bar.hidden = true;
      if (topPill) topPill.hidden = true;
      if (navDot) navDot.hidden = true;
      return;
    }
    if (u.status === 'error') {
      rowSub.textContent = u.error || 'Не удалось проверить обновления';
      rowBtnTxt.textContent = 'Повторить';
      if (bar && !bar.hidden) {
        subEl.textContent = u.error || 'Ошибка загрузки обновления';
        progEl.hidden = true;
        actBtn.disabled = false;
        actBtn.textContent = 'Повторить';
      }
      return;
    }

    if (['available', 'downloading', 'ready', 'installing'].includes(u.status)) {
      const showBar = u.mandatory || !updateDismissed || ['downloading', 'ready', 'installing'].includes(u.status);
      bar.hidden = !showBar;
      bar.classList.toggle('mandatory', Boolean(u.mandatory));
      disBtn.hidden = Boolean(u.mandatory) || ['downloading', 'installing'].includes(u.status);
      if (topPill) {
        topPill.hidden = false;
        topPill.classList.toggle('mandatory', Boolean(u.mandatory));
      }
      if (navDot) navDot.hidden = false;

      const notesTxt = (u.notes && u.notes.length) ? u.notes.join(' · ') : 'Исправления и улучшения стабильности';

      if (u.status === 'available') {
        titleEl.textContent = u.mandatory
          ? `Обязательное обновление безопасности v${u.version}`
          : `Доступно обновление AirlinesVPN v${u.version}`;
        subEl.textContent = `${notesTxt}${u.totalBytes ? ` · ${fmtBytes(u.totalBytes)}` : ''}`;
        progEl.hidden = true;
        actBtn.disabled = false;
        actBtn.textContent = 'Обновить сейчас';
        if (topPillTxt) topPillTxt.textContent = `↑ v${u.version}`;
        rowSub.textContent = `Доступна новая версия v${u.version} (подпись Ed25519 подтверждена)`;
        rowBtnTxt.textContent = `Обновить до v${u.version}`;
      } else if (u.status === 'downloading') {
        titleEl.textContent = `Загрузка AirlinesVPN v${u.version} — ${u.percent || 0}%`;
        subEl.textContent = u.totalBytes
          ? `${fmtBytes(u.downloadedBytes || 0)} из ${fmtBytes(u.totalBytes)} · проверка SHA-256`
          : 'Скачивание и проверка целостности...';
        progEl.hidden = false;
        progEl.value = Math.max(0, Math.min(100, Number(u.percent || 0)));
        actBtn.disabled = true;
        actBtn.textContent = `${u.percent || 0}%`;
        if (topPillTxt) topPillTxt.textContent = `↑ ${u.percent || 0}%`;
        rowSub.textContent = `Загрузка v${u.version}: ${u.percent || 0}%`;
        rowBtn.disabled = true;
        rowBtnTxt.textContent = `${u.percent || 0}%`;
      } else if (u.status === 'ready') {
        titleEl.textContent = `Обновление v${u.version} готово к установке (SHA-256 ✓)`;
        subEl.textContent = 'VPN мягко отключится, приложение обновится и перезапустится само';
        progEl.hidden = false;
        progEl.value = 100;
        actBtn.disabled = false;
        actBtn.textContent = 'Установить и перезапустить';
        if (topPillTxt) topPillTxt.textContent = '↑ Установить';
        rowSub.textContent = `v${u.version} скачана и проверена`;
        rowBtnTxt.textContent = 'Установить';
      } else if (u.status === 'installing') {
        titleEl.textContent = `Устанавливаю AirlinesVPN v${u.version}...`;
        subEl.textContent = 'Не закрывайте окно — приложение перезапустится автоматически';
        progEl.hidden = false;
        progEl.value = 100;
        actBtn.disabled = true;
        actBtn.textContent = 'Установка...';
        if (topPillTxt) topPillTxt.textContent = 'Установка…';
        rowBtn.disabled = true;
        rowBtnTxt.textContent = 'Установка...';
      }
    }
  }

  async function runOneClickUpdate() {
    if (!updateState) return;
    try {
      if (updateState.status === 'ready') {
        await window.avpn.installUpdate();
        return;
      }
      const res = await window.avpn.downloadUpdate();
      if (res && res.status === 'ready') {
        await window.avpn.installUpdate();
      }
    } catch (e) {
      showAlert(cleanIpcError(e), 'err');
    }
  }

  document.getElementById('btnUpdateBarAct').addEventListener('click', runOneClickUpdate);
  const topUpdateBtn = document.getElementById('btnTopUpdate');
  if (topUpdateBtn) {
    topUpdateBtn.addEventListener('click', () => {
      const bar = document.getElementById('updateBar');
      if (bar && bar.hidden && updateState && updateState.status === 'available') {
        updateDismissed = false;
        renderUpdateState(updateState);
        return;
      }
      runOneClickUpdate();
    });
  }
  document.getElementById('btnDismissUpdate').addEventListener('click', () => {
    updateDismissed = true;
    document.getElementById('updateBar').hidden = true;
  });
  document.getElementById('btnCheckUpdates').addEventListener('click', async () => {
    updateDismissed = false;
    if (updateState && (updateState.status === 'available' || updateState.status === 'ready')) {
      return runOneClickUpdate();
    }
    try {
      const res = await window.avpn.checkUpdates();
      renderUpdateState(res);
    } catch (e) {
      showAlert(cleanIpcError(e), 'err');
    }
  });
  if (window.avpn.onUpdateStatus) {
    window.avpn.onUpdateStatus((u) => renderUpdateState(u));
  }

  /* ===== MAIN PROCESS EVENTS ===== */
  window.avpn.onState((st) => {
    state.vpn = st;
    if (st.lanIp) state.lanIp = st.lanIp;
    renderVpnState();
  });
  window.avpn.onStats((sp) => {
    const down = Number(sp.downMbps || 0);
    const up = Number(sp.upMbps || 0);
    setSpeedCell('tDown', down.toFixed(1));
    setSpeedCell('tUp', up.toFixed(1));
    const tot = (sp.totalDown || 0) + (sp.totalUp || 0);
    document.getElementById('tSess').textContent = fmtBytes(tot);
    document.getElementById('stSession').textContent = `↓ ${fmtBytes(sp.totalDown || 0)} · ↑ ${fmtBytes(sp.totalUp || 0)}`;
    state.sparkDown.push(down);
    state.sparkDown.shift();
    state.sparkUp.push(up);
    state.sparkUp.shift();
    renderSparkline();
  });
  window.avpn.onLog((line) => {
    state.logs.push(line);
    if (state.logs.length > 260) state.logs.shift();
    renderLogs();
  });
  window.avpn.onSubUpdated((payload) => {
    if (payload && payload.subscription) {
      state.sub = payload.subscription;
      if (payload.selectedRemark) state.settings.selectedRemark = payload.selectedRemark;
    } else {
      state.sub = payload;
    }
    showAlert('');
    renderScreenMode();
  });
  window.avpn.onSubError((msg) => {
    if (authScreen.classList.contains('active')) {
      authErr.textContent = msg;
      authErr.hidden = false;
    } else {
      showAlert(msg, 'err');
    }
  });
  if (window.avpn.onSubImporting) {
    window.avpn.onSubImporting((active) => setImportStep(active ? 2 : 0));
  }

  /* Auto-check clipboard on focus when logged out; auto-refresh expired sub on focus! */
  window.addEventListener('focus', () => {
    if (authScreen.classList.contains('active')) {
      checkClipboardForSub();
    } else if (state.sub && (state.sub.stubWarning || fmtDays(state.sub.userinfo && state.sub.userinfo.expire).expired)) {
      window.avpn.refreshSubscription().then((res) => {
        state.sub = res.subscription;
        state.settings.selectedRemark = res.selectedRemark;
        renderSubInfo();
        renderRoutes();
      }).catch(() => {});
    }
  });

  /* ===== BOOTSTRAP ===== */
  window.avpn.getBootstrap().then(async (boot) => {
    state.platform = boot.platform || 'win32';
    state.arch = boot.arch || 'x64';
    state.isAdmin = Boolean(boot.isAdmin);
    state.serviceReady = Boolean(boot.serviceReady);
    state.helperReady = Boolean(boot.helperReady);
    state.isPortable = Boolean(boot.isPortable);
    state.canElevate = boot.canElevate !== false;
    state.lanIp = boot.lanIp || '127.0.0.1';
    state.version = boot.version || '2.1.0';
    state.settings = { ...state.settings, ...(boot.settings || {}) };
    state.sub = boot.subscription;
    state.vpn = boot.vpn || state.vpn;

    document.body.classList.toggle('os-mac', state.platform === 'darwin');
    document.body.classList.toggle('os-win', state.platform !== 'darwin');
    document.getElementById('authOsKicker').textContent = state.platform === 'darwin'
      ? 'Официальный клиент для macOS'
      : 'Официальный клиент для Windows';

    applyTheme(state.settings.theme);

    if (boot.tamperDetected) {
      showAlert('Обнаружено повреждение локального кэша подписки — выполните вход заново по ссылке из @AirlinesVPNbot.', 'err');
    }

    state.logs = await window.avpn.getLogs();
    renderLogs();
    renderScreenMode();
    if (boot.update) renderUpdateState(boot.update);

    if (state.sub && state.sub.profiles && state.sub.profiles.length) {
      window.avpn.pingRoutes(state.sub.profiles.slice(0, 8).map((p) => p.remark)).then((p) => {
        Object.assign(state.pings, p);
        renderRoutes();
        renderFlightStrip();
      }).catch(() => {});
    }
  }).catch((e) => showAlert(cleanIpcError(e), 'err'));
})();
