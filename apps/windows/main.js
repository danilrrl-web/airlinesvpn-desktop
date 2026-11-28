'use strict';

// Hardening: prevent environment-variable TLS bypasses before any network call!
delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
delete process.env.NODE_EXTRA_CA_CERTS;

const path = require('path');
const { URL } = require('url');
const {
  app,
  BrowserWindow,
  Tray,
  Menu,
  nativeImage,
  ipcMain,
  shell,
  clipboard,
  powerMonitor,
  safeStorage,
  dialog,
  session,
  Notification,
  nativeTheme,
} = require('electron');

const { Storage } = require('./src/storage');
const subMod = require('./src/subscription');
const winNet = require('./src/win-net');
const { VpnEngine } = require('./src/vpn-engine');
const { AppUpdater } = require('./src/updater');

// Strict single-instance lock: second instance exits immediately without touching state/network!
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
  process.exit(0);
}

const ALLOWED_EXTERNAL_HOSTS = new Set([
  'airlinesvpn.com',
  'www.airlinesvpn.com',
  'tg.airlinesvpn.com',
  'app.airlinesvpn.com',
  'panel.airlinesvpn.com',
]);

let win = null;
let tray = null;
let storage = null;
let engine = null;
let updater = null;
let autoRefreshTimer = null;
let autoUpdateTimer = null;
let lastAutoUpdateCheckAt = 0;
let lastNotifiedUpdateVersion = '';
let quitPromise = null;
let isCleanupDone = false;
let isRendererReady = false;
let pendingDeepLink = '';

function isPortableBuild() {
  return Boolean(process.env.PORTABLE_EXECUTABLE_DIR);
}

function getBinDir() {
  return app.isPackaged
    ? path.join(process.resourcesPath, 'bin')
    : path.join(__dirname, 'bin');
}

function getIconPath() {
  return path.join(__dirname, 'build', 'icon.png');
}

/**
 * Strict URL allowlist for external browser links (no tg://, no arbitrary t.me channels, no userinfo).
 */
function parseSafeExternalUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  try {
    const u = new URL(rawUrl.trim());
    if (u.protocol !== 'https:') return null;
    if (u.username || u.password) return null;
    const host = u.hostname.toLowerCase();
    if (ALLOWED_EXTERNAL_HOSTS.has(host) || host.endsWith('.airlinesvpn.com')) {
      return u.toString();
    }
    if (host === 't.me' && /^\/AirlinesVPNbot(\/|$)/i.test(u.pathname)) {
      return u.toString();
    }
    return null;
  } catch (_) {
    return null;
  }
}

function assertLocalSender(event) {
  const frameUrl = event && event.senderFrame && event.senderFrame.url;
  if (!frameUrl || !frameUrl.startsWith('file://')) {
    throw new Error('Unauthorized IPC sender');
  }
}

function notifyUser(title, body) {
  if (!storage || storage.get('notifications') === false) return;
  try {
    if (Notification.isSupported()) {
      new Notification({ title: String(title), body: String(body), icon: getIconPath(), silent: true }).show();
    }
  } catch (_) {}
}

function sanitizeSubForRenderer(cached) {
  if (!cached) return null;
  return {
    fetchedAt: cached.fetchedAt,
    title: cached.title,
    announce: cached.announce,
    announceUrl: cached.announceUrl,
    updateIntervalHours: cached.updateIntervalHours,
    userinfo: cached.userinfo,
    antiDpi: cached.antiDpi || null,
    ed25519Verified: Boolean(cached.ed25519Verified),
    stubWarning: cached.stubWarning || '',
    profiles: (cached.profiles || []).map((p) => ({
      remark: p.remark,
      desc: p.desc,
      category: p.category,
      geoCode: subMod.detectGeoCode(p.remark, p.category),
      protocols: p.protocols || [],
      networks: p.networks || [],
      securities: p.securities || [],
      isBalancer: Boolean(p.isBalancer),
      isStub: Boolean(p.isStub),
    })),
  };
}

function extractDeepLink(argv) {
  for (const arg of argv || []) {
    if (typeof arg === 'string' && arg.toLowerCase().startsWith('airlinesvpn://')) {
      return arg;
    }
  }
  return '';
}

function gracefulQuit() {
  if (isCleanupDone) {
    app.quit();
    return Promise.resolve();
  }
  if (quitPromise) return quitPromise;
  clearInterval(autoRefreshTimer);
  quitPromise = (async () => {
    try { if (engine) await engine.disconnect(); } catch (_) {}
    isCleanupDone = true;
    app.quit();
  })();
  return quitPromise;
}

function applyWindowSize(compact) {
  if (!win || win.isDestroyed()) return;
  if (compact) {
    win.setMinimumSize(380, 580);
    win.setSize(410, 640, true);
  } else {
    win.setMinimumSize(900, 600);
    win.setSize(980, 650, true);
  }
}

function createWindow() {
  const isCompact = Boolean(storage.get('compactMode'));
  const theme = storage.get('theme') || 'light';
  const darkBg = theme === 'cockpit' || (theme === 'auto' && nativeTheme.shouldUseDarkColors);

  win = new BrowserWindow({
    width: isCompact ? 410 : 980,
    height: isCompact ? 640 : 650,
    minWidth: isCompact ? 380 : 900,
    minHeight: isCompact ? 580 : 600,
    frame: false,
    resizable: true,
    backgroundColor: darkBg ? '#081226' : '#FAFBFD',
    icon: getIconPath(),
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.webContents.setWindowOpenHandler(({ url }) => {
    const safe = parseSafeExternalUrl(url);
    if (safe) shell.openExternal(safe).catch(() => {});
    return { action: 'deny' };
  });

  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  win.webContents.once('did-finish-load', () => {
    isRendererReady = true;
    if (pendingDeepLink) {
      handleDeepLink(pendingDeepLink);
      pendingDeepLink = '';
    }
  });
  win.once('ready-to-show', () => {
    if (!process.argv.includes('--minimized')) {
      win.show();
    }
  });
  win.on('show', () => maybeAutoCheckUpdates());
  win.on('focus', () => maybeAutoCheckUpdates());

  win.on('close', (e) => {
    if (!quitPromise && !isCleanupDone && storage && storage.get('minimizeToTray')) {
      e.preventDefault();
      win.hide();
      return;
    }
    if (!isCleanupDone) {
      e.preventDefault();
      gracefulQuit();
    }
  });

  // Real Windows shutdown / restart / logoff hook (<150ms sync cleanup)
  win.on('session-end', () => {
    isCleanupDone = true;
    if (engine) engine.disconnectSyncForShutdown();
  });
}

function rebuildTrayMenu() {
  if (!tray || !engine) return;
  const st = engine.getStatus();
  const isConnected = st.state === 'connected';
  const cached = storage.get('cachedSub');
  const profiles = (cached && cached.profiles) || [];
  const favs = new Set(storage.get('favorites') || []);
  const selected = storage.get('selectedRemark') || '';

  const statusLine = st.state === 'killswitch'
    ? 'AirlinesVPN — KILL SWITCH АКТИВЕН'
    : isConnected
      ? `В полёте (${st.mode === 'tun' ? 'TUN' : 'Прокси'}): ${st.activeRemark}`
      : 'AirlinesVPN — Отключено';
  tray.setToolTip(statusLine);

  // Build quick route submenu (Favorites first, then top routes)
  const sortedQuick = [
    ...profiles.filter((p) => favs.has(p.remark)),
    ...profiles.filter((p) => !favs.has(p.remark)),
  ].slice(0, 10);

  const routeItems = sortedQuick.map((p) => ({
    label: `${favs.has(p.remark) ? '★ ' : ''}${p.remark}`,
    type: 'radio',
    checked: p.remark === selected,
    click: async () => {
      try {
        storage.set({ selectedRemark: p.remark });
        if (win && !win.isDestroyed()) {
          win.webContents.send('sub:updated', { subscription: sanitizeSubForRenderer(cached), selectedRemark: p.remark });
        }
        await connectSelected(p.remark);
      } catch (_) {}
    },
  }));

  const upd = updater ? updater.getState() : null;
  const updItem = upd && (upd.status === 'available' || upd.status === 'ready') && upd.version
    ? [{
      label: upd.status === 'ready'
        ? `⬆ Установить обновление v${upd.version}`
        : `⬆ Доступно обновление v${upd.version}`,
      click: () => { if (win) { win.show(); win.focus(); } },
    }]
    : [];

  const menu = Menu.buildFromTemplate([
    { label: statusLine, enabled: false },
    ...updItem,
    ...(st.exitInfo && st.exitInfo.ip ? [{
      label: `IP выхода: ${st.exitInfo.ip} (${st.exitInfo.countryCode || '—'}) — скопировать`,
      click: () => clipboard.writeText(st.exitInfo.ip),
    }] : []),
    { type: 'separator' },
    {
      label: 'Открыть AirlinesVPN',
      click: () => { if (win) { win.show(); win.focus(); } },
    },
    {
      label: st.state === 'killswitch' ? 'Снять Kill Switch и отключить' : (isConnected ? 'Отключить VPN' : 'Подключить VPN'),
      enabled: Boolean(profiles.length) || st.state === 'killswitch',
      click: async () => {
        try {
          if (isConnected || st.state === 'killswitch') await engine.disconnect();
          else await connectSelected();
        } catch (_) {}
      },
    },
    ...(routeItems.length ? [{ label: 'Быстрый маршрут', submenu: routeItems }] : []),
    {
      label: 'Режим подключения',
      submenu: [
        {
          label: 'TUN (все игры и ПК)',
          type: 'radio',
          checked: storage.get('mode') === 'tun',
          click: async () => {
            storage.set({ mode: 'tun' });
            if (isConnected && (await winNet.isAdmin())) await connectSelected();
            rebuildTrayMenu();
          },
        },
        {
          label: 'Системный прокси',
          type: 'radio',
          checked: storage.get('mode') === 'proxy',
          click: async () => {
            storage.set({ mode: 'proxy' });
            if (isConnected) await connectSelected();
            rebuildTrayMenu();
          },
        },
      ],
    },
    { type: 'separator' },
    { label: 'Выйти полностью', click: () => gracefulQuit() },
  ]);
  tray.setContextMenu(menu);
}

function createTray() {
  const icon = nativeImage.createFromPath(getIconPath()).resize({ width: 16, height: 16 });
  tray = new Tray(icon);
  tray.on('double-click', () => { if (win) { win.show(); win.focus(); } });
  tray.on('click', () => { if (win) { win.show(); win.focus(); } });
  rebuildTrayMenu();
}

async function connectSelected(remarkOverride) {
  const cached = storage.get('cachedSub');
  if (!cached || !cached.profiles || !cached.profiles.length) {
    throw new Error('Сначала добавьте ссылку подписки AirlinesVPN.');
  }
  const targetRemark = remarkOverride || storage.get('selectedRemark') || cached.profiles[0].remark;
  const profile = cached.profiles.find((p) => p.remark === targetRemark) || cached.profiles[0];
  storage.set({ selectedRemark: profile.remark });
  return engine.connect(profile, {
    mode: storage.get('mode'),
    splitRu: storage.get('splitRu'),
  });
}

function maybeAutoCheckUpdates(force = false) {
  if (!updater) return;
  const now = Date.now();
  if (!force && now - lastAutoUpdateCheckAt < 10 * 60 * 1000) return;
  lastAutoUpdateCheckAt = now;
  updater.checkForUpdates({ silent: true }).catch(() => {});
}

function scheduleAutoRefresh() {
  clearInterval(autoRefreshTimer);
  const cached = storage.get('cachedSub');
  const hours = (cached && cached.updateIntervalHours) || 4;
  autoRefreshTimer = setInterval(async () => {
    const url = storage.get('subUrl');
    if (!url) return;
    try {
      const fresh = await subMod.fetchSubscription(url, { fallbackHwid: storage.get('hwid') });
      const prevRemark = storage.get('selectedRemark');
      const keepRemark = fresh.profiles.some((p) => p.remark === prevRemark) ? prevRemark : fresh.profiles[0].remark;
      storage.set({ cachedSub: fresh, selectedRemark: keepRemark });
      if (win && !win.isDestroyed()) {
        win.webContents.send('sub:updated', {
          subscription: sanitizeSubForRenderer(fresh),
          selectedRemark: keepRemark,
        });
      }
      // Gentle expiry OS notification once when <= 3 days left
      const exp = fresh.userinfo && fresh.userinfo.expire;
      if (exp) {
        const days = Math.ceil((exp - Date.now() / 1000) / 86400);
        if (days > 0 && days <= 3) {
          notifyUser('Подписка скоро закончится', `Осталось ${days} дн. — продлите заранее в @AirlinesVPNbot.`);
        }
      }
    } catch (_) {}
  }, Math.max(1, hours) * 3600 * 1000);
}

async function handleDeepLink(rawLink) {
  try {
    const normalized = subMod.normalizeSubscriptionUrl(rawLink);
    const currentUrl = storage.get('subUrl');
    if (currentUrl && currentUrl !== normalized && win && !win.isDestroyed()) {
      win.show();
      win.focus();
      const res = await dialog.showMessageBox(win, {
        type: 'question',
        buttons: ['Заменить подписку', 'Отмена'],
        defaultId: 1,
        cancelId: 1,
        title: 'Новая подписка AirlinesVPN',
        message: 'Заменить текущую подключённую подписку AirlinesVPN на новую из ссылки?',
      });
      if (res.response !== 0) return;
    }

    if (win && !win.isDestroyed()) win.webContents.send('sub:importing', true);
    const sub = await subMod.fetchSubscription(normalized, { fallbackHwid: storage.get('hwid') });
    const prevRemark = storage.get('selectedRemark');
    const keepRemark = sub.profiles.some((p) => p.remark === prevRemark) ? prevRemark : sub.profiles[0].remark;
    storage.set({ subUrl: sub.url, cachedSub: sub, selectedRemark: keepRemark });
    scheduleAutoRefresh();
    if (win && !win.isDestroyed()) {
      win.show();
      win.focus();
      win.webContents.send('sub:importing', false);
      win.webContents.send('sub:updated', {
        subscription: sanitizeSubForRenderer(sub),
        selectedRemark: keepRemark,
      });
    }
    rebuildTrayMenu();
  } catch (err) {
    if (win && !win.isDestroyed()) {
      win.show();
      win.focus();
      win.webContents.send('sub:importing', false);
      win.webContents.send('sub:error', err.message || 'Не удалось загрузить подписку по ссылке.');
    }
  }
}

function sanitizeStringArray(arr, maxLen = 100) {
  if (!Array.isArray(arr)) return [];
  return [...new Set(arr.map((x) => String(x || '').trim()).filter((x) => x && x.length <= 180))].slice(0, maxLen);
}

function registerIpc() {
  ipcMain.handle('app:bootstrap', async (e) => {
    assertLocalSender(e);
    const [admin, serviceReady] = await Promise.all([
      winNet.isAdmin(),
      engine.service.isAvailable(),
    ]);
    const st = storage.all();
    return {
      version: app.getVersion(),
      platform: 'win32',
      arch: process.arch,
      isAdmin: admin || serviceReady,
      serviceReady,
      helperReady: admin || serviceReady,
      isPortable: isPortableBuild(),
      canElevate: winNet.isSafePathForElevation(process.execPath, app.isPackaged),
      tamperDetected: Boolean(storage.tamperDetected),
      lanIp: winNet.getLanIpv4(),
      settings: storage.getPublicSettings(),
      hasSubscription: Boolean(st.subUrl && st.cachedSub),
      subscription: sanitizeSubForRenderer(st.cachedSub),
      vpn: engine.getStatus(),
      update: updater ? updater.getState() : null,
    };
  });

  ipcMain.on('win:minimize', (e) => { assertLocalSender(e); if (win) win.minimize(); });
  ipcMain.on('win:close', (e) => {
    assertLocalSender(e);
    if (storage.get('minimizeToTray') && win) win.hide();
    else gracefulQuit();
  });
  ipcMain.on('win:quit', (e) => { assertLocalSender(e); gracefulQuit(); });

  ipcMain.handle('win:setCompact', (e, compact) => {
    assertLocalSender(e);
    const val = Boolean(compact);
    storage.set({ compactMode: val });
    applyWindowSize(val);
    return val;
  });

  ipcMain.handle('win:setThemeBg', (e, isDark) => {
    assertLocalSender(e);
    if (win && !win.isDestroyed()) {
      win.setBackgroundColor(isDark ? '#081226' : '#FAFBFD');
    }
  });

  ipcMain.handle('app:openExternal', async (e, url) => {
    assertLocalSender(e);
    const safe = parseSafeExternalUrl(url);
    if (!safe) throw new Error('Переход на этот адрес заблокирован политикой безопасности.');
    await shell.openExternal(safe);
  });

  ipcMain.handle('app:readClipboard', (e) => {
    assertLocalSender(e);
    return clipboard.readText() || '';
  });

  ipcMain.handle('app:detectClipboardSub', (e) => {
    assertLocalSender(e);
    try {
      const text = clipboard.readText() || '';
      if (!text || text.length > 4000) return { found: false };
      const normalized = subMod.normalizeSubscriptionUrl(text);
      return { found: true, url: normalized };
    } catch (_) {
      return { found: false };
    }
  });

  ipcMain.handle('app:relaunchAsAdmin', async (e) => {
    assertLocalSender(e);
    if (!winNet.isSafePathForElevation(process.execPath, app.isPackaged)) {
      throw new Error('Для TUN-режима с правами администратора используйте установленную версию AirlinesVPN-Setup.exe (в Program Files), а не Portable из временной папки.');
    }
    const baseArgs = app.isPackaged ? [] : [path.resolve(__dirname)];
    const args = [...baseArgs, `--elevated-handoff=${process.pid}`];
    app.releaseSingleInstanceLock();
    try {
      await winNet.relaunchAsAdmin(process.execPath, args);
    } catch (_) {
      app.requestSingleInstanceLock();
      throw new Error('Запуск от имени администратора отменён пользователем.');
    }
    try { await engine.disconnect(); } catch (_) {}
    isCleanupDone = true;
    app.exit(0);
    return true;
  });

  ipcMain.handle('app:fullDiagnostics', async (e) => {
    assertLocalSender(e);
    return engine.runFullDiagnostics();
  });

  ipcMain.handle('app:exportSupportReport', async (e) => {
    assertLocalSender(e);
    const diag = await engine.runFullDiagnostics();
    const s = storage.getPublicSettings();
    const lines = [
      `=== AirlinesVPN Desktop Support Report ===`,
      `Version: ${app.getVersion()} (win32 ${process.arch}, portable=${isPortableBuild()})`,
      `Time: ${new Date().toISOString()}`,
      `Admin/TUN: ${diag.isAdmin} | Mode: ${s.mode} | SplitRU: ${s.splitRu} | AntiDPI: ${s.antiDpi} | DNS: ${s.dnsPreset} | KS: ${s.killSwitch}`,
      `NIC: ${diag.physicalInterface} | SysProxy: ${diag.systemProxy}`,
      `VPN State: ${diag.vpnState} | Active: ${diag.activeRemark || 'none'}`,
      `Exit IP: ${diag.exitInfo ? `${diag.exitInfo.countryCode} ${diag.exitInfo.city} (${diag.exitInfo.ip})` : 'n/a'}`,
      `Checks: YouTube=${diag.youtube ? `${diag.youtube.ok}(${diag.youtube.ms}ms)` : 'n/a'} | Telegram=${diag.telegram ? `${diag.telegram.ok}(${diag.telegram.ms}ms)` : 'n/a'} | OpenAI=${diag.openai ? `${diag.openai.ok}(${diag.openai.ms}ms)` : 'n/a'}`,
      `--- Recent Redacted Logs (last 80 lines) ---`,
      ...engine.getLogs().slice(-80),
    ];
    const report = lines.join('\n');
    clipboard.writeText(report);
    return { copied: true, lines: lines.length };
  });

  ipcMain.handle('sub:import', async (e, rawUrl) => {
    assertLocalSender(e);
    const sub = await subMod.fetchSubscription(rawUrl, { fallbackHwid: storage.get('hwid') });
    const prevRemark = storage.get('selectedRemark');
    const keepRemark = sub.profiles.some((p) => p.remark === prevRemark) ? prevRemark : sub.profiles[0].remark;
    storage.tamperDetected = false;
    storage.set({ subUrl: sub.url, cachedSub: sub, selectedRemark: keepRemark });
    scheduleAutoRefresh();
    rebuildTrayMenu();
    return { subscription: sanitizeSubForRenderer(sub), selectedRemark: keepRemark };
  });

  ipcMain.handle('sub:refresh', async (e) => {
    assertLocalSender(e);
    const url = storage.get('subUrl');
    if (!url) throw new Error('Подписка не подключена');
    const sub = await subMod.fetchSubscription(url, { fallbackHwid: storage.get('hwid') });
    const prevRemark = storage.get('selectedRemark');
    const keepRemark = sub.profiles.some((p) => p.remark === prevRemark) ? prevRemark : sub.profiles[0].remark;
    storage.tamperDetected = false;
    storage.set({ cachedSub: sub, selectedRemark: keepRemark });
    scheduleAutoRefresh();
    rebuildTrayMenu();
    return { subscription: sanitizeSubForRenderer(sub), selectedRemark: keepRemark };
  });

  ipcMain.handle('sub:logout', async (e) => {
    assertLocalSender(e);
    await engine.disconnect();
    storage.set({ subUrl: '', subUrlEnc: '', cachedSub: null, cachedSubEnc: '', cachedSubSeal: '', selectedRemark: '' });
    clearInterval(autoRefreshTimer);
    rebuildTrayMenu();
    return true;
  });

  ipcMain.handle('sub:ping', async (e, remarks) => {
    assertLocalSender(e);
    const cached = storage.get('cachedSub');
    if (!cached || !cached.profiles) return {};
    const list = Array.isArray(remarks) && remarks.length
      ? cached.profiles.filter((p) => remarks.includes(p.remark))
      : cached.profiles;
    const out = Object.create(null);
    let i = 0;
    async function worker() {
      while (i < list.length) {
        const p = list[i++];
        out[p.remark] = await subMod.measureProfilePing(p);
      }
    }
    await Promise.all(Array.from({ length: Math.min(6, list.length) }, worker));
    return { ...out };
  });

  ipcMain.handle('sub:urlTest', async (e, remarks) => {
    assertLocalSender(e);
    const cached = storage.get('cachedSub');
    if (!cached || !cached.profiles) return {};
    const list = Array.isArray(remarks) && remarks.length
      ? cached.profiles.filter((p) => remarks.includes(p.remark))
      : cached.profiles;
    const res = await engine.urlTestProfiles(list);
    return { ...res };
  });

  ipcMain.handle('vpn:connect', async (e, remark) => {
    assertLocalSender(e);
    return connectSelected(remark);
  });
  ipcMain.handle('vpn:disconnect', async (e) => {
    assertLocalSender(e);
    return engine.disconnect();
  });
  ipcMain.handle('vpn:exitInfo', async (e) => {
    assertLocalSender(e);
    return engine.fetchExitInfo();
  });
  ipcMain.handle('vpn:logs', async (e) => {
    assertLocalSender(e);
    return engine.getLogs();
  });
  ipcMain.handle('vpn:clearLogs', async (e) => {
    assertLocalSender(e);
    engine.clearLogs();
    return true;
  });

  ipcMain.handle('settings:update', async (e, patch) => {
    assertLocalSender(e);
    if (!patch || typeof patch !== 'object') return storage.getPublicSettings();
    const allowed = {};
    if (patch.mode === 'tun' || patch.mode === 'proxy') allowed.mode = patch.mode;
    if (typeof patch.splitRu === 'boolean') allowed.splitRu = patch.splitRu;
    if (typeof patch.blockAds === 'boolean') allowed.blockAds = patch.blockAds;
    if (typeof patch.killSwitch === 'boolean') allowed.killSwitch = patch.killSwitch;
    if (['auto', 'fragment', 'off'].includes(patch.antiDpi)) allowed.antiDpi = patch.antiDpi;
    if (['auto', 'adguard', 'cloudflare-doh', 'google', 'quad9', 'custom'].includes(patch.dnsPreset)) allowed.dnsPreset = patch.dnsPreset;
    if (typeof patch.customDns === 'string') allowed.customDns = patch.customDns.trim().slice(0, 180);
    if (typeof patch.allowLan === 'boolean') allowed.allowLan = patch.allowLan;
    if (Array.isArray(patch.customProxy)) allowed.customProxy = sanitizeStringArray(patch.customProxy);
    if (Array.isArray(patch.customDirect)) allowed.customDirect = sanitizeStringArray(patch.customDirect);
    if (Array.isArray(patch.customBlock)) allowed.customBlock = sanitizeStringArray(patch.customBlock);
    if (Array.isArray(patch.favorites)) allowed.favorites = sanitizeStringArray(patch.favorites, 60);
    if (['default', 'ping', 'name'].includes(patch.sortBy)) allowed.sortBy = patch.sortBy;
    if (['auto', 'light', 'cockpit'].includes(patch.theme)) allowed.theme = patch.theme;
    if (typeof patch.compactMode === 'boolean') allowed.compactMode = patch.compactMode;
    if (typeof patch.notifications === 'boolean') allowed.notifications = patch.notifications;
    if (typeof patch.autoLaunch === 'boolean') allowed.autoLaunch = isPortableBuild() ? false : patch.autoLaunch;
    if (typeof patch.autoConnect === 'boolean') allowed.autoConnect = patch.autoConnect;
    if (typeof patch.minimizeToTray === 'boolean') allowed.minimizeToTray = patch.minimizeToTray;
    if (typeof patch.selectedRemark === 'string') allowed.selectedRemark = patch.selectedRemark.slice(0, 160);

    storage.set(allowed);

    if ('compactMode' in allowed) applyWindowSize(allowed.compactMode);

    if ('autoLaunch' in allowed && app.isPackaged && !isPortableBuild()) {
      app.setLoginItemSettings({
        openAtLogin: Boolean(allowed.autoLaunch),
        args: ['--minimized'],
      });
    }

    if ('allowLan' in allowed && !allowed.allowLan) {
      if (await engine.service.isAvailable()) engine.service.ensureLanRule(false, []).catch(() => {});
      else winNet.ensureLanFirewallRule(false, []).catch(() => {});
    }

    const networkKeys = ['mode', 'splitRu', 'blockAds', 'antiDpi', 'dnsPreset', 'customDns', 'allowLan', 'customProxy', 'customDirect', 'customBlock'];
    const needsReconnect = networkKeys.some((k) => k in allowed) && engine.getStatus().state === 'connected';
    if (needsReconnect) {
      const wantMode = storage.get('mode');
      const tunCapable = wantMode === 'tun'
        ? ((await engine.service.isAvailable()) || (await winNet.isAdmin()))
        : true;
      if (wantMode === 'proxy' || tunCapable) {
        await connectSelected(storage.get('selectedRemark'));
      }
    }

    rebuildTrayMenu();
    return storage.getPublicSettings();
  });

  // In-app Ed25519-signed Auto-Updater IPC
  ipcMain.handle('update:check', async (e) => {
    assertLocalSender(e);
    return updater.checkForUpdates({ silent: false });
  });
  ipcMain.handle('update:download', async (e) => {
    assertLocalSender(e);
    return updater.downloadUpdate();
  });
  ipcMain.handle('update:install', async (e) => {
    assertLocalSender(e);
    const admin = await winNet.isAdmin();
    await updater.installAndRestart({ isAdmin: admin });
    isCleanupDone = true;
    app.releaseSingleInstanceLock();
    app.exit(0);
    return true;
  });
}

app.on('second-instance', (_event, argv) => {
  if (win) {
    if (win.isMinimized()) win.restore();
    win.show();
    win.focus();
  }
  const link = extractDeepLink(argv);
  if (link) handleDeepLink(link);
});

app.whenReady().then(async () => {
  // Deny ALL browser permission requests (camera, mic, geolocation, notifications-web, usb, etc.)
  session.defaultSession.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));

  // Register custom protocol inside whenReady()
  if (process.defaultApp && process.argv.length >= 2) {
    app.setAsDefaultProtocolClient('airlinesvpn', process.execPath, [path.resolve(process.argv[1])]);
  } else {
    app.setAsDefaultProtocolClient('airlinesvpn');
  }

  // Wait cleanly for previous non-elevated PID on UAC handoff
  const handoffArg = process.argv.find((a) => String(a).startsWith('--elevated-handoff='));
  if (handoffArg) {
    const oldPid = Number(handoffArg.split('=')[1] || 0);
    if (oldPid > 0) {
      const deadline = Date.now() + 8000;
      while (Date.now() < deadline) {
        try { process.kill(oldPid, 0); await new Promise((r) => setTimeout(r, 150)); } catch (_) { break; }
      }
    }
  }

  storage = new Storage(app.getPath('userData'), { safeStorage });
  engine = new VpnEngine({
    binDir: getBinDir(),
    runtimeDir: path.join(app.getPath('userData'), 'runtime'),
    storage,
    isPackaged: app.isPackaged,
  });

  await engine.recoverIfDirty();

  updater = new AppUpdater({
    currentVersion: app.getVersion(),
    userDataDir: app.getPath('userData'),
    isPortable: isPortableBuild(),
    getVpnSocksPort: () => {
      const st = engine.getStatus();
      return st.state === 'connected' && st.ports ? st.ports.socks : 0;
    },
    onBeforeInstall: async () => {
      clearInterval(autoRefreshTimer);
      clearInterval(autoUpdateTimer);
      try { await engine.disconnect(); } catch (_) {}
    },
  });
  updater.on('status', (u) => {
    if (win && !win.isDestroyed()) win.webContents.send('update:status', u);
    rebuildTrayMenu();
    if (u.status === 'available' && u.version && u.version !== lastNotifiedUpdateVersion) {
      lastNotifiedUpdateVersion = u.version;
      notifyUser(
        u.mandatory ? `Обязательное обновление v${u.version}` : `Доступно обновление v${u.version}`,
        'Откройте AirlinesVPN и нажмите «Обновить сейчас» — без ручной переустановки.'
      );
    }
  });
  setTimeout(() => maybeAutoCheckUpdates(true), 5000);
  autoUpdateTimer = setInterval(() => maybeAutoCheckUpdates(true), 30 * 60 * 1000);

  engine.on('state', (st) => {
    if (win && !win.isDestroyed()) win.webContents.send('vpn:state', st);
    rebuildTrayMenu();
  });
  engine.on('stats', (sp) => {
    if (win && !win.isDestroyed()) win.webContents.send('vpn:stats', sp);
  });
  engine.on('log', (line) => {
    if (win && !win.isDestroyed()) win.webContents.send('vpn:log', line);
  });
  engine.on('notify', ({ title, body }) => notifyUser(title, body));

  pendingDeepLink = extractDeepLink(process.argv);
  registerIpc();
  createWindow();
  createTray();
  scheduleAutoRefresh();

  if (storage.needsMigrationRefresh && storage.get('subUrl')) {
    const migrateUrl = storage.get('subUrl');
    subMod.fetchSubscription(migrateUrl, { fallbackHwid: storage.get('hwid') }).then((fresh) => {
      const prevRemark = storage.get('selectedRemark');
      const keepRemark = fresh.profiles.some((p) => p.remark === prevRemark) ? prevRemark : fresh.profiles[0].remark;
      storage.needsMigrationRefresh = false;
      storage.tamperDetected = false;
      storage.set({ cachedSub: fresh, selectedRemark: keepRemark });
      scheduleAutoRefresh();
      rebuildTrayMenu();
      if (win && !win.isDestroyed()) {
        win.webContents.send('sub:updated', {
          subscription: sanitizeSubForRenderer(fresh),
          selectedRemark: keepRemark,
        });
      }
    }).catch(() => {});
  }

  if (storage.get('autoConnect') && storage.get('cachedSub')) {
    connectSelected().catch(() => {});
  }

  powerMonitor.on('resume', () => {
    if (engine && engine.getStatus().state === 'connected' && engine.getStatus().mode === 'tun') {
      setTimeout(() => {
        if (engine && engine.getStatus().state === 'connected') {
          connectSelected(storage.get('selectedRemark')).catch(() => {});
        }
      }, 2500);
    }
  });

  powerMonitor.on('shutdown', () => {
    isCleanupDone = true;
    if (engine) engine.disconnectSyncForShutdown();
  });
});

app.on('before-quit', (e) => {
  if (!isCleanupDone) {
    e.preventDefault();
    gracefulQuit();
  }
});

app.on('window-all-closed', () => {
  if (!storage || !storage.get('minimizeToTray')) {
    gracefulQuit();
  }
});
