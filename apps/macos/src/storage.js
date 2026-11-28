'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DEFAULT_STATE = {
  subUrl: '',
  hwid: '',
  mode: 'tun',
  splitRu: true,
  blockAds: false,
  killSwitch: false,
  antiDpi: 'auto',
  dnsPreset: 'auto',
  customDns: '',
  allowLan: false,
  customProxy: [],
  customDirect: [],
  customBlock: [],
  favorites: [],
  sortBy: 'default',
  theme: 'light',
  compactMode: false,
  notifications: true,
  autoLaunch: false,
  autoConnect: false,
  minimizeToTray: true,
  selectedRemark: '',
  cachedSub: null,
  dirtyProxy: false,
  dirtyTun: false,
  dirtyKillSwitch: false,
  activeNetService: '',
  prevProxy: null,
  prevDns: null,
  addedHostRoutes: [],
};

class Storage {
  constructor(userDataDir) {
    this.dir = userDataDir;
    this.file = path.join(userDataDir, 'state.json');
    this.tamperDetected = false;
    this.data = this._load();
    this._ensureHwidFallback();
  }

  _load() {
    try {
      if (fs.existsSync(this.file)) {
        const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
        return { ...DEFAULT_STATE, ...raw };
      }
    } catch (_) {}
    return { ...DEFAULT_STATE };
  }

  _ensureHwidFallback() {
    if (!this.data.hwid) {
      this.data.hwid = crypto.randomBytes(16).toString('hex');
      this.save();
    }
  }

  save() {
    try {
      fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      try { fs.chmodSync(this.dir, 0o700); } catch (_) {}
      const toDisk = { ...this.data };
      if (toDisk.cachedSub && typeof toDisk.cachedSub === 'object') {
        const { url: _omit, ...restSub } = toDisk.cachedSub;
        toDisk.cachedSub = restSub;
      }

      const payload = JSON.stringify(toDisk, null, 2);
      const tmp = `${this.file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, payload, { encoding: 'utf8', mode: 0o600 });
      try { fs.chmodSync(tmp, 0o600); } catch (_) {}
      fs.renameSync(tmp, this.file);
    } catch (_) {}
  }

  get(key) {
    return this.data[key];
  }

  set(patch) {
    Object.assign(this.data, patch);
    this.save();
    return this.data;
  }

  getPublicSettings() {
    return {
      mode: this.data.mode,
      splitRu: Boolean(this.data.splitRu),
      blockAds: Boolean(this.data.blockAds),
      killSwitch: Boolean(this.data.killSwitch),
      antiDpi: this.data.antiDpi || 'auto',
      dnsPreset: this.data.dnsPreset || 'auto',
      customDns: String(this.data.customDns || ''),
      allowLan: Boolean(this.data.allowLan),
      customProxy: Array.isArray(this.data.customProxy) ? this.data.customProxy : [],
      customDirect: Array.isArray(this.data.customDirect) ? this.data.customDirect : [],
      customBlock: Array.isArray(this.data.customBlock) ? this.data.customBlock : [],
      favorites: Array.isArray(this.data.favorites) ? this.data.favorites : [],
      sortBy: this.data.sortBy || 'default',
      theme: this.data.theme || 'light',
      compactMode: Boolean(this.data.compactMode),
      notifications: this.data.notifications !== false,
      autoLaunch: Boolean(this.data.autoLaunch),
      autoConnect: Boolean(this.data.autoConnect),
      minimizeToTray: this.data.minimizeToTray !== false,
      selectedRemark: String(this.data.selectedRemark || ''),
    };
  }

  all() {
    return { ...this.data };
  }
}

module.exports = { Storage, DEFAULT_STATE };
