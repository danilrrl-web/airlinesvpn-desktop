'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const brandCrypto = require('./brand-crypto');

const DEFAULT_STATE = {
  subUrl: '',
  subUrlEnc: '',
  cachedSubEnc: '',
  sealKeyEnc: '',
  cachedSubSeal: '',
  hwid: '',
  // Core VPN & Security settings (Portable defaults to zero-admin System Proxy; Setup defaults to zero-UAC TUN Service!)
  mode: process.env.PORTABLE_EXECUTABLE_DIR ? 'proxy' : 'tun', // 'tun' | 'proxy'
  splitRu: true,
  blockAds: false,
  killSwitch: false,
  antiDpi: 'auto', // 'auto' | 'fragment' | 'off'
  dnsPreset: 'auto', // 'auto' | 'adguard' | 'cloudflare-doh' | 'google' | 'quad9' | 'custom'
  customDns: '',
  allowLan: false,
  customProxy: [],
  customDirect: [],
  customBlock: [],
  // UX & Routes settings
  favorites: [],
  sortBy: 'default', // 'default' | 'ping' | 'name'
  theme: 'light', // 'auto' | 'light' | 'cockpit'
  compactMode: false,
  notifications: true,
  autoLaunch: false,
  autoConnect: false,
  minimizeToTray: true,
  selectedRemark: '',
  cachedSub: null,
  // Crash recovery state
  dirtyProxy: false,
  dirtyTun: false,
  dirtyKillSwitch: false,
  prevProxy: null,
  addedHostRoutes: [],
};

function sleepSync(ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    // brief backoff for AV file lock on Windows renameSync
  }
}

class Storage {
  constructor(userDataDir, opts = {}) {
    this.dir = userDataDir;
    this.file = path.join(userDataDir, 'state.json');
    this.safeStorage = opts.safeStorage || null;
    this._sealKeyHex = '';
    this.tamperDetected = false;
    this.needsMigrationRefresh = false;
    this.data = this._load();
    this._ensureIds();
  }

  _canEncrypt() {
    try {
      return Boolean(this.safeStorage && this.safeStorage.isEncryptionAvailable());
    } catch (_) {
      return false;
    }
  }

  _load() {
    try {
      if (fs.existsSync(this.file)) {
        const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
        const merged = { ...DEFAULT_STATE, ...raw };

        if (this._canEncrypt()) {
          // 1. Recover or create DPAPI-protected seal key
          if (merged.sealKeyEnc) {
            try {
              this._sealKeyHex = this.safeStorage.decryptString(Buffer.from(merged.sealKeyEnc, 'base64'));
            } catch (_) {
              this._sealKeyHex = '';
            }
          }
          // 2. Decrypt subUrl
          if (merged.subUrlEnc) {
            try {
              merged.subUrl = this.safeStorage.decryptString(Buffer.from(merged.subUrlEnc, 'base64'));
            } catch (_) {
              merged.subUrl = '';
            }
          }
          // 3. Decrypt & HMAC-verify entire cachedSub (fail-closed against local state.json tampering!)
          if (merged.cachedSubEnc) {
            try {
              const jsonStr = this.safeStorage.decryptString(Buffer.from(merged.cachedSubEnc, 'base64'));
              if (!this._sealKeyHex || !merged.cachedSubSeal || !brandCrypto.verifyHmacSeal(this._sealKeyHex, jsonStr, merged.cachedSubSeal)) {
                this.tamperDetected = true;
                merged.cachedSub = null;
                merged.cachedSubEnc = '';
                merged.cachedSubSeal = '';
              } else {
                merged.cachedSub = JSON.parse(jsonStr);
              }
            } catch (_) {
              this.tamperDetected = true;
              merged.cachedSub = null;
              merged.cachedSubEnc = '';
              merged.cachedSubSeal = '';
            }
          } else if (merged.cachedSub) {
            // Fail-closed: NEVER trust unsealed plaintext cachedSub when DPAPI is active!
            // If this is a clean v1.0 -> v2.x upgrade (valid DPAPI subUrlEnc decrypted, no sealKeyEnc yet),
            // drop the old plaintext cache and silently auto-refresh from the official subUrl instead of showing a false tamper alarm.
            merged.cachedSub = null;
            if (!merged.sealKeyEnc && merged.subUrlEnc && merged.subUrl) {
              this.needsMigrationRefresh = true;
            } else {
              this.tamperDetected = true;
            }
          }
        }
        return merged;
      }
    } catch (_) {}
    return { ...DEFAULT_STATE };
  }

  _ensureIds() {
    let changed = false;
    if (!this.data.hwid) {
      this.data.hwid = crypto.randomBytes(16).toString('hex');
      changed = true;
    }
    if (!this._sealKeyHex) {
      this._sealKeyHex = crypto.randomBytes(32).toString('hex');
      changed = true;
    }
    if (changed) this.save();
  }

  save() {
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      const toDisk = { ...this.data };

      // Strip duplicated subUrl from cachedSub before saving/encrypting
      let cleanCachedSub = null;
      if (toDisk.cachedSub && typeof toDisk.cachedSub === 'object') {
        const { url: _omit, ...restSub } = toDisk.cachedSub;
        cleanCachedSub = restSub;
      }

      if (this._canEncrypt()) {
        try {
          toDisk.sealKeyEnc = this.safeStorage.encryptString(this._sealKeyHex).toString('base64');
        } catch (_) {}

        if (toDisk.subUrl) {
          try {
            toDisk.subUrlEnc = this.safeStorage.encryptString(String(toDisk.subUrl)).toString('base64');
            toDisk.subUrl = '';
          } catch (_) {
            toDisk.subUrlEnc = '';
          }
        } else {
          toDisk.subUrlEnc = '';
        }

        if (cleanCachedSub) {
          try {
            const subJson = JSON.stringify(cleanCachedSub);
            toDisk.cachedSubEnc = this.safeStorage.encryptString(subJson).toString('base64');
            toDisk.cachedSubSeal = brandCrypto.hmacSeal(this._sealKeyHex, subJson);
            toDisk.cachedSub = null; // ZERO plaintext Xray keys/UUIDs in Windows state.json!
          } catch (_) {
            toDisk.cachedSub = cleanCachedSub;
          }
        } else {
          toDisk.cachedSubEnc = '';
          toDisk.cachedSubSeal = '';
          toDisk.cachedSub = null;
        }
      } else {
        toDisk.cachedSub = cleanCachedSub;
        toDisk.subUrlEnc = '';
        toDisk.cachedSubEnc = '';
      }

      const payload = JSON.stringify(toDisk, null, 2);
      const tmp = `${this.file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, payload, 'utf8');

      for (let attempt = 0; attempt < 5; attempt++) {
        try {
          fs.renameSync(tmp, this.file);
          return;
        } catch (err) {
          if (attempt < 4 && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES')) {
            sleepSync(40 * (attempt + 1));
          } else {
            try { fs.writeFileSync(this.file, payload, 'utf8'); } catch (_) {}
            try { fs.unlinkSync(tmp); } catch (_) {}
            return;
          }
        }
      }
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
