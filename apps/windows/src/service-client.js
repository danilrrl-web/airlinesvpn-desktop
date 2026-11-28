'use strict';

/**
 * Named Pipe IPC client for AirlinesVPNService.exe (\\.\pipe\AirlinesVPNService).
 * Allows unprivileged AirlinesVPN.exe UI to operate full WinTUN + NRPT DNS + Kill Switch
 * with ZERO UAC prompts after the 1-time Setup.exe installation!
 */

const net = require('net');

const PIPE_PATH = '\\\\.\\pipe\\AirlinesVPNService';

class ServiceClient {
  _send(cmd, params = {}, timeoutMs = 12000) {
    return new Promise((resolve, reject) => {
      const sock = net.connect(PIPE_PATH);
      let settled = false;
      let buf = '';
      const done = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { sock.destroy(); } catch (_) {}
        if (err) reject(err);
        else resolve(val);
      };
      const timer = setTimeout(() => done(new Error('Таймаут ответа фоновой службы AirlinesVPN')), timeoutMs);

      sock.on('connect', () => {
        sock.write(JSON.stringify({ cmd, params }) + '\n');
      });
      sock.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        const nl = buf.indexOf('\n');
        if (nl !== -1) {
          try {
            const resp = JSON.parse(buf.slice(0, nl));
            if (resp && resp.ok) done(null, resp.data || {});
            else done(new Error((resp && resp.error) || 'Ошибка фоновой службы AirlinesVPN'));
          } catch (e) {
            done(e);
          }
        }
      });
      sock.on('error', (err) => done(err));
    });
  }

  async ping() {
    try {
      return await this._send('ping', {}, 1500);
    } catch (_) {
      return null;
    }
  }

  async isAvailable() {
    const res = await this.ping();
    return Boolean(res && res.service === 'AirlinesVPNService');
  }

  async startTun(params) {
    return this._send('start_tun', params, 18000);
  }

  async stopTun(preserveKillSwitch = false) {
    try {
      await this._send('stop_tun', { preserveKillSwitch: Boolean(preserveKillSwitch) }, 8000);
      return true;
    } catch (_) {
      return false;
    }
  }

  async enableKillSwitch(excludeIps = []) {
    await this._send('killswitch_on', { excludeIps }, 8000);
    return true;
  }

  async disableKillSwitch() {
    try {
      await this._send('killswitch_off', {}, 6000);
      return true;
    } catch (_) {
      return false;
    }
  }

  async ensureLanRule(enable, ports = []) {
    try {
      await this._send('lan_rule', { enable: Boolean(enable), ports }, 6000);
      return true;
    } catch (_) {
      return false;
    }
  }

  async cleanupAll() {
    try {
      await this._send('cleanup_all', {}, 8000);
      return true;
    } catch (_) {
      return false;
    }
  }
}

module.exports = { ServiceClient, PIPE_PATH };
