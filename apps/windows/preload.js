'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('avpn', {
  // App & window controls
  getBootstrap: () => ipcRenderer.invoke('app:bootstrap'),
  minimize: () => ipcRenderer.send('win:minimize'),
  closeToTray: () => ipcRenderer.send('win:close'),
  quitApp: () => ipcRenderer.send('win:quit'),
  setCompact: (compact) => ipcRenderer.invoke('win:setCompact', compact),
  setThemeBg: (isDark) => ipcRenderer.invoke('win:setThemeBg', isDark),
  openExternal: (url) => ipcRenderer.invoke('app:openExternal', url),
  readClipboard: () => ipcRenderer.invoke('app:readClipboard'),
  detectClipboardSub: () => ipcRenderer.invoke('app:detectClipboardSub'),
  relaunchAsAdmin: () => ipcRenderer.invoke('app:relaunchAsAdmin'),
  runFullDiagnostics: () => ipcRenderer.invoke('app:fullDiagnostics'),
  exportSupportReport: () => ipcRenderer.invoke('app:exportSupportReport'),

  // Subscription (AirlinesVPN brand-locked + Ed25519 verified)
  importSubscription: (rawUrl) => ipcRenderer.invoke('sub:import', rawUrl),
  refreshSubscription: () => ipcRenderer.invoke('sub:refresh'),
  logoutSubscription: () => ipcRenderer.invoke('sub:logout'),
  pingRoutes: (remarks) => ipcRenderer.invoke('sub:ping', remarks),
  urlTestRoutes: (remarks) => ipcRenderer.invoke('sub:urlTest', remarks),

  // VPN control (TUN + System Proxy + Kill Switch)
  connect: (remark) => ipcRenderer.invoke('vpn:connect', remark),
  disconnect: () => ipcRenderer.invoke('vpn:disconnect'),
  fetchExitInfo: () => ipcRenderer.invoke('vpn:exitInfo'),
  getLogs: () => ipcRenderer.invoke('vpn:logs'),
  clearLogs: () => ipcRenderer.invoke('vpn:clearLogs'),

  // Settings & Rules
  updateSettings: (patch) => ipcRenderer.invoke('settings:update', patch),

  // In-app Ed25519-signed Auto-Updater
  checkUpdates: () => ipcRenderer.invoke('update:check'),
  downloadUpdate: () => ipcRenderer.invoke('update:download'),
  installUpdate: () => ipcRenderer.invoke('update:install'),

  // Events from main process
  onState: (cb) => ipcRenderer.on('vpn:state', (_e, data) => cb(data)),
  onStats: (cb) => ipcRenderer.on('vpn:stats', (_e, data) => cb(data)),
  onLog: (cb) => ipcRenderer.on('vpn:log', (_e, line) => cb(line)),
  onSubUpdated: (cb) => ipcRenderer.on('sub:updated', (_e, data) => cb(data)),
  onSubError: (cb) => ipcRenderer.on('sub:error', (_e, msg) => cb(msg)),
  onSubImporting: (cb) => ipcRenderer.on('sub:importing', (_e, active) => cb(active)),
  onUpdateStatus: (cb) => ipcRenderer.on('update:status', (_e, data) => cb(data)),
});
