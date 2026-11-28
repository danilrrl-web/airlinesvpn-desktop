'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('avpn', {
  getBootstrap: () => ipcRenderer.invoke('app:bootstrap'),
  setCompact: (compact) => ipcRenderer.invoke('win:setCompact', compact),
  setThemeBg: (isDark) => ipcRenderer.invoke('win:setThemeBg', isDark),
  openExternal: (url) => ipcRenderer.invoke('app:openExternal', url),
  readClipboard: () => ipcRenderer.invoke('app:readClipboard'),
  detectClipboardSub: () => ipcRenderer.invoke('app:detectClipboardSub'),
  authorizeTun: () => ipcRenderer.invoke('app:authorizeTun'),
  runFullDiagnostics: () => ipcRenderer.invoke('app:fullDiagnostics'),
  exportSupportReport: () => ipcRenderer.invoke('app:exportSupportReport'),

  importSubscription: (rawUrl) => ipcRenderer.invoke('sub:import', rawUrl),
  refreshSubscription: () => ipcRenderer.invoke('sub:refresh'),
  logoutSubscription: () => ipcRenderer.invoke('sub:logout'),
  pingRoutes: (remarks) => ipcRenderer.invoke('sub:ping', remarks),
  urlTestRoutes: (remarks) => ipcRenderer.invoke('sub:urlTest', remarks),

  connect: (remark) => ipcRenderer.invoke('vpn:connect', remark),
  disconnect: () => ipcRenderer.invoke('vpn:disconnect'),
  fetchExitInfo: () => ipcRenderer.invoke('vpn:exitInfo'),
  getLogs: () => ipcRenderer.invoke('vpn:logs'),
  clearLogs: () => ipcRenderer.invoke('vpn:clearLogs'),

  updateSettings: (patch) => ipcRenderer.invoke('settings:update', patch),

  checkUpdates: () => ipcRenderer.invoke('update:check'),
  downloadUpdate: () => ipcRenderer.invoke('update:download'),
  installUpdate: () => ipcRenderer.invoke('update:install'),

  onState: (cb) => ipcRenderer.on('vpn:state', (_e, data) => cb(data)),
  onStats: (cb) => ipcRenderer.on('vpn:stats', (_e, data) => cb(data)),
  onLog: (cb) => ipcRenderer.on('vpn:log', (_e, line) => cb(line)),
  onSubUpdated: (cb) => ipcRenderer.on('sub:updated', (_e, data) => cb(data)),
  onSubError: (cb) => ipcRenderer.on('sub:error', (_e, msg) => cb(msg)),
  onSubImporting: (cb) => ipcRenderer.on('sub:importing', (_e, active) => cb(active)),
  onUpdateStatus: (cb) => ipcRenderer.on('update:status', (_e, data) => cb(data)),
});
