'use strict';

const { contextBridge, ipcRenderer } = require('electron');

function subscribe(channel, callback) {
  if (typeof callback !== 'function') throw new TypeError('A callback is required');
  const listener = (_event, value) => callback(value);
  ipcRenderer.on('lunelle:' + channel, listener);
  return () => ipcRenderer.removeListener('lunelle:' + channel, listener);
}

function invoke(channel, ...args) {
  return ipcRenderer.invoke('lunelle:' + channel, ...args);
}

contextBridge.exposeInMainWorld('lunelle', {
  getBootstrap: () => invoke('getBootstrap'),
  connect: () => invoke('connect'),
  disconnect: () => invoke('disconnect'),
  reconnect: () => invoke('reconnect'),
  updateSettings: (patch) => invoke('updateSettings', patch),
  importSubscription: (options) => invoke('importSubscription', options),
  importLocalYaml: () => invoke('importLocalYaml'),
  importResidentialYaml: () => invoke('importResidentialYaml'),
  extractResidential: (id) => invoke('extractResidential', id),
  importResidentialNodes: (payload) => invoke('importResidentialNodes', payload),
  saveResidentialNode: (payload) => invoke('saveResidentialNode', payload),
  deleteResidentialNode: (id) => invoke('deleteResidentialNode', id),
  checkResidentialExit: () => invoke('checkResidentialExit'),
  renameProfile: (id, name) => invoke('renameProfile', id, name),
  deleteProfile: (id) => invoke('deleteProfile', id),
  setActiveProfile: (id) => invoke('setActiveProfile', id),
  setGeminiTarget: (target) => invoke('setGeminiTarget', target),
  setDnsTarget: (target) => invoke('setDnsTarget', target),
  setChainConfig: (config) => invoke('setChainConfig', config),
  testChain: (options) => invoke('testChain', options),
  optimizeChainEntry: (options) => invoke('optimizeChainEntry', options),
  getGroups: () => invoke('getGroups'),
  getConnections: () => invoke('getConnections'),
  closeConnection: (id) => invoke('closeConnection', id),
  closeAllConnections: () => invoke('closeAllConnections'),
  selectNode: (group, node) => invoke('selectNode', group, node),
  testAllDelays: (group) => invoke('testAllDelays', group),
  testNode: (options) => invoke('testNode', options),
  checkGoogleWeb: () => invoke('checkGoogleWeb'),
  getRecentGoogleLogs: () => invoke('getRecentGoogleLogs'),
  exportDiagnostics: (options) => invoke('exportDiagnostics', options),
  validateDnsYaml: (source) => invoke('validateDnsYaml', source),
  windowControl: (action) => invoke('windowControl', action),
  relaunchAsAdmin: () => invoke('relaunchAsAdmin'),
  onStatus: (callback) => subscribe('status', callback),
  onTraffic: (callback) => subscribe('traffic', callback),
  onDelayUpdate: (callback) => subscribe('delayUpdate', callback),
  onTestProgress: (callback) => subscribe('testProgress', callback),
});
