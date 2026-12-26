'use strict';

const { app, BrowserWindow, clipboard, dialog, ipcMain, powerMonitor, screen } = require('electron');
const { execFile } = require('node:child_process');
const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const net = require('node:net');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { allocatePorts, createCoreRunner, resolveBinaryPath } = require('../src/system/coreRunner');
const { applySystemProxy, checkElevated, recoverStaleProxy, restoreSystemProxy } = require('../src/system/winProxy');
const { createTray } = require('../src/system/tray');
const { setAutoLaunch, createResumeMonitor } = require('../src/system/desktopIntegration');
const { inspectTunEnvironmentAsync } = require('../src/system/tunDiagnostics');
const { recommendChainRole, isInformationNode } = require('../src/core/aiPresets');
const { parseResidentialBatch, extractResidentialFromYaml, redactResidentialNode, maskEndpoint } = require('../src/core/residentialProxy');
const { httpsRequestViaProxy } = require('../src/core/store');

const host = '127.0.0.1';
const delayUrl = 'https://www.gstatic.com/generate_204';
const databaseFiles = ['geoip.metadb', 'geosite.dat', 'ASN.mmdb'];
const maxProfileSize = 8 * 1024 * 1024;
const rendererFile = path.join(__dirname, '..', 'src', 'renderer', 'index.html');
const appIconFile = path.join(__dirname, '..', 'src', 'renderer', 'assets', 'app-icon.png');
const startMinimized = Array.isArray(process.argv) && process.argv.includes('--minimized');
const elevateAttempted = Array.isArray(process.argv) && (process.argv.includes('--elevate-attempted') || process.argv.includes('--no-elevate'));
const rendererUrl = pathToFileURL(rendererFile).href;
const googleDomains = [
  'google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'googlevideo.com',
  'google.dev', 'deepmind.com', 'deepmind.google',
];

let startup = Promise.resolve();
let operations = Promise.resolve();
let closing = false;
let allowQuit = false;
let shutdownPromise;
let window;
let tray;
let resumeMonitor;
let restoreBounds;
let store;
let core;
let backupPath;
let coreDir;
let binaryPath;
let runtimePath;
let active;
let lineRun;
let elevated = false;
let coreAvailable = false;
let recentGoogle = [];
let status = {
  state: 'stopped', activeProfileId: '', mixedPort: null, systemProxyActive: false, tunActive: false,
  appliedSettings: null, dohState: null, lastError: '', errorCode: '',
};

class ConnectionError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

function send(channel, value) {
  if (window && !window.isDestroyed() && !window.webContents.isDestroyed()) {
    window.webContents.send('lunelle:' + channel, value);
  }
}

function updateTray() {
  const settings = store?.getState().settings;
  tray?.update({
    connected: status.state === 'running',
    busy: closing || status.state === 'starting' || status.state === 'stopping',
    mode: settings?.mode,
    takeoverMode: settings?.takeoverMode || (settings?.tunMode ? 'tun' : 'system-proxy'),
  });
}

function updateStatus(patch) {
  status = { ...status, ...patch };
  send('status', status);
  updateTray();
  return status;
}

function queue(operation) {
  if (closing) return Promise.reject(new Error('Lunelle Route 正在退出。'));
  const result = operations.then(operation);
  operations = result.catch(() => {});
  return result;
}

const runner = createCoreRunner({
  onExit() {
    const failed = active;
    if (!failed || closing) return;
    void queue(async () => {
      if (active !== failed) return;
      try {
        await clearConnection();
        updateStatus({ state: 'error', errorCode: 'CORE_EXITED', lastError: 'Mihomo 内核意外退出。' });
      } catch {
        reportCleanupError();
      }
    }).catch(() => {});
  },
});

function reportCleanupError() {
  updateStatus({ state: 'error', errorCode: 'CLEANUP_FAILED', lastError: '连接清理未完成，请重试断开或重启应用。' });
}

function recordGoogleLog({ payload, type } = {}) {
  if (typeof payload !== 'string') return;
  const hosts = payload.matchAll(/(?:-->\s*|\bdial\s+)([a-z0-9.-]+):\d{1,5}\b/gi);
  for (const [, hostname] of hosts) {
    const domain = hostname.toLowerCase();
    if (!googleDomains.some((suffix) => domain === suffix || domain.endsWith('.' + suffix))) continue;
    const level = type === 'warning' || type === 'warn' || type === 'error' ? '失败' : '连接';
    recentGoogle.push(new Date().toISOString() + ' · ' + domain + ' · ' + level);
    if (recentGoogle.length > 60) recentGoogle.shift();
    break;
  }
}

async function stageFile(src, dst, hardLink) {
  const srcStat = await fs.stat(src);
  if (!hardLink) {
    try {
      const dstStat = await fs.stat(dst);
      if (dstStat.isFile() && dstStat.size === srcStat.size && dstStat.mtimeMs >= srcStat.mtimeMs) return;
    } catch { /* destination missing */ }
    await fs.copyFile(src, dst);
    return;
  }
  try {
    await fs.link(src, dst);
  } catch {
    await fs.copyFile(src, dst);
  }
}

async function stageRules(destination, { hardLink = false } = {}) {
  await fs.mkdir(destination, { recursive: true });
  const sourceDir = path.dirname(binaryPath);
  await Promise.all(databaseFiles.map((name) =>
    stageFile(path.join(sourceDir, name), path.join(destination, name), hardLink)));
  // Stage signed WinTun DLL into Mihomo working dir when present so TUN works 100% offline.
  const wintunSrc = path.join(sourceDir, 'wintun.dll');
  try {
    await fs.access(wintunSrc, constants.R_OK);
    await stageFile(wintunSrc, path.join(destination, 'wintun.dll'), hardLink);
  } catch {
    // Unit-test harnesses without wintun.dll remain unaffected; release gate verifies wintun.dll.
  }
}

async function available() {
  try {
    await Promise.all([binaryPath, ...databaseFiles.map((name) => path.join(path.dirname(binaryPath), name))]
      .map((file) => fs.access(file, constants.R_OK)));
    return true;
  } catch {
    return false;
  }
}

function requireProfile(state = store.getState()) {
  if (!state.activeId || !state.profiles.some(({ id }) => id === state.activeId)) {
    throw new ConnectionError('请先导入并启用一个订阅或本地 YAML。', 'NO_PROFILE');
  }
  return state.activeId;
}

function residentialEditorNode(node) {
  return { ...redactResidentialNode(node),
    hasPassword: Boolean(node.password), createdAt: node.createdAt };
}

// Cache non-credential projected display metadata for the active profile.
let activeProfileMetaCache = null;

function rendererState() {
  const state = store.getState();
  const sources = store.readProfileCatalog(state);
  const crossProfileExits = [...sources].flatMap(([id, rows]) => id === state.activeId ? [] : rows);
  const cfg = state.chainConfigs[state.activeId];
  if (cfg?.exitProfileId && !core.findProfileExit(crossProfileExits, cfg)) {
    cfg.missingExit = true;
    cfg.exit = '';
    if (!cfg.strictNoFallback) cfg.enabled = false;
  }
  const decorate = item => ({ ...item, information: isInformationNode(item.name),
    recommendedRole: item.isResidential ? 'exit' : recommendChainRole(item.name) });
  const residentialKey = state.residentialNodes
    .map(n => `${n.id}:${n.name}:${n.protocol}:${n.ispTag}:${n.udp}:${maskEndpoint(n.server, n.port)}`).join('|');
  const crossKey = crossProfileExits
    .map(e => `${e.exitProfileId}:${e.exitProxyName}:${e.profileName}:${e.type}:${e.isResidential}`).join('|');
  return {
    ...state,
    residentialNodes: state.residentialNodes.map(residentialEditorNode),
    profiles: state.profiles.map(({ id, name, url, quota, quotaTime }) => {
      const own = (sources.get(id) ?? []).filter(e => e.isResidential);
      const profile = { id, name, url: Boolean(url), quota, quotaTime, residentialCount: own.length,
        canExtract: own.some(e => ['socks5', 'http'].includes(e.type)) };
      if (id !== state.activeId) return profile;
      try {
        const fileVer = store.getProfileVersion ? store.getProfileVersion(id) : '';
        const cacheKey = fileVer ? `${id}#${fileVer}#${residentialKey}#${crossKey}` : '';
        if (cacheKey && activeProfileMetaCache?.key === cacheKey) {
          return { ...profile, ...activeProfileMetaCache.data };
        }
        const raw = store.readRawProfile(id);
        const options = { residentialNodes: state.residentialNodes, crossProfileExits };
        const { targets, catalog } = core.inspectActiveProfile(raw, options);
        const chainCatalog = { entries: catalog.entries.map(decorate), exits: catalog.exits.map(decorate) };
        const geminiTargets = targets.filter(t => t !== 'REJECT');
        const dnsTargets = geminiTargets.filter(t => !/[&=]/.test(t));
        const data = { targets, geminiTargets, dnsTargets, chainCatalog };
        if (cacheKey) activeProfileMetaCache = { key: cacheKey, data };
        return { ...profile, ...data };
      } catch {
        activeProfileMetaCache = null;
        return profile; // Still allow replacement or deletion of a damaged profile.
      }
    }),
  };
}

async function applySelections(client, selections, mode, chain) {
  const initialRaw = await client.getProxies();
  const initialProxies = initialRaw?.proxies ?? initialRaw ?? {};
  const groups = client.groupsFromProxies
    ? client.groupsFromProxies(initialProxies)
    : await client.getGroups();
  const strict = chain?.enabled && chain.strictNoFallback;
  const resolve = value => value?.syntheticChain === true
    ? (chain?.enabled && (chain.effectiveTarget || chain.chainName)) : value;
  const verified = new Map();
  const globalChain = mode === 'global' && chain?.enabled && chain.scope === 'all' && (chain.effectiveTarget || chain.chainName);
  if (Object.keys(selections).length) {
    for (const group of groups) {
      if (group.name === 'GLOBAL' && (globalChain || mode !== 'global')) continue;
      const saved = Object.hasOwn(selections, group.name) && selections[group.name];
      if (saved?.syntheticChain && chain?.scope !== 'select') continue;
      const required = saved?.syntheticChain === true || (mode === 'global' && group.name === 'GLOBAL');
      const node = resolve(saved);
      if (node && group.proxies.some((member) => member.name === node)) {
        if (required) {
          await client.selectProxy(group.name, node);
          verified.set(group.name, node);
        } else await client.selectProxy(group.name, node).catch(() => {});
      } else if (node && required && (strict || saved?.syntheticChain)) {
        throw new ConnectionError('当前策略组无法恢复保存的出口。', 'CHAIN_SELECT_FAILED');
      }
    }
  }
  if (chain?.enabled && chain.scope === 'select' && Object.entries(selections).some(([group, value]) =>
    value?.syntheticChain && (mode === 'global' || group !== 'GLOBAL') && !verified.has(group))) {
    throw new ConnectionError('保存的策略组或链式出口已失效。', 'CHAIN_SELECT_FAILED');
  }
  let latestProxies = initialProxies;
  if (verified.size) {
    const refreshed = await client.getProxies();
    latestProxies = refreshed?.proxies ?? refreshed ?? {};
    for (const [name, node] of verified) {
      if (latestProxies?.[name]?.now !== node) throw new ConnectionError('保存的策略组出口未生效。', 'CHAIN_SELECT_FAILED');
    }
  }
  if (mode === 'global') {
    if (globalChain) {
      await client.selectProxy('GLOBAL', globalChain);
      if ((await client.getProxies()).proxies?.GLOBAL?.now !== globalChain) {
        throw new ConnectionError('全局链式出口切换未生效。', 'GLOBAL_SELECT_FAILED');
      }
      return;
    }
    const freshGroups = client.groupsFromProxies
      ? client.groupsFromProxies(latestProxies)
      : await client.getGroups();
    const globalGroup = freshGroups.find((g) => g.name === 'GLOBAL');
    if (!globalGroup) throw new ConnectionError('未找到 GLOBAL 策略组。', 'GLOBAL_NO_PROXY');
    const explicitGlobal = resolve(Object.hasOwn(selections, 'GLOBAL') && selections.GLOBAL);
    const hasExplicit = explicitGlobal && globalGroup.now === explicitGlobal;
    const synthetic = new Set();
    if (chain?.enabled) {
      if (chain.chainName) synthetic.add(chain.chainName);
      if (chain.failoverGroup) synthetic.add(chain.failoverGroup);
      for (const g of groups) if (g.proxies.length === 1 && g.proxies[0].name === chain.chainName) synthetic.add(g.name);
    }
    if (!hasExplicit && (!globalGroup.now || globalGroup.now === 'DIRECT' || synthetic.has(globalGroup.now))) {
      const builtIn = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE', 'COMPATIBLE']);
      const candidates = globalGroup.proxies.filter(m => !builtIn.has(m.name) && !synthetic.has(m.name));
      const preferred = candidates.find(m => m.isGroup) || candidates[0];
      if (!preferred) {
        throw new ConnectionError('全局模式未找到可用代理出口，请检查配置节点。', 'GLOBAL_NO_PROXY');
      }
      await client.selectProxy('GLOBAL', preferred.name);
      const afterRaw = await client.getProxies();
      if (afterRaw?.proxies?.GLOBAL?.now !== preferred.name) {
        throw new ConnectionError('全局模式出口切换未生效，请重试。', 'GLOBAL_SELECT_FAILED');
      }
    }
  }
}

async function allocateSessionPorts(withProbe) {
  if (!withProbe) return allocatePorts();
  const probe = net.createServer();
  await new Promise((resolve, reject) => {
    probe.once('error', reject);
    probe.listen({ host, port: 0, exclusive: true }, resolve);
  });
  try {
    return { ...await allocatePorts(), chainProbePort: probe.address().port };
  } finally {
    await new Promise(resolve => probe.close(resolve));
  }
}

function checkListener(port) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    socket.setTimeout(800, () => socket.destroy(new Error('Local proxy listener timed out')));
    socket.once('error', reject);
    socket.once('connect', () => {
      socket.destroy();
      resolve();
    });
  });
}

async function clearConnection() {
  const previous = active;
  active = null;
  const test = lineRun;
  test?.abort.abort();
  previous?.client.closeAll();
  let proxyError;
  try {
    if (backupPath) await restoreSystemProxy({ backupPath });
    if (status.systemProxyActive) updateStatus({ systemProxyActive: false });
  } catch (error) {
    proxyError = error;
  }

  const errors = [];
  if (proxyError) errors.push(proxyError);
  try {
    await runner.stop();
  } catch (error) {
    errors.push(error);
  }
  if (test) {
    await test.done.catch(() => {});
    if (test.runner?.running) {
      try {
        await test.runner.stop();
      } catch (error) {
        errors.push(error);
      }
    }
    if (test.directory && !test.runner?.running) {
      await fs.rm(test.directory, { recursive: true, force: true }).catch(() => {});
    }
    if (lineRun === test && !test.runner?.running) lineRun = null;
  }
  if (!runner.running && runtimePath) {
    await fs.rm(runtimePath, { force: true }).catch((error) => errors.push(error));
  }
  send('traffic', { up: 0, down: 0 });
  updateStatus({ activeProfileId: '', mixedPort: null, tunActive: false, appliedSettings: null });
  if (errors.length) throw new AggregateError(errors, '连接清理未完成。');
}

async function disconnect() {
  updateStatus({ state: 'stopping' });
  try {
    await clearConnection();
  } catch {
    reportCleanupError();
    throw new Error(status.lastError);
  }
  return updateStatus({ state: 'stopped', dohState: null, errorCode: '', lastError: '' });
}

async function connect() {
  if (status.state === 'running' && active) return status;
  updateStatus({ state: 'starting', dohState: null, errorCode: '', lastError: '' });
  let errorCode = 'CORE_START_FAILED';
  let message = '无法启动 Mihomo 内核，请检查配置和可用端口。';
  try {
    errorCode = 'PROXY_RECOVERY_FAILED';
    message = '上次的系统代理尚未恢复，请检查 Windows 代理设置后重试。';
    await clearConnection();
    if (closing) throw new Error('Shutting down');

    const state = store.getState();
    const profileId = requireProfile(state);
    const { settings } = state;
    const chainConfig = state.chainConfigs[profileId];
    const crossProfileExits = store.readProfileExits(state, profileId, chainConfig, state.geminiTargets[profileId]);
    core.assertResidentialExit(chainConfig, state.residentialNodes, crossProfileExits);
    if (chainConfig.exitProfileId && !core.findProfileExit(crossProfileExits, chainConfig)) chainConfig.enabled = false;
    const isTun = settings.takeoverMode === 'tun' || settings.tunMode === true;
    const isSystemProxy = !isTun;
    errorCode = 'PROFILE_READ_FAILED';
    message = '无法读取当前订阅配置文件，请重新导入或切换配置。';
    const rawYaml = store.readRawProfile(profileId);
    coreAvailable = await available();
    if (!coreAvailable) throw new ConnectionError('Mihomo 或规则库缺失，请运行 fetch-core。', 'CORE_NOT_FOUND');
    if (isTun) {
      const tunDiag = await inspectTunEnvironmentAsync({ binaryDir: path.dirname(binaryPath), elevated });
      if (!tunDiag.ready) {
        const code = tunDiag.hasConflict
          ? 'TUN_CONFLICT'
          : (!elevated && process.platform === 'win32' ? 'TUN_REQUIRES_ADMIN' : 'TUN_ENV_NOT_READY');
        throw new ConnectionError(tunDiag.advice || '虚拟网卡运行环境未就绪。', code);
      }
    }
    let dohState = null;
    if (settings.privacyDns) {
      errorCode = 'DOH_BOOTSTRAP_FAILED';
      message = '隐私 DNS 引导失败，请检查网络或切换 DoH 服务商。';
      dohState = await core.probeDoh({ provider: settings.privacyProvider, ipv6: settings.ipv6, budgetMs: 4900 });
      updateStatus({ dohState });
      if (!dohState.ok) throw new ConnectionError(message, dohState.errorCode || errorCode);
    }
    if (closing) throw new Error('Shutting down');

    errorCode = 'RUNTIME_CONFIG_FAILED';
    message = '无法生成运行配置，请检查订阅、DNS 和出口设置。';
    const ports = await allocateSessionPorts(state.chainConfigs[profileId]?.enabled);
    const renderOptions = {
      rawYaml, settings, geminiTarget: state.geminiTargets[profileId], dnsTarget: state.dnsTargets[profileId],
      chainConfig, crossProfileExits, residentialNodes: state.residentialNodes,
      dohRuntimeUrls: dohState?.runtimeUrls ?? [], tunEnabled: isTun,
    };
    const rendered = core.renderRuntimeConfig({
      ...renderOptions, chainProbePort: ports.chainProbePort, mixedPort: ports.mixedPort, controllerAddr: host + ':' + ports.controllerPort,
      controllerSecret: ports.controllerSecret,
    });
    await fs.mkdir(coreDir, { recursive: true });
    await Promise.all([
      stageRules(coreDir),
      fs.writeFile(runtimePath, rendered.yaml, { mode: 0o600 }),
    ]);
    if (closing) throw new Error('Shutting down');

    errorCode = 'CORE_START_FAILED';
    message = '无法启动 Mihomo 内核，请检查配置和可用端口。';
    const client = core.createMihomoClient({ host, port: ports.controllerPort, secret: ports.controllerSecret });
    const session = { client, profileId, renderOptions, chainProbePort: ports.chainProbePort, mixedPort: ports.mixedPort };
    active = session;
    await runner.start({ configPath: runtimePath, coreDir, binaryPath });
    await client.waitReady(12_000);
    await checkListener(ports.mixedPort);
    if (ports.chainProbePort) await checkListener(ports.chainProbePort);
    const liveConfigs = await client.getConfigs();
    if (rendered.appliedSummary.guardedGlobal && liveConfigs?.mode?.toLowerCase() !== 'rule') {
      throw new ConnectionError('全局防护规则未生效，已取消接管。', 'GUARDED_MODE_FAILED');
    }
    if (liveConfigs?.['mixed-port'] !== ports.mixedPort) {
      throw new ConnectionError('本机代理监听端口验证失败，请重试连接。', 'MIXED_PORT_MISMATCH');
    }
    let tunReady = liveConfigs?.tun?.enable === true;
    if (isTun && !tunReady) {
      // WinTun adapter initialization can take a few hundred ms after /version becomes ready.
      const tunDeadline = Date.now() + 3500;
      let pollDelay = 40;
      while (Date.now() < tunDeadline && runner.running && !closing) {
        await new Promise((r) => setTimeout(r, pollDelay));
        pollDelay = Math.min(250, pollDelay * 2);
        const polled = await client.getConfigs().catch(() => null);
        if (polled?.tun?.enable === true) {
          tunReady = true;
          break;
        }
      }
    }
    if (isTun && !tunReady) {
      const tailHint = rendered.appliedSummary.privateRuntime ? '' : runner.getTail().filter((line) => /error|fatal|wintun|tun|denied|in use/i.test(line)).slice(-2).join(' ; ');
      const suffix = tailHint ? `（内核提示：${tailHint}）` : '';
      throw new ConnectionError('TUN 虚拟网卡未能成功启用（请检查管理员权限、虚拟网卡驱动或是否与其他 VPN 冲突），已取消接管。' + suffix, 'TUN_INIT_FAILED');
    }
    if (closing || !runner.running) throw new Error('Core stopped');
    await applySelections(client, state.selections[profileId] ?? {}, settings.mode, rendered.appliedSummary.chain);
    recentGoogle = [];
    client.getTrafficStream((sample) => { if (active === session) send('traffic', sample); });
    if (!rendered.appliedSummary.privateRuntime) client.getLogStream((log) => { if (active === session) recordGoogleLog(log); });

    errorCode = 'SYSTEM_PROXY_FAILED';
    message = '无法接管 Windows 系统代理，请检查当前用户权限或系统自动代理 (PAC) 设置。';
    const systemProxyActive = isSystemProxy
      ? await applySystemProxy({ port: ports.mixedPort, backupPath }) : false;
    if (!runner.running) {
      throw new ConnectionError('Mihomo 内核意外退出。', 'CORE_EXITED');
    }
    return updateStatus({
      state: 'running', activeProfileId: profileId, mixedPort: ports.mixedPort, systemProxyActive,
      tunActive: Boolean(isTun && tunReady),
      appliedSettings: { ...settings, ...rendered.appliedSummary, takeoverMode: isTun ? 'tun' : 'system-proxy' }, dohState,
    });
  } catch (error) {
    try {
      await clearConnection();
    } catch {
      reportCleanupError();
      throw new Error(status.lastError);
    }
    if (error instanceof ConnectionError || ['MISSING_RESIDENTIAL_EXIT', 'MISSING_PROFILE_EXIT'].includes(error?.code)) {
      errorCode = error.code;
      message = error.message;
    }
    updateStatus({ state: 'error', errorCode, lastError: message });
    throw new Error(message);
  }
}

async function reconnect() {
  await disconnect();
  return connect();
}

function requireConnection() {
  if (!active || status.state !== 'running') throw new Error('请先启动代理。');
  return active;
}

async function testAllDelays(group) {
  const session = requireConnection();
  const raw = await session.client.getProxies();
  const proxies = raw.proxies ?? raw;
  const groups = session.client.groupsFromProxies
    ? session.client.groupsFromProxies(proxies)
    : await session.client.getGroups();
  const target = groups.find(({ name }) => name === group);
  if (!target) throw new Error('策略组已失效，请刷新列表。');
  const exposed = target.proxies.filter(({ name }) => Object.hasOwn(proxies, name));
  const unresolved = target.proxies.filter(({ name }) => !Object.hasOwn(proxies, name));
  const results = Object.create(null);
  const publish = (node, delay) => {
    const value = Number.isFinite(delay) && delay > 0 ? delay : -1;
    results[node] = value;
    if (active === session) send('delayUpdate', { group, node, delay: value });
  };
  session.serverMap ??= core.extractProxyServerMap(session.renderOptions?.rawYaml || '');
  const tasks = [
    core.runSmartDelayBatch({
      nodes: exposed.map(({ name }) => name),
      serverMap: session.serverMap,
      probe: (name, timeoutMs) => session.client.testDelay(name, delayUrl, timeoutMs),
      onUpdate: publish,
      isCancelled: () => active !== session,
      maxTotal: 4,
      maxPerHost: 2,
      initialTimeoutMs: 5_000,
      retryFailed: true,
      retryDelayMs: 350,
      retryTimeoutMs: 5_500,
    }),
  ];
  if (unresolved.length) tasks.push((async () => {
    const delays = await session.client.testGroupDelays(group, delayUrl, 5_000).catch(() => ({}));
    for (const { name } of unresolved) publish(name, Object.hasOwn(delays, name) ? delays[name] : -1);
  })());
  await Promise.all(tasks);
  return results;
}

function listenerConfig(port, target) {
  // JSON is a valid YAML flow mapping and quotes user-defined names without reserializing the profile.
  return '\nlisteners:\n  - ' + JSON.stringify({
    name: 'lunelle-line-test', type: 'mixed', listen: host, port, proxy: target, users: [],
  }) + '\n';
}

async function isolatedLineTest(session, group, node, mode, signal, stateRef) {
  const testRunner = createCoreRunner();
  const directory = await fs.mkdtemp(path.join(coreDir, 'line-test-'));
  if (stateRef) {
    stateRef.runner = testRunner;
    stateRef.directory = directory;
  }
  let client;
  try {
    const testConfig = path.join(directory, 'config.yaml');
    const ports = await allocatePorts({ preferredMixedPort: 0 });
    const raw = await session.client.getProxies();
    const directTarget = Object.hasOwn(raw.proxies ?? raw, node);
    const { yaml, appliedSummary } = core.renderRuntimeConfig({
      ...session.renderOptions, settings: { ...session.renderOptions.settings, mode: 'global' },
      mixedPort: 0, tunEnabled: false, controllerAddr: host + ':' + ports.controllerPort,
      controllerSecret: ports.controllerSecret,
    });
    await Promise.all([
      stageRules(directory, { hardLink: true }),
      fs.writeFile(testConfig, yaml + listenerConfig(ports.mixedPort, directTarget ? node : group), { mode: 0o600 }),
    ]);
    signal.throwIfAborted();
    await testRunner.start({ configPath: testConfig, coreDir: directory, binaryPath });
    signal.throwIfAborted();
    client = core.createMihomoClient({ host, port: ports.controllerPort, secret: ports.controllerSecret });
    await client.waitReady(10_000, signal);
    await checkListener(ports.mixedPort);
    signal.throwIfAborted();
    await applySelections(client, store.getState().selections[session.profileId] ?? {}, 'rule', appliedSummary.chain);
    if (!directTarget) {
      const entry = (await client.getGroups()).find(({ name }) => name === group);
      if (!entry?.proxies.some((member) => member.name === node)) throw new Error('线路测试内核无法找到该节点。');
      if (entry.now !== node) await client.selectProxy(group, node);
    }
    const options = { mixedPort: ports.mixedPort, signal };
    if (mode === 'bandwidth') return await core.testNodeBandwidth(options);
    if (mode === 'google') return googleResult(await core.testGoogleWeb(options));
    return await core.testNodeLatency(options);
  } finally {
    client?.closeAll();
    let stopError;
    try {
      await testRunner.stop();
    } catch (err) {
      stopError = err;
    }
    if (!stopError) {
      await fs.rm(directory, { recursive: true, force: true }).catch(() => {});
    }
    if (stopError) throw stopError;
  }
}

function googleResult(result) {
  return { ...result, detail: result.detail ?? (result.ok ? 'HTTPS 探针返回 204。' : result.summary) };
}

async function runChainProbe(options, single, ref) {
  const state = store.getState(), profileId = requireProfile(state);
  const { settings } = state;
  const rawYaml = store.readRawProfile(profileId);
  const session = active?.profileId === profileId ? active : null;
  const signal = ref.abort.signal;
  const delays = new Map();
  if (!single && options.candidates === undefined && session) {
    const live = await session.client.getProxies().catch(() => null);
    for (const [name, proxy] of Object.entries(live?.proxies ?? {})) {
      const last = proxy.history?.at(-1)?.delay;
      if (last > 0) delays.set(name, last);
    }
  }
  if (single && typeof options.entry !== 'string') throw Error('请选择中转节点。');
  const saved = state.chainConfigs[profileId];
  const selected = !options.exitProfileId && saved?.exitProfileId && saved.exit === options.exit ? saved : options;
  const refExit = { exitProfileId: selected.exitProfileId, exitProxyName: selected.exitProxyName };
  const batch = core.prepareChainProbes({ rawYaml, exit: options.exit, entry: single ? options.entry : undefined,
    ...refExit, crossProfileExits: store.readProfileExits(state, profileId, refExit),
    residentialNodes: state.residentialNodes, ipv6: settings.ipv6, strictNoFallback: state.chainConfigs[profileId]?.strictNoFallback,
    failover: state.chainConfigs[profileId]?.failover, optimizeMux: options.optimizeMux,
    maxCandidates: options.maxCandidates, candidates: options.candidates, delays });
  const mode = single ? 'chain-test' : 'chain-optimize';
  const progress = (message, extra = {}) => send('testProgress', { mode, exit: options.exit, message, ...extra });
  progress('正在启动隔离测速内核…', { completed: 0, total: batch.pairs.length });
  if (!await available()) throw Error('缺少 Mihomo 内核或规则库。');
  let dohRuntimeUrls = [];
  if (settings.privacyDns) {
    if (session?.renderOptions.settings.privacyProvider === settings.privacyProvider &&
        session.renderOptions.settings.ipv6 === settings.ipv6 && session.renderOptions.dohRuntimeUrls.length) {
      dohRuntimeUrls = session.renderOptions.dohRuntimeUrls;
    } else {
      const doh = await core.probeDoh({ provider: settings.privacyProvider, ipv6: settings.ipv6, budgetMs: 4900 });
      if (!doh.ok) throw Error('隐私 DNS 引导失败。');
      dohRuntimeUrls = doh.runtimeUrls;
    }
  }
  signal.throwIfAborted();
  await fs.mkdir(coreDir, { recursive: true });
  ref.directory = await fs.mkdtemp(path.join(coreDir, 'line-test-'));
  ref.runner = createCoreRunner();
  let client;
  try {
    const ports = await allocatePorts({ preferredMixedPort: 0 });
    const { yaml } = core.renderRuntimeConfig({ rawYaml, residentialNodes: state.residentialNodes, settings: { ...settings, mode: 'rule' },
      dohRuntimeUrls, dnsTarget: state.dnsTargets[profileId], mixedPort: 0, tunEnabled: false,
      controllerAddr: host + ':' + ports.controllerPort, controllerSecret: ports.controllerSecret, probeNodes: batch.nodes });
    const configPath = path.join(ref.directory, 'config.yaml');
    await Promise.all([
      stageRules(ref.directory, { hardLink: true }),
      fs.writeFile(configPath, yaml, { mode: 0o600 }),
    ]);
    signal.throwIfAborted();
    await ref.runner.start({ configPath, coreDir: ref.directory, binaryPath });
    client = core.createMihomoClient({ host, port: ports.controllerPort, secret: ports.controllerSecret });
    await client.waitReady(10000, signal);
    await applySelections(client, state.selections[profileId] ?? {}, 'rule');
    const closeClient = () => client.closeAll();
    signal.addEventListener('abort', closeClient, { once: true });
    try {
      signal.throwIfAborted();
      return await core.measureChainProbes(batch, name => client.testDelay(name, delayUrl, 5000).catch(() => {
        signal.throwIfAborted();
        return null;
      }), (row, completed, total) => progress(row.entry + (row.ok ? ' · ' + row.chainMs + ' ms' : ' · 探测失败'),
        { ...row, completed, total }));
    } finally {
      signal.removeEventListener('abort', closeClient);
    }
  } finally {
    client?.closeAll();
    await ref.runner.stop();
    await fs.rm(ref.directory, { recursive: true, force: true });
  }
}

function chainProbe(options, single) {
  if (lineRun) throw Error('已有线路测试正在进行。');
  const ref = { abort: new AbortController() };
  lineRun = ref;
  ref.done = runChainProbe(options ?? {}, single, ref).finally(() => {
    if (!ref.runner?.running) lineRun = null;
  });
  return ref.done;
}

async function testNode({ group, node, mode } = {}) {
  const session = requireConnection();
  if (lineRun) throw new Error('已有线路测试正在进行。');
  if (!['latency', 'bandwidth', 'google'].includes(mode)) throw new Error('未知线路测试类型。');
  const abort = new AbortController();
  const stateRef = { abort, runner: null, directory: null, done: null };
  const done = Promise.resolve().then(async () => {
    const selected = (await session.client.getGroups()).find(({ name }) => name === group);
    if (!selected?.proxies.some((candidate) => candidate.name === node)) throw new Error('节点已失效，请刷新列表。');
    send('testProgress', { group, node, mode, message: '正在执行线路测试…' });
    abort.signal.throwIfAborted();
    const result = await isolatedLineTest(session, group, node, mode, abort.signal, stateRef);
    if (active === session && !abort.signal.aborted) {
      if (mode === 'latency') send('delayUpdate', { group, node, delay: result.latencyMs ?? -1 });
      if (result.summary) store.setLastTestSummary?.(node + ' · ' + result.summary);
      send('testProgress', { group, node, mode, message: result.summary ?? '线路测试完成。' });
    }
    return result;
  }).finally(() => {
    if (!stateRef.runner?.running) lineRun = null;
  });
  stateRef.done = done;
  lineRun = stateRef;
  return done;
}

async function pickYaml() {
  const { canceled, filePaths } = await dialog.showOpenDialog(window, {
    title: '导入本地 YAML', properties: ['openFile'],
    filters: [{ name: 'YAML', extensions: ['yaml', 'yml'] }],
  });
  if (canceled || !filePaths[0]) return null;
  const filename = filePaths[0];
  const handle = await fs.open(filename, 'r');
  let contents;
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > maxProfileSize) throw new Error('请选择不超过 8 MiB 的 YAML 文件。');
    contents = Buffer.alloc(info.size + 1);
    let offset = 0;
    while (offset < contents.length) {
      const { bytesRead } = await handle.read(contents, offset, contents.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (offset > info.size) throw new Error('文件在读取时发生变化，请重试。');
    contents = new TextDecoder('utf-8', { fatal: true }).decode(contents.subarray(0, offset));
  } finally {
    await handle.close();
  }
  return { name: path.basename(filename, path.extname(filename)), text: contents };
}

function importResidential(payload, yamlOnly = false) {
  const parse = yamlOnly ? extractResidentialFromYaml : parseResidentialBatch;
  const { nodes, errors } = parse(payload?.text, { defaultProtocol: payload?.defaultProtocol,
    defaultTag: payload?.defaultTag, existing: store.getState().residentialNodes });
  const { added } = store.addResidentialNodes(nodes);
  return { added: added.map(residentialEditorNode), errors: errors.map(e => ({
    line: e.line, raw: '', message: e.message.split('：')[0],
  })), state: rendererState() };
}

async function importLocalYaml() {
  const file = await pickYaml();
  if (!file) return rendererState();
  const { name, text: contents } = file;
  return queue(async () => {
    await store.importYaml({ name, text: contents });
    return rendererState();
  });
}

async function spawnElevatedSelf(extraArgs = []) {
  const targetExe = process.env.PORTABLE_EXECUTABLE_FILE || process.execPath;
  const baseArgs = process.env.PORTABLE_EXECUTABLE_FILE ? [] : (app.isPackaged ? [] : [app.getAppPath()]);
  const targetArgs = [...baseArgs, '--elevate-attempted', ...extraArgs];
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  const psExe = path.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = String.raw`
$ErrorActionPreference = 'Stop'
$payload = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())))
$filePath = [string]$payload.exe
$argList = @($payload.args)
if ($argList.Count -gt 0) {
  Start-Process -FilePath $filePath -ArgumentList $argList -Verb RunAs
} else {
  Start-Process -FilePath $filePath -Verb RunAs
}
`;
  const encodedInput = Buffer.from(JSON.stringify({ exe: targetExe, args: targetArgs }), 'utf8').toString('base64');
  const exec = execFileAsync(psExe, [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(script, 'utf16le').toString('base64'),
  ], { windowsHide: true, timeout: 60_000 });
  exec.child.stdin.on('error', () => {});
  exec.child.stdin.end(encodedInput);
  await exec;
}

async function relaunchAsAdmin() {
  if (process.platform !== 'win32') throw new Error('仅 Windows 支持以管理员身份重启。');
  if (elevated) return { ok: true, alreadyElevated: true };
  return queue(async () => {
    if (status.state === 'running' || status.state === 'starting') {
      await disconnect();
    }
    app.releaseSingleInstanceLock();
    try {
      await spawnElevatedSelf([]);
    } catch {
      app.requestSingleInstanceLock();
      throw new Error('已取消管理员授权，仍保持当前标准权限运行。');
    }
    setTimeout(() => { void shutdown(0); }, 120);
    return { ok: true };
  });
}

async function exitLocation(url, mixedPort, signal, verifyTunnel) {
  const limit = 32 * 1024;
  const res = await httpsRequestViaProxy(new URL(url), { mixedPort, signal, verifyTunnel,
    headers: { Accept: 'application/json', 'Accept-Encoding': 'identity', 'User-Agent': 'LunelleRoute-PC' } });
  try {
    if (res.statusCode !== 200 || Number(res.headers['content-length']) > limit) throw Error('体检接口响应无效。');
    const chunks = [];
    let bytes = 0;
    for await (const chunk of res) {
      bytes += chunk.length;
      if (bytes > limit) throw Error('体检响应过大。');
      chunks.push(chunk);
    }
    const data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, bytes)));
    const ip = data?.ip;
    if (data?.success === false || data?.error || typeof ip !== 'string' || ip.includes('%') || !net.isIP(ip)) {
      throw Error('体检接口返回的 IP 无效。');
    }
    const label = value => typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 128) : '';
    const asn = data.connection?.asn ?? data.asn;
    return { ip, maskedIp: maskEndpoint(ip, 0).slice(0, -2), country: label(data.country_name ?? data.country),
      region: label(data.region), city: label(data.city), isp: label(data.connection?.isp ?? data.org),
      org: label(data.connection?.org ?? data.org), asn: Number.isSafeInteger(asn) ? 'AS' + asn : label(asn) };
  } finally {
    res.destroy();
  }
}

async function checkResidentialExit() {
  const session = active;
  if (!session || status.state !== 'running') return { ok: false, error: '请先启动代理，再检查出口。' };
  const chain = status.appliedSettings?.chain;
  const probeRoute = session.chainProbePort ? 'chain' : 'default';
  const verifyTunnel = session.chainProbePort && (async sourcePort => {
    const { connections } = await session.client.getConnections();
    const measured = connections.find(c => Number(c.metadata?.sourcePort) === sourcePort &&
      c.metadata?.inboundName === 'lunelle-chain-probe');
    if (!measured?.chains?.includes(chain.chainName)) throw Error('体检连接未经过指定的链式落地。');
  });
  const started = performance.now();
  const urls = ['https://ipwho.is/', 'https://ipapi.co/json/'];
  for (const [i, url] of urls.entries()) {
    if (active !== session || status.state !== 'running') break;
    // Keep the entire check within six seconds, reserving time for the second service.
    const remaining = Math.floor(6000 - (performance.now() - started));
    if (remaining <= 0) break;
    const timer = new AbortController();
    const timeout = setTimeout(() => timer.abort(), i === 0 ? Math.min(3000, remaining) : remaining);
    try {
      const location = await exitLocation(url, session.chainProbePort || session.mixedPort, timer.signal, verifyTunnel);
      if (active !== session || status.state !== 'running') break;
      return { ok: true, ...location, probeRoute, latencyMs: Math.round(performance.now() - started), chainEnabled: Boolean(chain?.enabled),
        strictNoFallback: Boolean(session.chainProbePort && chain?.strictNoFallback), isResidentialExit: Boolean(session.chainProbePort && chain?.isResidentialExit),
        summary: '已获取体检请求的实际出口，链路标志来自当前运行配置。', error: '' };
    } catch {
      // The second provider uses the same loopback proxy and verified TLS.
    } finally {
      clearTimeout(timeout);
      timer.abort();
    }
  }
  return { ok: false, error: '未能通过当前代理完成出口体检，请检查连接后重试。' };
}

function registerIpc() {
  const mutate = (operation) => (...args) => queue(async () => {
    await operation(...args);
    return rendererState();
  });
  const handlers = {
    getBootstrap: () => ({
      version: app.getVersion(), platform: process.platform, arch: process.arch,
      coreAvailable, elevated, state: rendererState(), status,
    }),
    connect: () => queue(connect),
    disconnect: () => queue(disconnect),
    reconnect: () => queue(reconnect),
    updateSettings: mutate((patch) => {
      store.saveSettings(patch);
      if (patch && Object.hasOwn(patch, 'autoLaunch')) {
        setAutoLaunch({ enabled: patch.autoLaunch, app, appPath: app.getAppPath() });
      }
      updateTray();
    }),
    importSubscription: mutate(async options => {
      const existing = options?.existingId && store.getState().profiles.find(p => p.id === options.existingId);
      const state = await store.importSubscription({ ...options, url: existing ? existing.url : options?.url,
        mixedPort: status.state === 'running' ? status.mixedPort : null });
      if (existing && active) {
        const { chainConfig, geminiTarget } = active.renderOptions;
        const refs = [chainConfig.enabled && chainConfig, geminiTarget].filter(r => r?.exitProfileId === existing.id);
        const exits = refs.length ? store.readProfileExits(state, active.profileId, ...refs) : [];
        if (refs.some(ref => !core.findProfileExit(exits, ref))) await disconnect();
      }
    }),
    importLocalYaml,
    importResidentialNodes: payload => queue(() => importResidential(payload)),
    importResidentialYaml: async () => {
      const file = await pickYaml();
      return file && queue(() => importResidential(file, true));
    },
    extractResidential: id => queue(() => importResidential({ text: store.readRawProfile(id) }, true)),
    saveResidentialNode: payload => queue(() => {
      const { node } = store.saveResidentialNode(payload);
      return { node: residentialEditorNode(node), state: rendererState() };
    }),
    deleteResidentialNode: id => queue(async () => {
      const state = store.deleteResidentialNode(id);
      if (active && (state.chainConfigs[active.profileId]?.missingExit ||
          (active.renderOptions.chainConfig?.strictNoFallback && active.renderOptions.chainConfig.exitResidentialId === id))) {
        await disconnect();
      }
      return { state: rendererState() };
    }),
    checkResidentialExit,
    renameProfile: mutate((id, name) => store.renameProfile(id, name)),
    deleteProfile: mutate(async (id) => {
      if (active?.profileId === id || active?.renderOptions.chainConfig?.exitProfileId === id ||
          active?.renderOptions.geminiTarget?.exitProfileId === id) await disconnect();
      await store.deleteProfile(id);
    }),
    setActiveProfile: mutate((id) => store.setActiveProfile(id)),
    setGeminiTarget: mutate((target) => store.setGeminiTarget(requireProfile(), target)),
    setDnsTarget: mutate((target) => store.setDnsTarget(requireProfile(), target)),
    setChainConfig: mutate(config => store.setChainConfig(requireProfile(), config)),
    testChain: options => chainProbe(options, true),
    optimizeChainEntry: options => chainProbe(options, false),
    getGroups: () => active && status.state === 'running' ? active.client.getGroups() : [],
    getConnections: () => active && status.state === 'running' ? active.client.getConnections()
      : { downloadTotal: 0, uploadTotal: 0, connections: [] },
    closeConnection: async (id) => {
      await requireConnection().client.closeConnection(id);
      return { ok: true };
    },
    closeAllConnections: async () => {
      await requireConnection().client.closeAllConnections();
      return { ok: true };
    },
    selectNode: (group, node) => queue(async () => {
      const { client, profileId } = requireConnection();
      const applied = status.appliedSettings;
      if (group === 'GLOBAL' && applied?.mode === 'global' && applied.chain?.enabled &&
          applied.chain.scope === 'all') return { ok: (applied.chain.effectiveTarget || applied.chain.chainName) === node };
      const entry = (await client.getGroups()).find(({ name }) => name === group);
      if (!entry?.proxies.some((candidate) => candidate.name === node)) return { ok: false };
      await client.selectProxy(group, node);
      const chain = applied?.chain;
      const synthetic = chain?.enabled && chain.scope === 'select' && (node === chain.chainName || node === chain.effectiveTarget);
      await store.setSelection(profileId, group, synthetic ? { syntheticChain: true } : node);
      return { ok: true };
    }),
    testAllDelays,
    testNode,
    checkGoogleWeb: async () => googleResult(await core.testGoogleWeb({ mixedPort: requireConnection().mixedPort })),
    getRecentGoogleLogs: () => [...recentGoogle].reverse(),
    exportDiagnostics: (options) => {
      const shouldCopy = options?.copy !== false;
      const state = store.getState();
      const text = core.exportRedactedDiagnostics({
        appVersion: app.getVersion(),
        status: { ...status, phase: ({ running: 'connected',
          starting: 'connecting', stopping: 'disconnecting', stopped: 'disconnected' })[status.state] ?? status.state },
        settings: state.settings, residentialCount: state.residentialNodes.length,
        strictNoFallback: state.chainConfigs[state.activeId]?.strictNoFallback,
        dohState: status.dohState, lastError: status.lastError,
        proxyInfo: { enabled: status.systemProxyActive },
      });
      if (shouldCopy) clipboard.writeText(text);
      return { text, copied: shouldCopy };
    },
    validateDnsYaml: (text) => {
      try {
        core.validateDnsOverride(text);
        return { ok: true, error: '' };
      } catch {
        return { ok: false, error: '请输入包含非空 nameserver 的有效 DNS YAML。' };
      }
    },
    windowControl,
    relaunchAsAdmin,
  };
  for (const [channel, handler] of Object.entries(handlers)) {
    ipcMain.handle('lunelle:' + channel, (event, ...args) => {
      const frame = event.senderFrame;
      if (closing || !window || event.sender !== window.webContents
          || !frame || frame !== window.webContents.mainFrame || frame.url !== rendererUrl) {
        throw new Error('未经授权的请求。');
      }
      return handler(...args);
    });
  }
}

function windowControl(action) {
  if (action === 'close') window.close();
  if (action === 'minimize') window.minimize();
  if (action === 'maximize') {
    // Transparent Windows windows need explicit work-area bounds for reliable maximize/restore.
    if (restoreBounds) {
      window.setBounds(restoreBounds);
      restoreBounds = null;
    } else {
      restoreBounds = window.getBounds();
      window.setBounds(screen.getDisplayMatching(restoreBounds).workArea);
    }
  }
}

function showWindow() {
  if (!window || window.isDestroyed()) return;
  if (window.isMinimized()) window.restore();
  window.show();
  window.focus();
}

async function createWindow() {
  window = new BrowserWindow({
    title: 'Lunelle Route', width: 1120, height: 740, minWidth: 960, minHeight: 640,
    icon: appIconFile,
    frame: false, transparent: true, roundedCorners: true, show: false, backgroundColor: '#00000000',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  window.webContents.on('will-navigate', (event) => event.preventDefault());
  window.webContents.on('will-attach-webview', (event) => event.preventDefault());
  window.webContents.session.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
  window.webContents.session.setPermissionCheckHandler(() => false);
  window.on('close', (event) => {
    if (!closing) {
      // Closing the main window exits the app and automatically tears down proxy/TUN.
      event.preventDefault();
      void shutdown(0);
    }
  });
  window.on('closed', () => { window = null; });
  window.once('ready-to-show', () => { if (!closing && !startMinimized) showWindow(); });
  await window.loadFile(rendererFile);
}

async function boot() {
  const dataDir = app.getPath('userData');
  backupPath = path.join(dataDir, 'proxy-backup.json');
  try {
    await recoverStaleProxy({ backupPath });
  } catch {
    status = { ...status, state: 'error', errorCode: 'PROXY_RECOVERY_FAILED',
      lastError: '上次的系统代理恢复失败。请重新连接重试，或检查 Windows 代理设置。' };
  }
  if (closing) return;

  const { createStore } = require('../src/core/store');
  core = {
    ...require('../src/core/profileConfig'),
    ...require('../src/core/chainProxy'),
    ...require('../src/core/dohBootstrap'),
    ...require('../src/core/mihomoClient'),
    ...require('../src/core/lineTest'),
    ...require('../src/core/delayTest'),
    ...require('../src/core/diagnostics'),
  };
  store = createStore(dataDir);
  coreDir = path.join(dataDir, 'mihomo');
  runtimePath = path.join(coreDir, 'runtime.yaml');
  binaryPath = resolveBinaryPath({ isPackaged: app.isPackaged, appPath: app.getAppPath() });
  [coreAvailable, elevated] = await Promise.all([available(), checkElevated()]);
  // Automatically request Administrator (UAC) elevation on Windows startup so TUN works out of the box.
  if (process.platform === 'win32' && app.isPackaged && !elevated && !elevateAttempted
      && !process.env.LUNELLE_NO_AUTO_ELEVATE) {
    app.releaseSingleInstanceLock();
    try {
      await spawnElevatedSelf(startMinimized ? ['--minimized'] : []);
      allowQuit = true;
      app.exit(0);
      return;
    } catch {
      // User declined UAC — continue gracefully in standard-user mode (System Proxy remains available).
      app.requestSingleInstanceLock();
    }
  }
  await fs.rm(runtimePath, { force: true });
  const leftovers = await fs.readdir(coreDir, { withFileTypes: true }).catch((error) => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  for (const entry of leftovers) {
    if (entry.isDirectory() && /^line-test-[a-z0-9]{6}$/i.test(entry.name)) {
      const directory = path.resolve(coreDir, entry.name);
      if (path.dirname(directory) === coreDir) await fs.rm(directory, { recursive: true, force: true });
    }
  }
  if (closing) return;
  registerIpc();
  tray = createTray({
    showWindow,
    toggleConnection: () => queue(status.state === 'running' ? disconnect : connect),
    setMode: (mode) => queue(async () => {
      store.saveSettings({ mode });
      updateTray();
      send('status', { ...status, stateSync: rendererState() });
      if (status.state === 'running') {
        await reconnect();
        send('status', { ...status, stateSync: rendererState() });
      }
    }),
    setTakeoverMode: (takeoverMode) => queue(async () => {
      store.saveSettings({ takeoverMode });
      updateTray();
      send('status', { ...status, stateSync: rendererState() });
      if (status.state === 'running') {
        if (takeoverMode === 'tun' && !elevated) {
          showWindow();
          return;
        }
        await reconnect();
        send('status', { ...status, stateSync: rendererState() });
      }
    }),
    quit: () => app.quit(),
    onError: () => showWindow(),
  });
  updateTray();
  if (typeof app.setLoginItemSettings === 'function') {
    setAutoLaunch({ enabled: Boolean(store.getState().settings.autoLaunch), app, appPath: app.getAppPath() });
  }
  if (powerMonitor && typeof powerMonitor.on === 'function') {
    resumeMonitor = createResumeMonitor({
      powerMonitor,
      isRunning: () => status.state === 'running' && Boolean(active),
      checkHealth: async () => {
        if (!active || !runner.running) return false;
        const version = await active.client.getVersion();
        await checkListener(active.mixedPort);
        return Boolean(version?.version);
      },
      onReconnect: () => queue(async () => {
        if (status.state === 'running') await reconnect();
      }),
    });
  }
  await createWindow();
}

function shutdown(exitCode = 0) {
  if (shutdownPromise) return shutdownPromise;
  closing = true;
  shutdownPromise = (async () => {
    try {
      await startup.catch(() => {});
      await operations;
      await clearConnection();
    } catch {
      console.error('Lunelle Route: connection cleanup failed.');
      exitCode ||= 1;
    } finally {
      resumeMonitor?.dispose();
      tray?.destroy();
      allowQuit = true;
      if (exitCode) app.exit(exitCode);
      else app.quit();
    }
  })();
  return shutdownPromise;
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  if (process.platform === 'win32') app.setAppUserModelId('app.lunelle.route.desktop');
  app.on('second-instance', showWindow);
  app.on('activate', showWindow);
  app.on('window-all-closed', () => {});
  app.on('before-quit', (event) => {
    if (allowQuit) return;
    event.preventDefault();
    void shutdown();
  });
  process.on('SIGINT', () => { void shutdown(130); });
  process.on('SIGTERM', () => { void shutdown(143); });
  process.on('uncaughtException', () => { void shutdown(1); });
  startup = app.whenReady().then(boot);
  void startup.catch(() => {
    if (!closing) dialog.showErrorBox('Lunelle Route', '应用初始化失败，请检查安装和数据目录。');
    void shutdown(1);
  });
}

