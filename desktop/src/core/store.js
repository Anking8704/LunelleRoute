'use strict';

const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const { isIP } = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { createHash, randomUUID } = require('node:crypto');
const { validateProfile, validateTarget, renderRuntimeConfig, DEFAULT_DNS, TUN_STACKS } = require('./profileConfig');
const { resolveHostViaDoh } = require('./dohBootstrap');
const { DEFAULT_CHAIN, createChainGraph, resolveResidential, scanProfileExits, profileExitMetadata, findProfileExit, requireProfileExit } = require('./chainProxy');
const { normalizeResidentialNode } = require('./residentialProxy');
const { AI_PRESETS, normalizeCustomDomains } = require('./aiPresets');

const EXT_CHAIN_DEFAULTS = { ...DEFAULT_CHAIN, failover: true, strictNoFallback: false, aiPresets: ['gemini', 'antigravity'], customDomains: [] };
const MAX_RESIDENTIAL_NODES = 64;
const ALLOWED_PRESETS = new Set(Object.keys(AI_PRESETS));

function sanitizePresets(value) {
  if (!Array.isArray(value)) return ['gemini', 'antigravity'];
  const valid = [...new Set(value.filter(k => typeof k === 'string' && ALLOWED_PRESETS.has(k)))];
  return valid.length ? valid : ['gemini', 'antigravity'];
}

const MAX_BYTES = 8 * 1024 * 1024;
const LONG_MAX = 9223372036854775807n;
const DEFAULTS = { mode: 'rule', takeoverMode: 'system-proxy', systemProxy: true, tunMode: false, ipv6: false, blockQuic: true,
  antigravityPreset: true, residentialGuard: true,
  tunStack: 'mixed', tcpConcurrent: true, unifiedDelay: true,
  strictRoute: true, dnsHijack: true, privacyDns: false, privacyProvider: 'auto',
  customDns: false, customDnsYaml: DEFAULT_DNS, themeMode: 'system', autoLaunch: false };
const ENUMS = {
  mode: ['rule', 'global', 'direct'],
  takeoverMode: ['system-proxy', 'tun'],
  tunStack: TUN_STACKS,
  privacyProvider: ['auto', 'ali', 'cf'],
  themeMode: ['system', 'light', 'dark'],
};
const LEGACY = new Set([
  'ce083a720ecbc5879e5adfddb3b5f2b65d8bc7fe66b32b2273d0b601cbcb0c2f',
  'e6c0ebccfec2091483ed44e7356f0fadc925dd415cb945288f1862af5e9a8be1',
  '652b8f6085c11f4fd67489b3576a5ee51fa2eb56f9c04675672539f2d48c4c44'
]);

function amount(bytes) {
  if (bytes === 0) return '0 GiB';
  if (bytes < 2 ** 20) return (bytes / 1024).toFixed(1) + ' KiB';
  if (bytes < 2 ** 30) return (bytes / 2 ** 20).toFixed(1) + ' MiB';
  return (bytes / 2 ** 30).toFixed(2) + ' GiB';
}

function parseQuota(header) {
  const values = new Map();
  if (typeof header === 'string' && header.length <= 4096) {
    for (const part of header.split(';')) {
      const m = /^\s*(upload|download|total|expire)\s*=\s*\+?(\d+)\s*$/i.exec(part);
      if (!m) continue;
      const key = m[1].toLowerCase(), n = BigInt(m[2]);
      if (n <= LONG_MAX && (key !== 'expire' || n <= 253402300799n)) values.set(key, n);
    }
  }
  const sum = values.has('upload') && values.has('download') ? values.get('upload') + values.get('download') : -1n;
  const capped = sum > LONG_MAX ? LONG_MAX : sum;
  const limit = values.get('total') ?? -1n;
  const left = limit > 0n && sum >= 0n ? (limit > capped ? limit - capped : 0n) : -1n;
  const used = Number(capped), total = Number(limit), remaining = Number(left), expire = Number(values.get('expire') ?? -1n);
  const ratio = left >= 0n ? Math.min(1, used / total) : null;
  const tone = left < 0n ? 'neutral' : left <= limit / 20n ? 'bad' : left <= limit / 5n ? 'warning' : 'good';
  let display = left < 0n ? '剩余额度未提供' : '剩余 ' + amount(remaining);
  if (left === 0n) display += ' · 已用尽';
  else if (tone === 'bad') display += ' · 即将用尽';
  else if (tone === 'warning') display += ' · 余量较低';
  const details = [];
  if (used >= 0) details.push('已用 ' + amount(used));
  if (total > 0) details.push('总量 ' + amount(total));
  if (expire > 0) {
    const date = new Date(expire * 1000);
    details.push([date.getFullYear(), date.getMonth() + 1, date.getDate()].map(n => String(n).padStart(2, '0')).join('-') + ' 到期');
  }
  return { used: used < 0 ? null : used, total: total < 0 ? null : total,
    remaining: remaining < 0 ? null : remaining, expire: expire < 0 ? null : expire,
    ratio, tone, display, details: details.join('   ·   '), hasQuota: remaining >= 0 };
}

function nextName(profiles, id) {
  const taken = new Set(profiles.filter(p => p.id !== id).map(p => p.name));
  let name = '我的订阅';
  for (let i = 2; taken.has(name); i++) name = '我的订阅 ' + i;
  return name;
}

function httpsRequestWithLookup(target, { lookup, headers, signal }) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      protocol: 'https:',
      hostname: target.hostname,
      port: target.port ? Number(target.port) : 443,
      path: target.pathname + target.search,
      method: 'GET',
      servername: isIP(target.hostname.replace(/^\[|\]$/g, '')) ? undefined : target.hostname,
      rejectUnauthorized: true,
      agent: false,
      lookup,
      headers,
      signal,
    }, resolve);
    req.on('error', reject);
    req.end();
  });
}

function httpsRequestViaProxy(target, { mixedPort, headers, signal, verifyTunnel }) {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    if (!Number.isInteger(mixedPort) || mixedPort < 1 || mixedPort > 65535) throw Error('无效代理端口。');
    const authority = target.hostname + ':' + (target.port || '443');
    const tunnel = http.request({
      host: '127.0.0.1',
      port: mixedPort,
      method: 'CONNECT',
      path: authority,
      agent: false,
      headers: { Host: authority },
      signal,
    });
    tunnel.on('error', reject);
    tunnel.once('connect', (res, socket, head) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(Error('经代理连接订阅服务器失败（HTTP ' + res.statusCode + '）。'));
        return;
      }
      if (head.length) socket.unshift(head);
      const secure = tls.connect({
        socket, signal,
        servername: isIP(target.hostname.replace(/^\[|\]$/g, '')) ? undefined : target.hostname,
        rejectUnauthorized: true,
        ALPNProtocols: ['http/1.1'],
      });
      secure.on('error', reject);
      secure.once('close', () => reject(Error('代理 TLS 隧道已关闭。')));
      secure.once('secureConnect', async () => {
        if (verifyTunnel) {
          try {
            await verifyTunnel(socket.localPort);
            signal?.throwIfAborted();
          } catch (error) {
            secure.destroy();
            reject(error);
            return;
          }
        }
        const agent = new http.Agent({ keepAlive: false });
        agent.createConnection = () => secure;
        const req = http.request({
          host: target.hostname,
          path: target.pathname + target.search,
          method: 'GET',
          agent,
          headers: { ...headers, Host: target.host, Connection: 'close' },
          signal,
        }, response => resolve(response));
        req.on('error', reject);
        req.end();
      });
    });
    tunnel.end();
  });
}

async function readStreamLimited(res) {
  if (Number(res.headers['content-length']) > MAX_BYTES) {
    res.destroy();
    throw Error('配置超过 8 MiB。');
  }
  const chunks = [];
  let bytes = 0;
  for await (const chunk of res) {
    bytes += chunk.length;
    if (bytes > MAX_BYTES) {
      res.destroy();
      throw Error('配置超过 8 MiB。');
    }
    chunks.push(chunk);
  }
  const rawHeader = res.headers['subscription-userinfo'];
  const header = typeof rawHeader === 'string' ? rawHeader : Array.isArray(rawHeader) ? rawHeader[0] : '';
  return { text: Buffer.concat(chunks, bytes).toString('utf8'), quotaHeader: header.length <= 4096 ? header : '' };
}

async function download(url, privacy = null) {
  let target = new URL(url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 40000);
  const headers = { 'User-Agent': 'Clash.Meta/LunelleRoute-PC-1.3.1' };
  const usePrivate = Boolean(privacy?.privacyDns);
  try {
    for (let i = 0; i <= 5; i++) {
      if (target.protocol !== 'https:') throw Error('订阅地址需要使用 HTTPS。');
      if (usePrivate) {
        let res;
        const bareHost = target.hostname.replace(/^\[|\]$/g, '');
        if (privacy.mixedPort) {
          res = await httpsRequestViaProxy(target, { mixedPort: privacy.mixedPort, headers, signal: controller.signal });
        } else if (isIP(bareHost)) {
          const family = isIP(bareHost);
          res = await httpsRequestWithLookup(target, {
            lookup: (_h, _o, cb) => cb(null, bareHost, family),
            headers,
            signal: controller.signal,
          });
        } else {
          const resolved = await resolveHostViaDoh(bareHost, {
            provider: privacy.privacyProvider || 'auto',
            ipv6: Boolean(privacy.ipv6),
            budgetMs: 4900,
          });
          res = await httpsRequestWithLookup(target, {
            lookup: (_h, opts, cb) => {
              if (typeof opts === 'function') opts(null, resolved.address, resolved.family);
              else if (opts && opts.all) cb(null, [{ address: resolved.address, family: resolved.family }]);
              else cb(null, resolved.address, resolved.family);
            },
            headers,
            signal: controller.signal,
          });
        }
        if (res.statusCode >= 300 && res.statusCode < 400) {
          res.resume();
          const location = res.headers.location;
          if (!location) throw Error('订阅重定向缺少地址。');
          target = new URL(location, target);
          continue;
        }
        if (res.statusCode !== 200) {
          res.resume();
          throw Error('订阅服务器返回 HTTP ' + res.statusCode);
        }
        return await readStreamLimited(res);
      }
      const res = await fetch(target, { headers, redirect: 'manual', signal: controller.signal });
      if (res.status >= 300 && res.status < 400) {
        await res.body?.cancel();
        const location = res.headers.get('location');
        if (!location) throw Error('订阅重定向缺少地址。');
        target = new URL(location, target);
        continue;
      }
      if (res.status !== 200) throw Error('订阅服务器返回 HTTP ' + res.status);
      const chunks = [];
      let bytes = 0;
      if (Number(res.headers.get('content-length')) > MAX_BYTES) throw Error('配置超过 8 MiB。');
      for await (const chunk of res.body ?? []) {
        bytes += chunk.length;
        if (bytes > MAX_BYTES) throw Error('配置超过 8 MiB。');
        chunks.push(chunk);
      }
      const header = res.headers.get('subscription-userinfo') ?? '';
      return { text: Buffer.concat(chunks, bytes).toString('utf8'), quotaHeader: header.length <= 4096 ? header : '' };
    }
    throw Error('订阅重定向次数过多。');
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

function write(file, text) {
  fs.writeFileSync(file, text, { encoding: 'utf8', mode: 0o600, flush: true });
}
function atomic(file, text) {
  write(file + '.tmp', text);
  fs.renameSync(file + '.tmp', file);
}

function createStore(dataDir) {
  const stateFile = path.join(dataDir, 'state.json');
  const profilesDir = path.join(dataDir, 'profiles');
  const journal = path.join(dataDir, 'profile-pending.json');
  fs.mkdirSync(profilesDir, { recursive: true });

  const UUID_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
  function rawFile(id) {
    if (typeof id !== 'string' || !UUID_RE.test(id)) throw Error('无效配置标识。');
    return path.join(profilesDir, id, 'import.yaml');
  }
  function quarantine(file) {
    if (!fs.existsSync(file)) return;
    try {
      fs.renameSync(file, file + '.corrupt-' + Date.now());
    } catch {
      try { fs.unlinkSync(file); } catch { /* ignore */ }
    }
  }
  function isPlainObject(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
  }
  let stateCache = null;
  function invalidateStateCache() {
    stateCache = null;
  }
  function statVersion(file) {
    try {
      const s = fs.statSync(file);
      return s.isFile() ? `${s.mtimeMs}|${s.ctimeMs}|${s.size}` : '';
    } catch {
      return '';
    }
  }
  // Publishing the journal commits both staged files. A restart finishes any pending renames.
  function recover() {
    if (!fs.existsSync(journal)) return;
    invalidateStateCache();
    let entry;
    try {
      entry = JSON.parse(fs.readFileSync(journal, 'utf8'));
    } catch {
      quarantine(journal);
      return;
    }
    const id = entry?.id;
    const operation = entry?.operation;
    if (typeof id !== 'string' || !UUID_RE.test(id) || (operation !== 'import' && operation !== 'delete')) {
      quarantine(journal);
      return;
    }
    const file = rawFile(id);
    if (operation === 'import' && fs.existsSync(file + '.tmp')) fs.renameSync(file + '.tmp', file);
    if (fs.existsSync(stateFile + '.tmp')) {
      let validTmp = false;
      try {
        JSON.parse(fs.readFileSync(stateFile + '.tmp', 'utf8'));
        validTmp = true;
      } catch {
        quarantine(stateFile + '.tmp');
      }
      if (validTmp) fs.renameSync(stateFile + '.tmp', stateFile);
    }
    if (operation === 'delete') fs.rmSync(path.dirname(file), { recursive: true, force: true });
    fs.unlinkSync(journal);
  }
  function recoverOrphanProfiles() {
    const recovered = [];
    try {
      for (const dirent of fs.readdirSync(profilesDir, { withFileTypes: true })) {
        if (!dirent.isDirectory() || !UUID_RE.test(dirent.name)) continue;
        const yamlPath = path.join(profilesDir, dirent.name, 'import.yaml');
        if (!fs.existsSync(yamlPath)) continue;
        recovered.push({
          id: dirent.name,
          name: nextName(recovered, dirent.name),
          url: '',
          quotaHeader: '',
          quotaTime: 0,
        });
      }
    } catch { /* ignore */ }
    return recovered;
  }
  function readDiskState() {
    if (!fs.existsSync(stateFile)) return {};
    try {
      const parsed = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
      if (!isPlainObject(parsed)) throw Error('invalid state root');
      if (parsed.profiles !== undefined && !Array.isArray(parsed.profiles)) throw Error('invalid profiles');
      return parsed;
    } catch {
      quarantine(stateFile);
      const profiles = recoverOrphanProfiles();
      const restored = {
        activeId: profiles[0]?.id ?? '',
        profiles, residentialNodes: [],
        selections: {},
        geminiTargets: {},
        dnsTargets: {},
        lastTestSummary: '',
        settings: { ...DEFAULTS },
      };
      persist(restored);
      return restored;
    }
  }
  function getState() {
    recover();
    const version = statVersion(stateFile);
    if (version && stateCache && stateCache.version === version) {
      return structuredClone(stateCache.state);
    }
    const disk = readDiskState();
    const safeProfiles = (Array.isArray(disk.profiles) ? disk.profiles : [])
      .filter(p => isPlainObject(p) && typeof p.id === 'string' && UUID_RE.test(p.id) && typeof p.name === 'string');
    const safeSettings = { ...DEFAULTS };
    if (isPlainObject(disk.settings)) {
      for (const [k, v] of Object.entries(disk.settings)) {
        if (!Object.hasOwn(DEFAULTS, k)) continue;
        if (typeof v === typeof DEFAULTS[k] && (!ENUMS[k] || ENUMS[k].includes(v))) safeSettings[k] = v;
      }
      if (!Object.hasOwn(disk.settings, 'takeoverMode')) {
        safeSettings.takeoverMode = safeSettings.tunMode ? 'tun' : 'system-proxy';
      }
    }
    safeSettings.systemProxy = safeSettings.takeoverMode === 'system-proxy';
    safeSettings.tunMode = safeSettings.takeoverMode === 'tun';
    const activeId = typeof disk.activeId === 'string' && safeProfiles.some(p => p.id === disk.activeId)
      ? disk.activeId : (safeProfiles[0]?.id ?? '');
    const state = {
      activeId,
      profiles: safeProfiles,
      residentialNodes: Array.isArray(disk.residentialNodes) ? disk.residentialNodes : [],
      selections: isPlainObject(disk.selections) ? disk.selections : {},
      geminiTargets: isPlainObject(disk.geminiTargets) ? disk.geminiTargets : {},
      dnsTargets: isPlainObject(disk.dnsTargets) ? disk.dnsTargets : {},
      chainConfigs: Object.fromEntries(safeProfiles.map(({ id }) => {
        const rawCfg = disk.chainConfigs?.[id] || {};
        const config = { ...EXT_CHAIN_DEFAULTS, aiPresets: [...EXT_CHAIN_DEFAULTS.aiPresets], customDomains: [] };
        for (const key of Object.keys(DEFAULT_CHAIN)) {
          const value = rawCfg[key];
          if (typeof value === typeof config[key] && (key !== 'scope' || ['gemini', 'all', 'select'].includes(value))) config[key] = value;
        }
        if (typeof rawCfg.exitResidentialId === 'string' && rawCfg.exitResidentialId) config.exitResidentialId = rawCfg.exitResidentialId;
        if (typeof rawCfg.exitProfileId === 'string' && rawCfg.exitProfileId) {
          config.exitProfileId = rawCfg.exitProfileId;
          config.exitProxyName = typeof rawCfg.exitProxyName === 'string' ? rawCfg.exitProxyName : '';
          delete config.exitResidentialId;
        }
        if (rawCfg.missingExit === true) config.missingExit = true;
        if (typeof rawCfg.failover === 'boolean') config.failover = rawCfg.failover;
        if (typeof rawCfg.strictNoFallback === 'boolean') config.strictNoFallback = rawCfg.strictNoFallback;
        if (Array.isArray(rawCfg.aiPresets)) config.aiPresets = sanitizePresets(rawCfg.aiPresets);
        if (Array.isArray(rawCfg.customDomains)) config.customDomains = normalizeCustomDomains(rawCfg.customDomains).valid;
        return [id, config];
      })),
      lastTestSummary: typeof disk.lastTestSummary === 'string' ? disk.lastTestSummary : '',
      settings: safeSettings,
    };
    for (const p of state.profiles) p.quota = parseQuota(p.quotaHeader);
    const cachedVersion = statVersion(stateFile);
    if (cachedVersion) stateCache = { version: cachedVersion, state: structuredClone(state) };
    return state;
  }
  function persist(state) {
    invalidateStateCache();
    atomic(stateFile, JSON.stringify(state));
    const version = statVersion(stateFile);
    if (version) stateCache = { version, state: structuredClone(state) };
    return state;
  }
  // Cache allow-listed display fields, never a transport, a password or the source YAML.
  // Connection, probe and save paths always read the selected source from disk.
  const profileCatalog = new Map();
  function readProfileCatalog(state) {
    const catalog = new Map();
    const activeIds = new Set(state.profiles.map(p => p.id));
    for (const cachedId of profileCatalog.keys()) {
      if (!activeIds.has(cachedId)) profileCatalog.delete(cachedId);
    }
    for (const { id, name } of state.profiles) {
      try {
        const file = rawFile(id);
        const stat = fs.statSync(file);
        if (stat.size > 8 * 1024 * 1024 || !stat.isFile()) continue;
        const version = [stat.mtimeMs, stat.ctimeMs, stat.size, name].join('|');
        let cached = profileCatalog.get(id);
        if (cached?.version !== version) {
          const items = scanProfileExits({ id, name, rawYaml: fs.readFileSync(file, 'utf8') }).map(profileExitMetadata);
          cached = { version, items };
          profileCatalog.set(id, cached);
        }
        catalog.set(id, cached.items);
      } catch { profileCatalog.delete(id); }
    }
    return catalog;
  }
  function getProfileVersion(id) {
    try { return statVersion(rawFile(id)); } catch { return ''; }
  }

  // Read only the referenced sources on the connection path. Never resolve a missing
  // reference by its display name in the active subscription.
  function readProfileExits(state, activeId, ...refs) {
    const wanted = new Set(refs.map(ref => ref?.exitProfileId).filter(Boolean));
    const result = [];
    for (const { id, name } of state.profiles) {
      if (id === activeId || (refs.length && !wanted.has(id))) continue;
      try {
        const file = rawFile(id);
        if (fs.statSync(file).size > 8 * 1024 * 1024) continue;
        for (const item of scanProfileExits({ id, name, rawYaml: fs.readFileSync(file, 'utf8') })) {
          if (!refs.length || refs.some(ref => ref?.exitProfileId === id && ref.exitProxyName === item.name)) result.push(item);
        }
      } catch { /* A missing or unreadable source cannot contribute a transport. */ }
    }
    return result;
  }

  function refreshProfileExits(state, sourceId, exits) {
    profileCatalog.delete(sourceId);
    for (const cfg of Object.values(state.chainConfigs)) {
      if (cfg.exitProfileId !== sourceId) continue;
      if (findProfileExit(exits, cfg)) {
        cfg.exit = cfg.exitProxyName;
        delete cfg.missingExit;
      } else {
        cfg.missingExit = true;
        cfg.exit = '';
        if (!cfg.strictNoFallback) cfg.enabled = false;
      }
    }
    for (const [id, target] of Object.entries(state.geminiTargets)) {
      if (target?.exitProfileId === sourceId && !findProfileExit(exits, target)) state.geminiTargets[id] = '';
    }
  }
  const initial = getState();
  let migrate = !fs.existsSync(stateFile);
  for (const p of initial.profiles) {
    if (p.url && LEGACY.has(createHash('sha256').update(p.name.trim()).digest('hex'))) {
      p.name = nextName(initial.profiles, p.id);
      migrate = true;
    }
  }
  // Recover the identity of selections saved by versions which only stored a display name,
  // while the original subscription and its collision suffixes are still available.
  for (const { id } of initial.profiles) {
    const chainConfig = initial.chainConfigs[id];
    const selections = initial.selections[id];
    if (!chainConfig.enabled || chainConfig.scope !== 'select' || !selections || !Object.values(selections).some(v => typeof v === 'string')) continue;
    try {
      const { appliedSummary: { chain } } = renderRuntimeConfig({ rawYaml: fs.readFileSync(rawFile(id), 'utf8'),
        residentialNodes: initial.residentialNodes, chainConfig, crossProfileExits: readProfileExits(initial, id, chainConfig) });
      for (const [group, member] of Object.entries(selections)) {
        if (member !== chain.chainName && member !== chain.effectiveTarget) continue;
        selections[group] = { syntheticChain: true };
        migrate = true;
      }
    } catch { /* An unreadable profile has no provable synthetic name. */ }
  }
  // Replace legacy automatically generated titles before exposing any profile catalogs.
  const occupied = new Set(initial.residentialNodes.map(n => n.name));
  const migratedNodes = initial.residentialNodes.map(node => {
    const oldTitle = Array.from(node.ispTag + ' · ' + node.server).slice(0, 64).join('');
    if (node.name !== oldTitle && !(node.name.startsWith(oldTitle + ' ') && /^\d+$/.test(node.name.slice(oldTitle.length + 1)))) return node;
    occupied.delete(node.name);
    const updated = normalizeResidentialNode({ ...node, name: '' }, [...occupied]);
    occupied.add(updated.name);
    return updated;
  });
  if (migratedNodes.some((node, i) => node !== initial.residentialNodes[i])) {
    replaceResidential(initial, migratedNodes);
    migrate = true;
  }
  if (migrate) persist(initial);

  function find(state, id) {
    const p = state.profiles.find(entry => entry.id === id);
    if (!p) throw Error('配置不存在。');
    return p;
  }
  function change(fn) {
    const state = getState();
    fn(state);
    return persist(state);
  }
  function commitProfile(state, id, operation) {
    write(stateFile + '.tmp', JSON.stringify(state));
    atomic(journal, JSON.stringify({ id, operation }));
    recover();
    return state;
  }
  // Names are profile-specific. Rebind by residential ID before publishing an edit
  // so a renamed subscription proxy cannot silently become the configured exit.
  function rebindResidential(state, pid, oldNames, newNames) {
    const replacements = new Map();
    for (const [id, name] of oldNames) {
      if (newNames.get(id) !== name) replacements.set(name, newNames.get(id) ?? '');
    }
    const chain = state.chainConfigs[pid];
    if (chain && !chain.exitProfileId) {
      const exitId = chain.exitResidentialId || [...oldNames].find(([, name]) => name === chain.exit)?.[0];
      if (exitId && newNames.has(exitId)) {
        chain.exitResidentialId = exitId;
      } else if (exitId && chain.enabled && chain.strictNoFallback) {
        chain.exitResidentialId = exitId;
        chain.missingExit = true;
        chain.exit = '';
      } else if (exitId) {
        delete chain.exitResidentialId;
        chain.exit = '';
        chain.enabled = false;
      }
    }
    for (const key of ['entry', 'exit']) {
      if ((key === 'exit' && chain?.exitProfileId) || !replacements.has(chain?.[key])) continue;
      chain[key] = replacements.get(chain[key]);
      if (!chain[key] && !chain.missingExit) chain.enabled = false;
    }
    for (const targets of [state.geminiTargets, state.dnsTargets]) {
      if (replacements.has(targets[pid])) targets[pid] = replacements.get(targets[pid]);
    }
    const selections = state.selections[pid] ?? {};
    for (const [group, member] of Object.entries(selections)) {
      if (!replacements.has(member)) continue;
      if (replacements.get(member)) selections[group] = replacements.get(member);
      else delete selections[group];
    }
  }
  function updateResidentialBindings(state, id, next, updatedYaml) {
    let raw, oldNames;
    try {
      raw = fs.readFileSync(rawFile(id), 'utf8');
      oldNames = resolveResidential(raw, state.residentialNodes).nameMap;
    } catch {
      // The old YAML cannot identify which same-named proxy a saved chain meant.
      // Require a fresh selection on repair instead of silently changing its exit.
      const chain = state.chainConfigs[id];
      if (chain?.enabled && chain.strictNoFallback) {
        chain.missingExit = true;
        chain.exit = '';
      } else if (chain) chain.enabled = false;
      return;
    }
    rebindResidential(state, id, oldNames, resolveResidential(updatedYaml ?? raw, next).nameMap);
  }
  function replaceResidential(state, next) {
    for (const { id } of state.profiles) updateResidentialBindings(state, id, next);
    state.residentialNodes = next;
  }
  function addResidentialNodes(incomingNodes) {
    if (!Array.isArray(incomingNodes)) throw Error('住宅 IP 列表无效。');
    const state = getState();
    if (incomingNodes.length + state.residentialNodes.length > MAX_RESIDENTIAL_NODES) throw Error('最多保存 64 个住宅 IP。');
    const names = state.residentialNodes.map(n => n.name);
    const added = incomingNodes.map(raw => {
      if (!isPlainObject(raw)) throw Error('住宅 IP 节点数据无效。');
      const node = normalizeResidentialNode({ ...raw, id: randomUUID() }, names);
      names.push(node.name);
      return node;
    });
    state.residentialNodes.push(...added);
    return { added, state: persist(state) };
  }
  function saveResidentialNode(patch) {
    if (!isPlainObject(patch)) throw Error('住宅 IP 节点数据无效。');
    if (patch.id === undefined || patch.id === null || patch.id === '') {
      const { added, state } = addResidentialNodes([patch]);
      return { node: added[0], state };
    }
    const state = getState();
    const index = state.residentialNodes.findIndex(n => n.id === patch.id);
    if (index < 0) throw Error('住宅 IP 不存在。');
    const previous = state.residentialNodes[index];
    const names = state.residentialNodes.filter(n => n !== previous).map(n => n.name);
    const input = { ...previous, ...patch, id: previous.id, createdAt: previous.createdAt };
    for (const [key, flag] of [['server', 'keepServer'], ['port', 'keepPort'], ['username', 'keepUsername']]) {
      if (patch[flag] === true && (patch[key] == null || patch[key] === '')) input[key] = previous[key];
    }
    if (patch.keepPassword === true) input.password = previous.password;
    if (patch.clearUsername === true) input.username = '';
    if (patch.clearPassword === true) input.password = '';
    const node = normalizeResidentialNode(input, names);
    if (node.name === previous.name) state.residentialNodes[index] = node;
    else replaceResidential(state, state.residentialNodes.map(n => n === previous ? node : n));
    return { node, state: persist(state) };
  }
  function save({ existingId, name = '', url = '', text, quotaHeader = '' }) {
    validateProfile(text);
    const state = getState();
    const p = existingId ? find(state, existingId) : { id: randomUUID() };
    const file = rawFile(p.id);
    if (existingId && state.residentialNodes.length) updateResidentialBindings(state, p.id, state.residentialNodes, text);
    Object.assign(p, { name: name.trim() || nextName(state.profiles, p.id), url,
      quotaHeader, quotaTime: url ? Date.now() : 0, quota: parseQuota(quotaHeader) });
    if (!existingId) { state.profiles.push(p); state.activeId = p.id; }
    else refreshProfileExits(state, p.id, scanProfileExits({ id: p.id, name: p.name, rawYaml: text }));
    state.chainConfigs[p.id] ??= { ...EXT_CHAIN_DEFAULTS, aiPresets: [...EXT_CHAIN_DEFAULTS.aiPresets], customDomains: [] };
    fs.mkdirSync(path.dirname(file), { recursive: true });
    write(file + '.tmp', text);
    return commitProfile(state, p.id, 'import');
  }
  function setTarget(key, kind, id, target) {
    return change(s => {
      find(s, id);
      const raw = fs.readFileSync(rawFile(id), 'utf8');
      if (kind === 'gemini' && target?.exitProfileId) {
        const { exitProfileId, exitProxyName } = requireProfileExit(readProfileExits(s, id, target), target);
        s[key][id] = { exitProfileId, exitProxyName };
        return;
      }
      const validated = validateTarget(raw, kind, target, { residentialNodes: s.residentialNodes });
      s[key][id] = validated;
    });
  }
  return {
    getState, parseQuota, addResidentialNodes, saveResidentialNode, readProfileExits, readProfileCatalog, getProfileVersion,
    deleteResidentialNode: id => change(s => {
      if (!s.residentialNodes.some(n => n.id === id)) throw Error('住宅 IP 不存在。');
      replaceResidential(s, s.residentialNodes.filter(n => n.id !== id));
    }),
    saveSettings(patch) {
      return change(s => {
        for (const [key, value] of Object.entries(patch)) {
          if (!Object.hasOwn(DEFAULTS, key)) continue;
          if (typeof value !== typeof DEFAULTS[key] || (ENUMS[key] && !ENUMS[key].includes(value))) throw Error('无效设置。');
          s.settings[key] = value;
        }
        if (Object.hasOwn(patch, 'takeoverMode')) {
          s.settings.systemProxy = s.settings.takeoverMode === 'system-proxy';
          s.settings.tunMode = s.settings.takeoverMode === 'tun';
        } else if (Object.hasOwn(patch, 'tunMode')) {
          s.settings.takeoverMode = patch.tunMode ? 'tun' : 'system-proxy';
          s.settings.systemProxy = !patch.tunMode;
          s.settings.tunMode = Boolean(patch.tunMode);
        } else if (Object.hasOwn(patch, 'systemProxy')) {
          s.settings.takeoverMode = patch.systemProxy ? 'system-proxy' : 'tun';
          s.settings.systemProxy = Boolean(patch.systemProxy);
          s.settings.tunMode = !patch.systemProxy;
        }
      });
    },
    importYaml: ({ existingId, name, text }) => save({ existingId, name, text }),
    async importSubscription({ existingId, name, url, mixedPort = null }) {
      const settings = getState().settings;
      const result = await download(url, {
        privacyDns: settings.privacyDns,
        privacyProvider: settings.privacyProvider,
        ipv6: settings.ipv6,
        mixedPort: settings.privacyDns ? mixedPort : null,
      });
      return save({ existingId, name, url, ...result });
    },
    renameProfile: (id, name) => change(s => { find(s, id).name = name.trim() || nextName(s.profiles, id); }),
    deleteProfile(id) {
      const s = getState();
      find(s, id);
      s.profiles = s.profiles.filter(p => p.id !== id);
      refreshProfileExits(s, id, []);
      if (s.activeId === id) s.activeId = s.profiles[0]?.id ?? '';
      for (const key of ['selections', 'geminiTargets', 'dnsTargets', 'chainConfigs']) delete s[key][id];
      return commitProfile(s, id, 'delete');
    },
    setActiveProfile: id => change(s => { s.activeId = find(s, id).id; }),
    setSelection: (id, group, node) => change(s => {
      find(s, id);
      s.selections[id] = { ...s.selections[id], [group]: node };
    }),
    setGeminiTarget: (id, target) => setTarget('geminiTargets', 'gemini', id, target),
    setChainConfig: (id, patch) => change(s => {
      find(s, id);
      if (!isPlainObject(patch)) throw Error('无效的链式配置。');
      const next = { ...EXT_CHAIN_DEFAULTS, ...(s.chainConfigs[id] || {}) };
      for (const [key, value] of Object.entries(patch)) {
        if (Object.hasOwn(DEFAULT_CHAIN, key)) {
          if (typeof value !== typeof DEFAULT_CHAIN[key] ||
            (key === 'scope' && !['gemini', 'all', 'select'].includes(value))) throw Error('无效的链式配置。');
          next[key] = value;
        } else if (key === 'failover' || key === 'strictNoFallback') {
          if (typeof value !== 'boolean') throw Error('无效的链式容灾设置。');
          next[key] = value;
        } else if (key === 'aiPresets') {
          next.aiPresets = sanitizePresets(value);
        } else if (key === 'customDomains') {
          const cleaned = normalizeCustomDomains(value);
          if (cleaned.invalid.length) throw Error('包含无效自定义域名：' + cleaned.invalid[0]);
          next.customDomains = cleaned.valid;
        }
      }
      const crossProfileExits = readProfileExits(s, id, patch.exitProfileId ? patch : next);
      const explicitResidentialId = typeof patch.exitResidentialId === 'string' && patch.exitResidentialId
        ? patch.exitResidentialId : '';
      if (patch.exitProfileId) {
        const selected = requireProfileExit(crossProfileExits, patch);
        next.exitProfileId = selected.exitProfileId;
        next.exit = next.exitProxyName = selected.exitProxyName;
        if (selected.isResidential && patch.strictNoFallback === undefined) next.strictNoFallback = true;
        delete next.exitResidentialId;
        delete next.missingExit;
      } else if (explicitResidentialId) {
        delete next.exitProfileId;
        delete next.exitProxyName;
        next.exitResidentialId = explicitResidentialId;
        delete next.missingExit;
      } else if (Object.hasOwn(patch, 'exit') && (patch.exit || !next.enabled)) {
        delete next.exitProfileId;
        delete next.exitProxyName;
        delete next.exitResidentialId;
        delete next.missingExit;
      }
      if (next.exitProfileId && !findProfileExit(crossProfileExits, next)) next.missingExit = true;
      if (next.missingExit && !next.strictNoFallback) {
        next.enabled = false;
        next.exit = '';
        delete next.exitResidentialId;
        delete next.exitProfileId;
        delete next.exitProxyName;
        delete next.missingExit;
      }
      if (next.enabled || patch.entry || patch.exit || patch.exitProfileId || explicitResidentialId) {
        const graph = createChainGraph(fs.readFileSync(rawFile(id), 'utf8'), { residentialNodes: s.residentialNodes, crossProfileExits });
        if (explicitResidentialId) {
          const resolvedName = graph.residential.nameMap.get(explicitResidentialId);
          if (!resolvedName) throw Error('所选住宅节点不存在或已被删除，请重新选择。');
          next.exit = resolvedName;
          next.exitResidentialId = explicitResidentialId;
        } else if (!next.missingExit && !next.exitProfileId) {
          const exitId = [...graph.residential.nameMap].find(([, name]) => name === next.exit)?.[0];
          if (exitId) next.exitResidentialId = exitId;
        }
        if (next.enabled || (next.entry && next.exit)) {
          const analysis = graph.analyze(next);
          if (!analysis.ok) throw Error(analysis.error);
        } else {
          const { entries, exits } = graph.catalog();
          if ((next.entry && !entries.some(p => p.name === next.entry)) ||
              (next.exit && !next.exitProfileId && !exits.some(p => !p.exitProfileId && p.name === next.exit))) {
            throw Error('请选择有效的中转或落地节点。');
          }
        }
      }
      s.chainConfigs[id] = next;
    }),
    setDnsTarget: (id, target) => setTarget('dnsTargets', 'dns', id, target),
    readRawProfile(id) { find(getState(), id); return fs.readFileSync(rawFile(id), 'utf8'); },
    setLastTestSummary: summary => change(s => { s.lastTestSummary = summary; })
  };
}

module.exports = { createStore, parseQuota, httpsRequestViaProxy };
