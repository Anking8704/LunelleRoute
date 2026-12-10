'use strict';

const yaml = require('js-yaml');
const { injectResidentialIntoYaml, maskEndpoint, RESERVED_NAMES } = require('./residentialProxy');

const CHAIN_PROXY_BASE_NAME = '链式落地';
const DEFAULT_CHAIN = Object.freeze({ enabled: false, entry: '', exit: '', scope: 'gemini', optimizeMux: true });
const builtins = new Set(RESERVED_NAMES);
const groupTypes = new Set(['select', 'url-test', 'fallback', 'load-balance']);
const proxyTypes = new Set('http socks5 ss ssr vmess vless trojan snell hysteria hysteria2 wireguard tuic shadowquic gost-relay ssh mieru anytls sudoku masque trusttunnel openvpn tailscale zerotier easytier'.split(' '));
const udpTransports = new Set(['hysteria', 'hysteria2', 'tuic', 'wireguard']);
const array = value => Array.isArray(value) ? value : [];

// Mihomo decodes some scalar fields as strings (passwords, headers). Do not
// round a long decimal or strip its leading zeros when copying a transport.
const numbers = ['int', 'float'].map(key => {
  const type = yaml.types[key];
  return new yaml.Type(type.tag, { kind: 'scalar', resolve: type.resolve, construct(text) {
    const n = type.construct(text);
    return String(n) === text && (!Number.isInteger(n) || Number.isSafeInteger(n)) ? n : text;
  } });
});
const chainSchema = yaml.CORE_SCHEMA.extend({ implicit: [yaml.types.merge, ...numbers] });

function uniqueName(base, taken) {
  let name = base;
  for (let i = 2; taken.has(name); i++) name = base + ' ' + i;
  return name;
}

function defaultRouteTarget(conf) {
  const groups = array(conf['proxy-groups']);
  const visible = groups.filter(g => typeof g?.name === 'string' && g.name && !g.name.includes(',') &&
    g.hidden !== true && g.name !== 'GLOBAL');
  if (visible.length === 1) return visible[0].name;
  return uniqueName('代理节点', new Set([...groups, ...array(conf.proxies)].map(p => p?.name)));
}

function resolveResidential(rawYaml, residentialNodes = [], document) {
  if (!residentialNodes.length) return { nodes: [], nameMap: new Map() };
  const doc = document ?? yaml.load(rawYaml, { schema: chainSchema });
  const reserved = array(doc.rules).length ? [] : [defaultRouteTarget(doc)];
  return injectResidentialIntoYaml(rawYaml, residentialNodes, reserved);
}

function createChainGraph(rawYaml, { residentialNodes = [] } = {}) {
  if (typeof rawYaml !== 'string' || Buffer.byteLength(rawYaml) > 8 * 1024 * 1024) throw Error('订阅 YAML 无效。');
  const doc = yaml.load(rawYaml, { schema: chainSchema });
  const nodes = new Map(), groups = new Set(), duplicates = new Set();
  function add(node, isGroup) {
    if (typeof node?.name !== 'string' || !node.name || typeof node.type !== 'string') return;
    if (nodes.has(node.name)) duplicates.add(node.name);
    nodes.set(node.name, node);
    if (isGroup) groups.add(node.name);
  }
  for (const p of array(doc?.proxies)) add(p, false);
  for (const g of array(doc?.['proxy-groups'])) add(g, true);
  const concrete = [...nodes.keys()].filter(name => !groups.has(name));
  const residential = resolveResidential(rawYaml, residentialNodes, doc);
  const residentialIds = [...residential.nameMap.keys()];
  const metadata = new Map();
  residential.nodes.forEach((node, i) => {
    add(node, false);
    const saved = residentialNodes[i];
    metadata.set(node.name, { isResidential: true, residentialId: residentialIds[i], ispTag: saved.ispTag ?? '自定义',
      maskedEndpoint: maskEndpoint(node.server, node.port), udp: node.udp });
  });
  const providers = doc?.['proxy-providers'] ?? {};
  const reservedNames = new Set([...builtins, ...nodes.keys(), ...Object.keys(providers)]);
  for (const provider of Object.values(providers)) {
    for (const proxy of array(provider?.payload)) if (proxy?.name != null) reservedNames.add(String(proxy.name));
  }
  function dependencies(name) {
    const node = nodes.get(name);
    const edges = [];
    if (node['dialer-proxy']) edges.push(node['dialer-proxy']);
    if (groups.has(name)) {
      for (const member of array(node.proxies)) edges.push(member);
      if (node['empty-fallback']) edges.push(node['empty-fallback']);
      // Include-all selectors can acquire the synthetic exit at runtime. Treat
      // every static proxy as reachable, even if a provider filter may narrow it.
      if (node['include-all'] || node['include-all-proxies']) for (const member of concrete) edges.push(member);
      const used = node['include-all'] || node['include-all-providers'] ? Object.keys(providers) : array(node.use);
      for (const key of used) {
        const provider = Object.hasOwn(providers, key) && providers[key];
        if (!provider) throw Error('策略组引用了不存在的节点提供者。');
        if (provider.override?.['dialer-proxy']) edges.push(provider.override['dialer-proxy']);
        for (const p of array(provider.payload)) if (p?.['dialer-proxy']) edges.push(p['dialer-proxy']);
      }
    }
    return edges;
  }
  function walk(start, forbidden) {
    const seen = new Set(), active = new Set(), work = [[start, false]];
    while (work.length) {
      const [name, leave] = work.pop();
      if (leave) { active.delete(name); continue; }
      if (name === forbidden || active.has(name)) throw Error('链路存在环路或中转依赖落地节点。');
      if (name === 'GLOBAL') throw Error('链路不能依赖动态 GLOBAL 策略。');
      if (builtins.has(name) || seen.has(name)) continue;
      if (!nodes.has(name) || duplicates.has(name)) throw Error('链路引用了不存在或重名的节点。');
      seen.add(name);
      active.add(name);
      work.push([name, true]);
      for (const member of dependencies(name)) work.push([member, false]);
    }
    return seen;
  }
  function eligible(name) {
    const n = nodes.get(name);
    return n && !builtins.has(name) && !duplicates.has(name) &&
      (groups.has(name) ? groupTypes.has(n.type) : proxyTypes.has(n.type));
  }
  function hasUpstream(reachable) {
    for (const name of reachable) {
      const n = nodes.get(name);
      if (groups.has(name) ? array(n.use).length || n['include-all-providers'] || n['include-all'] : proxyTypes.has(n.type)) return true;
    }
    return false;
  }
  function catalog() {
    const entries = [], exits = [], homeExits = [];
    for (const [name, { type }] of nodes) {
      if (!eligible(name)) continue;
      try { if (!hasUpstream(walk(name))) continue; } catch { continue; }
      const isGroup = groups.has(name);
      entries.push({ name, type, isGroup, ...metadata.get(name) });
      if (metadata.has(name)) homeExits.push({ name, type, ...metadata.get(name) });
      else if (!isGroup) exits.push({ name, type });
    }
    return { entries, exits: [...homeExits, ...exits] };
  }
  function analyze({ entry, exit, optimizeMux = true, strictNoFallback = false, failover = true, ipv6 = false }) {
    const first = nodes.get(entry), last = nodes.get(exit);
    const result = { ok: false, warnings: [], entryType: first?.type, exitType: last?.type,
      supportsUdp: false, strippedSmux: false, isResidentialExit: metadata.has(exit) };
    try {
      if (!eligible(entry)) throw Error('请选择有效的中转节点或策略组。');
      if (!eligible(exit) || groups.has(exit)) throw Error('落地必须是订阅中的具体代理节点。');
      walk(exit);
      const reachable = walk(entry, exit);
      if (!hasUpstream(reachable)) throw Error('中转策略组没有可用的代理节点。');
      const path = [...reachable].map(name => nodes.get(name));
      if (path.some(p => p['dialer-proxy'])) result.warnings.push('中转已有前置代理，三跳及以上链路可能增加延迟。');
      if (last.smux?.enabled) {
        result.strippedSmux = optimizeMux !== false;
        if (result.strippedSmux) result.warnings.push('已移除链式落地副本的 smux，避免多层复用放大尾延迟。');
        else if (path.some(p => p.smux?.enabled)) result.warnings.push('中转与落地同时启用 smux，可能增加尾延迟。');
      }
      const udp = p => p.type !== 'http' && (udpTransports.has(p.type) || p.udp === true);
      const entryUdp = path.every(p => groups.has(p.name) ? !p['disable-udp'] : udp(p)) &&
        path.some(p => !groups.has(p.name));
      result.supportsUdp = entryUdp && udp(last);
      if (!result.supportsUdp) result.warnings.push('此链路的 UDP 支持不完整或无法确认，请以实际协议能力为准。');
      if (result.isResidentialExit) {
        if (ipv6) result.warnings.push('当前已开启 IPv6，可能导致本机 IPv6 泄漏非住宅归属地，建议关闭 IPv6。');
        if (!udp(last)) result.warnings.push('此住宅出口不支持 UDP 或未启用 UDP，建议保持阻断 QUIC UDP 443。');
        if (!strictNoFallback && failover) result.warnings.push('已开启容灾回退，住宅节点异常时可能回退到机场机房 IP；若用于 AI/防风控养号建议开启防串 IP 严格模式。');
      }
      return { ...result, ok: true };
    } catch (error) {
      return { ...result, error: error.message };
    }
  }
  function build(options) {
    const result = analyze(options);
    if (!result.ok) throw Error(result.error);
    const taken = new Set([...reservedNames, ...(options.takenNames ?? [])]);
    const chainName = uniqueName(CHAIN_PROXY_BASE_NAME, taken);
    const proxyNode = structuredClone(nodes.get(options.exit));
    proxyNode.name = chainName;
    proxyNode['dialer-proxy'] = options.entry;
    if (result.strippedSmux) delete proxyNode.smux;
    return { chainName, proxyNode, warnings: result.warnings, isResidentialExit: result.isResidentialExit, supportsUdp: result.supportsUdp };
  }
  function singleHop(name, taken) {
    const node = nodes.get(name);
    if (groups.has(name) || !node['dialer-proxy']) return;
    const copy = structuredClone(node);
    copy.name = uniqueName('单跳基线', new Set([...reservedNames, ...taken]));
    delete copy['dialer-proxy'];
    return copy;
  }
  return { catalog, analyze, build, singleHop, residential, reservedNames, dependenciesOf: name => walk(name) };
}

function analyzeChain(options) {
  try { return createChainGraph(options.rawYaml, options).analyze(options); }
  catch { return { ok: false, error: '订阅 YAML 无效。', warnings: [], supportsUdp: false, strippedSmux: false, isResidentialExit: false }; }
}
const extractChainCatalog = (rawYaml, options) => createChainGraph(rawYaml, options).catalog();
const buildChainedProxy = options => createChainGraph(options.rawYaml, options).build(options);

function prepareChainProbes({ rawYaml, entry, exit, candidates, maxCandidates = 6, optimizeMux = true, delays = new Map(), residentialNodes = [], ...settings }) {
  const graph = createChainGraph(rawYaml, { residentialNodes });
  const { exits } = graph.catalog();
  if (!exits.some(p => p.name === exit)) throw Error('请选择有效的落地节点。');
  if (!Number.isSafeInteger(maxCandidates) || maxCandidates < 1) throw Error('候选数量须为正整数。');
  let names;
  const single = entry !== undefined;
  if (single) names = [entry];
  else if (candidates !== undefined) {
    if (!Array.isArray(candidates)) throw Error('候选中转须为节点名称列表。');
    names = [...new Set(candidates)];
  } else {
    names = exits.map(p => p.name).filter(name => name !== exit);
    const latency = n => delays.get(n) > 0 ? delays.get(n) : Infinity;
    names.sort((a, b) => latency(a) - latency(b));
  }
  const nodes = [], pairs = [], takenNames = new Set();
  function append(node) {
    nodes.push(node);
    takenNames.add(node.name);
    return node.name;
  }
  function baseline(name) {
    const copy = graph.singleHop(name, takenNames);
    return copy ? append(copy) : name;
  }
  for (const name of names) {
    if (!single && !graph.analyze({ entry: name, exit, optimizeMux }).ok) continue;
    const chain = graph.build({ ...settings, entry: name, exit, optimizeMux, takenNames });
    append(chain.proxyNode);
    pairs.push({ entry: name, entryProbe: baseline(name), chainName: chain.chainName, warnings: chain.warnings });
    if (pairs.length === maxCandidates) break;
  }
  if (!pairs.length) throw Error('没有可与此落地组成链路的中转节点。');
  return { exit, pairs, nodes, directProbe: single ? baseline(exit) : null };
}

async function measureChainProbes(batch, measure, onResult = () => {}) {
  const { pairs, directProbe, exit } = batch;
  const probe = async name => {
    const ms = await measure(name);
    return Number.isFinite(ms) && ms > 0 ? ms : null;
  };
  const direct = directProbe ? probe(directProbe) : null;
  const results = [];
  let cursor = 0;
  const workers = Array.from({ length: Math.min(3, pairs.length) }, async () => {
    while (cursor < pairs.length) {
      const pair = pairs[cursor++];
      const [entryMs, chainMs] = await Promise.all([probe(pair.entryProbe), probe(pair.chainName)]);
      const row = { entry: pair.entry, entryMs, chainMs, ok: chainMs !== null,
        overheadMs: chainMs && entryMs ? Math.max(0, chainMs - entryMs) : null };
      results.push(row);
      onResult(row, results.length, pairs.length);
    }
  });
  const [exitDirectMs] = await Promise.all([direct, ...workers]);
  if (directProbe) {
    const row = results[0];
    return { ...row, exit, exitDirectMs, warnings: pairs[0].warnings,
      summary: row.ok ? '链式 HTTPS 延迟 ' + row.chainMs + ' ms' : '链式 HTTPS 探测未成功。',
      tone: row.ok ? 'good' : 'bad' };
  }
  results.sort((a, b) => (a.chainMs ?? Infinity) - (b.chainMs ?? Infinity));
  const best = results.find(r => r.ok);
  return { ok: Boolean(best), exit, bestEntry: best?.entry ?? null, bestChainMs: best?.chainMs ?? null,
    bestOverheadMs: best?.overheadMs ?? null, results };
}

module.exports = { CHAIN_PROXY_BASE_NAME, DEFAULT_CHAIN, analyzeChain, buildChainedProxy, extractChainCatalog,
  createChainGraph, resolveResidential, defaultRouteTarget, uniqueName, prepareChainProbes, measureChainProbes };
