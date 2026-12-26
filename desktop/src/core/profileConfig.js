'use strict';

const yaml = require('js-yaml');
const { isIP } = require('node:net');
const { DEFAULT_CHAIN, chainSchema, createChainGraph, resolveResidential, defaultRouteTarget, uniqueName,
  findProfileExit, directProfileProxy, MISSING_PROFILE_EXIT } = require('./chainProxy');
const { STUN_BLOCK_RULES } = require('./residentialProxy');
const STUN_BLOCK_SET = new Set(STUN_BLOCK_RULES);
const { buildAiChainRules, buildAntigravityRules } = require('./aiPresets');
const TUN_STACKS = Object.freeze(['mixed', 'gvisor', 'system']);
const DEFAULT_DNS = 'nameserver:\n  - https://dns.alidns.com/dns-query\n  - https://doh.pub/dns-query\ndefault-nameserver:\n  - 223.5.5.5\n  - 119.29.29.29\nenhanced-mode: fake-ip\n';
const DEFAULT_FAKE_IP_FILTER = Object.freeze([
  'localhost',
  '*.lan',
  '*.local',
  '+.localdomain',
  'dns.msftncsi.com',
  '+.msftconnecttest.com',
  '+.msftncsi.com',
  'localhost.ptlogin2.qq.com',
  'localhost.sec.qq.com',
  'time.*.com',
  'time.*.gov',
  'time.*.edu.cn',
  'time.*.apple.com',
  'ntp.*.com',
  '+.ntp.org.cn',
  '+.stun.*.*',
  '+.stun.*.*.*',
]);
const GEMINI = [
  'gemini.google.com', 'bard.google.com', 'generativelanguage.googleapis.com',
  'alkalimakersuite-pa.clients6.google.com', 'proactivebackend-pa.googleapis.com',
  'robinfrontend-pa.googleapis.com', 'assistant-s3-pa.googleapis.com', 'geller-pa.googleapis.com',
  'aistudio.google.com', 'makersuite.google.com', 'ai.google.dev', 'deepmind.google', 'deepmind.com'
];
const QUIC = 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT';
const list = value => Array.isArray(value) ? value : [];
const mapping = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const schema = yaml.CORE_SCHEMA.extend({ implicit: [yaml.types.merge] });
const dumpOptions = { schema, lineWidth: -1 };

function loadMap(text, options) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > 8 * 1024 * 1024) throw Error('配置须为 8 MiB 以内的 YAML。');
  let value;
  try { value = yaml.load(text, { schema, ...options }); }
  catch { throw Error('YAML 格式无效，请检查缩进和引号。'); }
  if (!mapping(value)) throw Error('需要 YAML 键值配置。');
  return value;
}

function targets(conf) {
  const names = new Set(['DIRECT', 'REJECT']);
  for (const item of [...list(conf['proxy-groups']), ...list(conf.proxies)]) {
    if (typeof item?.name === 'string' && item.name && !item.name.includes(',')) names.add(item.name);
  }
  return [...names];
}

function withDefaultRoute(conf) {
  const providers = mapping(conf['proxy-providers']) ? Object.keys(conf['proxy-providers']) : [];
  if (!list(conf.proxies).length && !providers.length) throw Error('配置需要 proxies 或 proxy-providers。');
  if (list(conf.rules).length) return conf;
  const groups = list(conf['proxy-groups']);
  const name = defaultRouteTarget(conf);
  if (groups.some(g => g?.name === name)) {
    conf.rules = ['MATCH,' + name];
    return conf;
  }
  const nodes = list(conf.proxies).filter(p => typeof p?.name === 'string' && !['direct', 'reject', 'pass', 'dns'].includes(p.type));
  if (!nodes.length && !providers.length) return conf;
  const group = { name, type: 'select' };
  if (nodes.length) group.proxies = nodes.map(p => p.name);
  if (providers.length) group.use = providers;
  conf['proxy-groups'] = [group, ...groups];
  conf.rules = ['MATCH,' + name];
  return conf;
}

function validateProfile(rawYaml) {
  return withDefaultRoute(loadMap(rawYaml));
}

function validateDnsOverride(text) {
  const map = loadMap(text);
  const dns = Object.keys(map).length === 1 && mapping(map.dns) ? map.dns : map;
  if (!list(dns.nameserver).length) throw Error('DNS 覆写需要至少一个 nameserver。');
  return dns;
}

function privateResolvers(urls, target) {
  if (!Array.isArray(urls) || !urls.length) throw Error('隐私 DNS 尚未就绪。');
  for (const value of urls) {
    const u = new URL(value);
    if (u.protocol !== 'https:' || !isIP(u.hostname.replace(/^\[|\]$/g, '')) ||
        u.hash || u.username || u.password) throw Error('隐私 DNS 需要数字地址的 HTTPS 端点。');
  }
  const website = target ? urls.map(u => u + '#' + encodeURIComponent(target)) : urls;
  return { enable: true, nameserver: website, 'direct-nameserver': website, 'default-nameserver': urls,
    'proxy-server-nameserver': urls, 'enhanced-mode': 'fake-ip', 'use-system-hosts': false,
    fallback: [], 'nameserver-policy': {} };
}

function protectChainDns(dns, choices) {
  const routes = new Set([...choices, 'GLOBAL', 'RULES']);
  routes.delete('DIRECT');
  let changed = false;
  function unroute(server) {
    if (typeof server !== 'string' || !server.includes('#')) return server;
    const [base, fragment] = server.split('#');
    const params = fragment.split('&').filter(p => !routes.has(decodeURIComponent(p)));
    const result = base + (params.length ? '#' + params.join('&') : '');
    if (result !== server) changed = true;
    return result;
  }
  const nodeDns = list(dns['proxy-server-nameserver']);
  const resolvers = (nodeDns.length ? nodeDns : list(dns.nameserver)).map(unroute);
  if (changed || (!nodeDns.length && dns['respect-rules'])) {
    if (!resolvers.length) throw Error('链式代理需要独立的节点 DNS，请填写 proxy-server-nameserver。');
    dns['proxy-server-nameserver'] = resolvers;
    changed = true;
  }
  const policies = dns['proxy-server-nameserver-policy'];
  if (mapping(policies)) dns['proxy-server-nameserver-policy'] = Object.fromEntries(Object.entries(policies).map(
    ([key, value]) => [key, Array.isArray(value) ? value.map(unroute) : unroute(value)]));
  return changed;
}

function normalizeTerminal(rule) {
  if (typeof rule !== 'string') return rule;
  const idx = rule.indexOf(',');
  if (idx === -1) return rule;
  const head = rule.slice(0, idx).trim().toUpperCase();
  if (head === 'FINAL') return 'MATCH,' + rule.slice(idx + 1).trim();
  return rule;
}

function ruleParts(rule) {
  if (typeof rule !== 'string') return {};
  const fields = rule.split(',');
  const type = fields[0].trim().toUpperCase();
  const last = ['AND', 'OR', 'NOT', 'DOMAIN-REGEX', 'PROCESS-NAME-REGEX', 'PROCESS-PATH-REGEX'].includes(type);
  const index = last ? fields.length - 1 : type === 'MATCH' ? 1 : 2;
  return { fields, type, index, action: fields[index]?.trim() };
}

function localPolicies(conf) {
  const local = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']);
  for (const p of list(conf.proxies)) {
    if (['direct', 'reject', 'pass', 'dns'].includes(p?.type) && !p['dialer-proxy']) local.add(p.name);
  }
  const groups = list(conf['proxy-groups']).filter(g => !g.use?.length && !g['include-all'] &&
    !g['include-all-proxies'] && !g['include-all-providers'] && g.proxies?.length);
  let previous;
  do {
    previous = local.size;
    for (const g of groups) if (g.proxies.every(name => local.has(name))) local.add(g.name);
  } while (previous !== local.size);
  return local;
}

function redirectRule(rule, chainName, local) {
  const { type, fields, index, action } = ruleParts(rule);
  if (!action || type === 'SUB-RULE' || local.has(action)) return rule;
  fields[index] = chainName;
  return fields.join(',');
}

function excludeSynthetic(group, names) {
  if (!group['include-all'] && !group['include-all-proxies']) return group;
  // Mihomo splits multiple expressions on backticks.
  const literals = names.map(n => n.replace(/[.*+?^$\x7b\x7d()|[\]\\]/g, '\\$&').replace(/\x60/g, '\\x60'));
  const namesPattern = '^(?:' + literals.join('|') + ')$';
  return { ...group, 'exclude-filter': [group['exclude-filter'], namesPattern].filter(Boolean).join('`') };
}

function exposeChain(conf, chain, upstream) {
  const { scope, chainName } = chain;
  const taken = new Set([...targets(conf), chainName, ...Object.keys(conf['proxy-providers'] ?? {})]);
  const extra = [];
  let exposed = false;
  const groups = list(conf['proxy-groups']).map(g => {
    const automatic = g['include-all'] || g['include-all-proxies'];
    const inject = scope === 'select' && !g.hidden && !automatic || scope === 'all' && g.name === 'GLOBAL';
    if (!inject || g.type !== 'select' || upstream.has(g.name)) return excludeSynthetic(g, [chainName]);
    exposed = true;
    const members = [...list(g.proxies)];
    // Mihomo puts explicit members ahead of provider members. Keep the prior
    // default when adding the first explicit choice to a provider-only group.
    if (!members.length && scope === 'select') {
      const name = uniqueName(g.name + ' · 订阅默认', taken);
      taken.add(name);
      extra.push({ ...excludeSynthetic(g, [chainName]), name, hidden: true });
      members.push(name);
    }
    return { ...g, proxies: [...members, chainName] };
  });
  if (!exposed) extra.push({ name: uniqueName('链式代理', taken), type: 'select', proxies: [chainName] });
  return [...groups, ...extra];
}

function prioritize(original, block, target, customRules = null, residentialGuard = false) {
  const rejects = [], rest = [];
  const rejectSet = new Set();
  let reachable = true;
  for (const rawRule of original) {
    const rule = normalizeTerminal(rawRule);
    if (residentialGuard && STUN_BLOCK_SET.has(rule)) continue;
    const { type, action } = ruleParts(rule);
    if (type === 'MATCH' || type === 'FINAL') reachable = false;
    if (reachable && type !== 'SUB-RULE' && (action === 'REJECT' || action === 'REJECT-DROP')) {
      rejects.push(rule);
      rejectSet.add(rule);
    } else rest.push(rule);
  }
  if (block && !rejectSet.has(QUIC)) { rejects.push(QUIC); rejectSet.add(QUIC); }
  if (residentialGuard) {
    for (const stunRule of STUN_BLOCK_RULES) { rejects.push(stunRule); rejectSet.add(stunRule); }
  }
  if (Array.isArray(customRules) && customRules.length) {
    for (const r of customRules) if (!rejectSet.has(r)) { rejects.push(r); rejectSet.add(r); }
  } else if (target) {
    for (const host of GEMINI) rejects.push('DOMAIN,' + host + ',' + target);
  }
  return rejects.concat(rest);
}

// Leave ordinary block-mapping fields in their source form. This also retains comments,
// anchors and credentials that a JavaScript Number could never represent exactly.
function readSource(raw) {
  let depth = 0, end = 0;
  const starts = [], lastChild = [], outer = [], inner = [];
  const aliases = new WeakSet(), sequences = new WeakMap();
  const source = raw.replace(/^\uFEFF/, '');
  const hasAnchors = /(?:^|[\s,{[:])&[A-Za-z0-9_-]/.test(source);
  const original = loadMap(source, { schema: chainSchema, listener(event, state) {
    if (event === 'open') {
      starts[depth] = state.position;
      lastChild[depth] = null;
      depth++;
    } else {
      depth--;
      if (state.kind == null && state.result && typeof state.result === 'object') aliases.add(state.result);
      if (state.kind === 'sequence') sequences.set(state.result, { start: starts[depth], valueEnd: state.position,
        kind: state.kind, lastItemEnd: lastChild[depth] });
      if (depth === 1 || (depth === 2 && !outer.length)) {
        (depth === 1 ? outer : inner).push({ value: state.result, start: starts[depth], kind: state.kind,
          end: state.position, lastItemEnd: lastChild[depth] });
      }
      if (depth > 0) lastChild[depth - 1] = state.position;
      if (depth === 0) end = state.position;
    }
  } });
  const flow = outer.length === 1 && outer[0].value === original && outer[0].kind === 'mapping';
  const fields = flow ? inner : outer;
  const keys = [];
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const [k, v] = [fields[i], fields[i + 1]];
    keys.push({ key: k.value, start: k.start, keyEnd: k.end, valueEnd: v.end, kind: v.kind, lastItemEnd: v.lastItemEnd });
  }
  return { source, keys, end, original, flow, aliases, sequences, hasAnchors };
}

function appendNodes(source, field, stop, nodes) {
  const text = source.slice(field.start, stop);
  const offset = field.valueEnd - field.start;
  if (field.kind !== 'sequence') return null;
  const blockIndent = text.match(/\n( *)-(?:[ \t]|\r?\n)/)?.[1];
  if (blockIndent !== undefined && text[offset - 1] !== ']') {
    const addition = yaml.dump(nodes, dumpOptions).replace(/^(?=.)/gm, blockIndent);
    return text + (text.endsWith('\n') ? '' : '\n') + addition;
  }
  if (text[offset - 1] === ']') {
    const items = yaml.dump(nodes, { ...dumpOptions, flowLevel: 0, noRefs: true }).trim().slice(1, -1);
    const insert = field.lastItemEnd === null ? offset - 1 : field.lastItemEnd - field.start;
    return text.slice(0, insert) + (field.lastItemEnd === null ? '' : ', ') + items + text.slice(insert);
  }
  return null;
}

const SAFE_PLAIN_RULE = /^[A-Z][A-Z0-9-]*,[A-Za-z0-9._()\/,+*\u4e00-\u9fff-]+$/;

function dumpRulesFast(rules) {
  if (!rules.length) return 'rules: []\n';
  const lines = new Array(rules.length + 1);
  lines[0] = 'rules:';
  for (let i = 0; i < rules.length; i++) {
    const r = rules[i];
    if (typeof r === 'string' && SAFE_PLAIN_RULE.test(r)) {
      lines[i + 1] = '  - ' + r;
    } else {
      lines[i + 1] = yaml.dump([r], dumpOptions).trimEnd().replace(/^/gm, '  ');
    }
  }
  return lines.join('\n') + '\n';
}

function dumpPatch(patch) {
  if (!Object.hasOwn(patch, 'rules') || !Array.isArray(patch.rules)) {
    return yaml.dump(patch, dumpOptions);
  }
  const rules = patch.rules;
  const rest = { ...patch };
  delete rest.rules;
  const head = Object.keys(rest).length ? yaml.dump(rest, dumpOptions) : '';
  return head + dumpRulesFast(rules);
}

function emitRuntime({ source, keys, end, original, flow, aliases, sequences, hasAnchors }, conf, changed, nodes) {
  const patch = Object.fromEntries([...changed].filter(k => Object.hasOwn(conf, k)).map(k => [k, conf[k]]));
  const merged = keys.some(k => k.key === '<<');
  // An inherited listener or other stripped field must never reappear via a merge.
  const safeMerge = merged && !Object.keys(original).some(k => !Object.hasOwn(conf, k));
  const simple = (safeMerge || !merged && keys.length === Object.keys(original).length) &&
    keys.every(({ key, start }) => (key === '<<' || Object.hasOwn(original, key)) && (flow || start === 0 || source[start - 1] === '\n'));
  if (simple) {
    const proxyField = keys.find(k => k.key === 'proxies');
    const detach = nodes.length && (proxyField?.kind !== 'sequence' || aliases.has(original.proxies));
    const parts = keys.map((field, i) => {
      const stop = flow ? field.valueEnd : keys[i + 1]?.start ?? end;
      if (nodes.length && field.key === 'proxies') {
        if (!detach) return appendNodes(source, field, stop, nodes);
        // Preserve the original anchor so provider payloads pointing at it stay unchanged.
        const backing = uniqueName('x-lunelle-original-proxies', new Set(Object.keys(original)));
        return backing + source.slice(field.keyEnd, stop);
      }
      return changed.has(field.key) ? '' : source.slice(field.start, stop);
    });
    const kept = parts.filter(part => part !== '').join(flow ? '\n' : '');
    let result = kept + (kept.endsWith('\n') ? '' : '\n') + dumpPatch(patch);
    if (detach) {
      const span = sequences.get(original.proxies);
      const value = span && appendNodes(source, span, span.valueEnd, nodes);
      if (value) result += 'proxies:' + (/^\s*-\s/.test(value) ? '\n' : ' ') + value + '\n';
      else parts.push(null);
    }
    // A subscription may use an alias to an anchor declared in a replaced field.
    // Skip re-parsing the entire rendered YAML on the common anchor-free block path.
    if (!parts.includes(null)) {
      if (!hasAnchors && !flow && !merged && !detach) return result;
      try { loadMap(result); return result; } catch { /* Serialize the resolved graph below. */ }
    }
  }

  // Flow documents and root merges lack independently movable source lines. Keep
  // lexical numeric forms in transports, including unquoted numeric passwords.
  class Scalar {
    constructor(text) { this.text = text; }
    toString() { return this.text; }
  }
  const lexical = ['int', 'float', 'bool', 'null'].map(name => {
    const type = yaml.types[name];
    return new yaml.Type(type.tag, { kind: 'scalar', resolve: type.resolve, construct: s => new Scalar(s ?? 'null') });
  });
  const preserved = loadMap(source, { schema: schema.extend({ implicit: lexical }) });
  for (const key of ['proxies', 'proxy-providers']) if (Object.hasOwn(preserved, key)) conf[key] = preserved[key];
  if (nodes.length) conf.proxies = [...list(conf.proxies), ...nodes];
  const literal = new yaml.Type('!source-scalar', { kind: 'scalar', resolve: () => false,
    instanceOf: Scalar, represent: s => s.text });
  return yaml.dump(conf, { ...dumpOptions, schema: schema.extend({ implicit: [literal] }) });
}

const MISSING_EXIT_ERROR = '当前严格防串 IP 链路的住宅落地已被删除，为防止流量串回机房 IP 已阻断连接；请重新选择住宅落地或关闭防串 IP 严格模式。';

function assertResidentialExit(chain, nodes, crossProfileExits = []) {
  if (chain?.exitProfileId) {
    if (chain.enabled && chain.strictNoFallback && !findProfileExit(crossProfileExits, chain)) {
      throw Object.assign(Error('防串 IP 严格模式已阻断连接。' + MISSING_PROFILE_EXIT), { code: 'MISSING_PROFILE_EXIT' });
    }
    return;
  }
  if (chain?.enabled && chain.strictNoFallback &&
      (chain.missingExit || (chain.exitResidentialId && !nodes.some(node => node.id === chain.exitResidentialId)))) {
    throw Object.assign(Error(MISSING_EXIT_ERROR), { code: 'MISSING_RESIDENTIAL_EXIT' });
  }
}

function renderRuntimeConfig({ rawYaml, settings = {}, mixedPort, controllerAddr, controllerSecret,
  geminiTarget = '', dnsTarget = '', dohRuntimeUrls = [], tunEnabled = false, chainConfig = {}, probeNodes = [], residentialNodes = [], crossProfileExits = [], chainProbePort = 0 }) {
  assertResidentialExit(chainConfig, residentialNodes, crossProfileExits);
  const missingExternal = chainConfig.exitProfileId && !findProfileExit(crossProfileExits, chainConfig);
  if (missingExternal) chainConfig = { ...chainConfig, enabled: false, exit: '' };
  const document = readSource(rawYaml);
  const original = document.original;
  const residential = resolveResidential(rawYaml, residentialNodes, original);
  const graph = chainConfig.enabled || geminiTarget?.exitProfileId
    ? createChainGraph(rawYaml, { residentialNodes, crossProfileExits, doc: original, residential }) : null;
  const residentialNames = residential.nodes.map(p => p.name);
  const conf = withDefaultRoute({ ...original });
  const changed = new Set(['rules', 'dns', 'tun', 'allow-lan', 'mixed-port', 'external-controller', 'secret', 'log-level', 'ipv6', 'mode',
    'tcp-concurrent', 'unified-delay', 'keep-alive-idle', 'keep-alive-interval', 'find-process-mode']);
  if (original['proxy-groups'] !== conf['proxy-groups']) changed.add('proxy-groups');
  for (const key of ['listeners', 'port', 'socks-port', 'redir-port', 'tproxy-port', 'external-controller-tls',
    'external-controller-unix', 'external-controller-pipe', 'external-ui', 'external-ui-url', 'external-doh-server',
    'tunnels', 'ss-config', 'vmess-config', 'tuic-server', 'ntp', 'tls', 'authentication']) {
    changed.add(key);
    delete conf[key];
  }
  const { mode = 'rule', ipv6 = false, blockQuic = true, privacyDns = false, customDns = false, antigravityPreset = false } = settings;
  const tunStack = TUN_STACKS.includes(settings.tunStack) ? settings.tunStack : 'mixed';
  const tcpConcurrent = settings.tcpConcurrent !== false;
  const unifiedDelay = settings.unifiedDelay !== false;
  if (!['rule', 'global', 'direct'].includes(mode)) throw Error('未知代理模式。');
  const choices = [...targets(conf), ...residentialNames];
  const { enabled, entry, scope, optimizeMux, failover = false, aiPresets, customDomains } = { ...DEFAULT_CHAIN, ...chainConfig };
  const exit = chainConfig.exitProfileId && !missingExternal ? chainConfig.exitProxyName
    : residential.nameMap.get(chainConfig.exitResidentialId) ?? chainConfig.exit ?? '';
  const directGemini = geminiTarget?.exitProfileId && mode === 'rule' && !(enabled && scope === 'gemini');
  const privateRuntime = Boolean(residentialNames.length || probeNodes.length || (enabled && chainConfig.exitProfileId) || directGemini);
  const strictNoFallback = chainConfig.strictNoFallback === true;
  const residentialGuardActive = mode !== 'direct' && settings.residentialGuard !== false && Boolean(enabled || residentialNames.length || directGemini);
  const chain = { enabled, entry, exit, scope, failover: Boolean(failover), strictNoFallback, failoverActive: false,
    isResidentialExit: false, chainName: '', effectiveTarget: '', failoverGroup: '', warnings: [] };
  const nodes = [...residential.nodes, ...probeNodes];
  if (missingExternal) chain.warnings.push(MISSING_PROFILE_EXIT);
  if (directGemini) {
    const target = directProfileProxy(crossProfileExits, geminiTarget, [...graph.reservedNames, ...choices, ...probeNodes.map(p => p.name)]);
    nodes.push(target);
    choices.push(target.name);
    geminiTarget = target.name;
  } else if (typeof geminiTarget !== 'string') geminiTarget = '';
  const local = enabled && scope === 'all' ? localPolicies(conf) : null;
  let aiChainRules = null;
  if (nodes.length && list(conf['proxy-groups']).some(g => g['include-all'] || g['include-all-proxies'])) {
    const names = nodes.map(p => p.name);
    conf['proxy-groups'] = conf['proxy-groups'].map(g => excludeSynthetic(g, names));
    changed.add('proxy-groups');
  }
  if (enabled) {
    if (!['gemini', 'all', 'select'].includes(scope)) throw Error('无效的链式代理范围。');
    const { chainName, proxyNode, warnings, isResidentialExit, supportsUdp } = graph.build({
      entry, exit, exitProfileId: chainConfig.exitProfileId, exitProxyName: chainConfig.exitProxyName,
      optimizeMux, strictNoFallback, failover, ipv6, takenNames: [...choices, ...probeNodes.map(p => p.name)],
    });
    nodes.push(proxyNode);
    const entryDeps = graph.dependenciesOf(entry);
    let effectiveTarget = chainName;
    let failoverGroup = '';
    if (failover && !strictNoFallback) {
      const taken = new Set([...choices, chainName, ...graph.reservedNames]);
      failoverGroup = uniqueName('链式容灾', taken);
      const backupGroup = list(conf['proxy-groups']).find(
        g => typeof g?.name === 'string' && g.name && g.name !== 'GLOBAL' && g.hidden !== true && !entryDeps.has(g.name)
      );
      const backupTarget = backupGroup ? backupGroup.name : entry;
      conf['proxy-groups'] = [
        ...list(conf['proxy-groups']).map(g => excludeSynthetic(g, [chainName])),
        {
          name: failoverGroup,
          type: 'fallback',
          proxies: backupTarget && backupTarget !== chainName ? [chainName, backupTarget] : [chainName],
          url: 'https://www.gstatic.com/generate_204',
          interval: 60,
        },
      ];
      effectiveTarget = failoverGroup;
    }
    Object.assign(chain, { chainName, effectiveTarget, failoverGroup, failoverActive: Boolean(failoverGroup), supportsUdp, isResidentialExit, warnings });
    conf['proxy-groups'] = exposeChain(conf, { ...chain, chainName: effectiveTarget }, entryDeps);
    changed.add('proxy-groups');
    if (chainProbePort > 0) {
      conf.listeners = [{ name: 'lunelle-chain-probe', type: 'mixed', listen: '127.0.0.1', port: chainProbePort,
        proxy: effectiveTarget, users: [] }];
    }
    if (scope === 'gemini') {
      geminiTarget = effectiveTarget;
      const hasCustomPresets =
        (Array.isArray(aiPresets) && aiPresets.some(p => p !== 'gemini')) ||
        (Array.isArray(customDomains) && customDomains.length > 0);
      if (hasCustomPresets) {
        aiChainRules = buildAiChainRules({ aiPresets, customDomains, target: effectiveTarget });
      }
    }
  }
  let dns;
  if (privacyDns) {
    if (dnsTarget && (!choices.includes(dnsTarget) || dnsTarget === 'REJECT' || /[&=]/.test(dnsTarget))) throw Error('隐私 DNS 出口已失效。');
    dns = privateResolvers(dohRuntimeUrls, dnsTarget);
  } else {
    dns = customDns ? validateDnsOverride(settings.customDnsYaml ?? DEFAULT_DNS) : { ...conf.dns };
    if (customDns) dns.enable = true;
    // Mihomo refuses to initialize TUN on Windows unless dns.enable is true with valid nameservers.
    if (tunEnabled && (!dns.enable || !list(dns.nameserver).length)) {
      const fallbackDns = validateDnsOverride(DEFAULT_DNS);
      dns = { ...fallbackDns, ...dns, enable: true };
      if (!list(dns.nameserver).length) dns.nameserver = fallbackDns.nameserver;
      if (!dns['enhanced-mode']) dns['enhanced-mode'] = 'fake-ip';
    }
    if (dns.enable && nodes.length && [...list(conf.proxies), ...nodes].some(p => typeof p?.server === 'string' && !isIP(p.server)) &&
        protectChainDns(dns, [...targets(conf), ...nodes.map(p => p.name)])) {
      chain.warnings.push('节点域名使用独立 DNS 引导，避免解析请求再次进入代理链。');
    }
  }
  delete dns.listen;
  dns.ipv6 = Boolean(ipv6 && dns.ipv6 !== false);
  if (dns.enable && dns['enhanced-mode'] === 'fake-ip' && !list(dns['fake-ip-filter']).length) {
    dns['fake-ip-filter'] = [...DEFAULT_FAKE_IP_FILTER];
  }
  const blockChainUdp = enabled && !chain.supportsUdp && (strictNoFallback || !failover);
  const guardedGlobal = mode === 'global' && (residentialGuardActive || (enabled && scope === 'gemini' && strictNoFallback) ||
    (blockChainUdp && scope !== 'select'));
  const runtimeMode = guardedGlobal ? 'rule' : mode;
  Object.assign(conf, { mode: runtimeMode, 'mixed-port': mixedPort, 'external-controller': controllerAddr, secret: controllerSecret,
    'allow-lan': false, 'log-level': privateRuntime ? 'silent' : 'info', ipv6, dns, 'tcp-concurrent': tcpConcurrent, 'unified-delay': unifiedDelay,
    'keep-alive-idle': 15, 'keep-alive-interval': 15, 'find-process-mode': 'strict' });
  const normalizedRules = list(conf.rules).map(normalizeTerminal);
  if (runtimeMode === 'rule') {
    if (guardedGlobal && !(enabled && scope === 'gemini')) geminiTarget = '';
    const chainTarget = chain.effectiveTarget || chain.chainName;
    if (geminiTarget && geminiTarget !== chainTarget && geminiTarget !== chain.chainName && !choices.includes(geminiTarget)) {
      throw Error('Gemini 出口已失效。');
    }
    let effectiveCustomRules = aiChainRules;
    if (!effectiveCustomRules && geminiTarget && antigravityPreset) {
      effectiveCustomRules = [
        ...GEMINI.map(host => 'DOMAIN,' + host + ',' + geminiTarget),
        ...buildAntigravityRules(geminiTarget),
      ];
    }
    if (blockChainUdp && scope === 'gemini') {
      const protectedRules = effectiveCustomRules ?? GEMINI.map(host => 'DOMAIN,' + host + ',' + chainTarget);
      effectiveCustomRules = protectedRules.flatMap(rule => {
        const predicate = rule.slice(0, rule.lastIndexOf(','));
        const guarded = ['AND,((NETWORK,UDP),(' + predicate + ')),REJECT', rule];
        const process = /^AND,\(\((PROCESS-NAME,[^,)]+)\)/.exec(predicate);
        if (process) {
          guarded.unshift('AND,((' + process[1] + '),(OR,((IP-CIDR,127.0.0.0/8,no-resolve),(IP-CIDR6,::1/128,no-resolve)))),DIRECT');
        }
        return guarded;
      });
    }
    const baseRules = guardedGlobal ? ['MATCH,' + (local ? chainTarget : 'GLOBAL')] : normalizedRules;
    conf.rules = (geminiTarget || blockQuic || effectiveCustomRules || residentialGuardActive)
      ? prioritize(baseRules, blockQuic, geminiTarget, effectiveCustomRules, residentialGuardActive)
      : baseRules;
    if (local) {
      const rejectUdp = blockChainUdp || (guardedGlobal && !chain.supportsUdp);
      const redirect = raw => {
        const rule = redirectRule(normalizeTerminal(raw), chainTarget, local);
        if (!rejectUdp) return [rule];
        const { type, fields, index, action } = ruleParts(rule);
        if (type === 'MATCH' && !['REJECT', 'REJECT-DROP'].includes(action)) {
          return ['NETWORK,UDP,REJECT', 'MATCH,' + chainTarget];
        }
        if (action !== chainTarget || type === 'SUB-RULE') return [rule];
        // Preserve predicate parameters such as no-resolve when removing the action.
        fields.splice(index, 1);
        return ['AND,((NETWORK,UDP),(' + fields.join(',') + ')),REJECT', rule];
      };
      if (!conf.rules.some(r => ruleParts(r).type === 'MATCH')) conf.rules.push('MATCH,' + chainTarget);
      conf.rules = conf.rules.flatMap(redirect);
      if (mapping(conf['sub-rules'])) {
        conf['sub-rules'] = Object.fromEntries(Object.entries(conf['sub-rules']).map(([name, rules]) => [name, list(rules).flatMap(redirect)]));
        changed.add('sub-rules');
      }
    }
  } else {
    conf.rules = normalizedRules;
  }
  let dnsHijackActive = false;
  if (tunEnabled) {
    // On Windows WinTun with Fake-IP or Privacy DNS, port 53 UDP/TCP MUST be hijacked;
    // otherwise Windows sends DNS queries to the TUN adapter IP and every lookup blackholes.
    const forceDnsHijack = Boolean(privacyDns || (dns.enable && dns['enhanced-mode'] === 'fake-ip'));
    const dnsHijack = (forceDnsHijack || settings.dnsHijack !== false) ? ['any:53', 'tcp://any:53'] : [];
    dnsHijackActive = dnsHijack.length > 0;
    conf.tun = { enable: true, stack: tunStack, device: 'LunelleTun', 'endpoint-independent-nat': true,
      'auto-route': true, 'auto-detect-interface': true,
      'strict-route': settings.strictRoute !== false, 'dns-hijack': dnsHijack };
  } else delete conf.tun;
  return { yaml: emitRuntime(document, conf, changed, nodes), appliedSummary: {
    mode, guardedGlobal, ipv6, privacyDns, tunEnabled, tunStack, tcpConcurrent, unifiedDelay, dnsHijackActive, antigravityPreset: Boolean(antigravityPreset), chain,
    residentialCount: residential.nodes.length, residentialGuardActive, privateRuntime,
    blockQuic: runtimeMode === 'rule' && blockQuic,
    geminiRuleCount: runtimeMode === 'rule' && geminiTarget
      ? (aiChainRules ? aiChainRules.length : (antigravityPreset ? GEMINI.length + buildAntigravityRules(geminiTarget).length : GEMINI.length))
      : 0 } };
}

function extractTargets(rawYaml, { residentialNodes = [], doc: preParsedDoc } = {}) {
  const doc = preParsedDoc ?? loadMap(rawYaml, { schema: chainSchema });
  const names = resolveResidential(rawYaml, residentialNodes, doc).nodes.map(p => p.name);
  return [...targets(withDefaultRoute({ ...doc })), ...names];
}

function inspectActiveProfile(rawYaml, { residentialNodes = [], crossProfileExits = [] } = {}) {
  const doc = loadMap(rawYaml, { schema: chainSchema });
  const residential = resolveResidential(rawYaml, residentialNodes, doc);
  const targetList = [...targets(withDefaultRoute({ ...doc })), ...residential.nodes.map(p => p.name)];
  const catalog = createChainGraph(rawYaml, { residentialNodes, crossProfileExits, doc, residential }).catalog();
  return { targets: targetList, catalog };
}

function validateTarget(rawYaml, kind, target, options) {
  if (!target) return '';
  if (typeof target !== 'string') throw Error('出口目标无效。');
  const choices = extractTargets(rawYaml, options);
  if (!choices.includes(target)) {
    throw Error(kind === 'dns' ? '隐私 DNS 出口不在当前配置中。' : 'Gemini 出口不在当前配置中。');
  }
  if (kind === 'dns' && (target === 'REJECT' || /[&=]/.test(target))) {
    throw Error('隐私 DNS 出口不能选择 REJECT 或包含特殊分隔符的名称。');
  }
  return target;
}

function extractSelectableTargets(rawYaml, kind = 'gemini', options) {
  const choices = extractTargets(rawYaml, options);
  if (kind === 'dns') return choices.filter(t => t !== 'REJECT' && !/[&=]/.test(t));
  return choices.filter(t => t !== 'REJECT');
}

module.exports = { assertResidentialExit, DEFAULT_DNS, TUN_STACKS, validateProfile, validateDnsOverride, validateTarget,
  extractTargets, inspectActiveProfile,
  extractSelectableTargets, renderRuntimeConfig };
