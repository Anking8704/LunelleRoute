'use strict';

// ISP / 静态住宅 IP（家宽落地）的解析、校验、序列化与脱敏。
// 住宅 IP 卖家常见的粘贴格式很多，这里统一归一化成 Mihomo 可直接使用的 proxy 对象。
const crypto = require('node:crypto');
const net = require('node:net');
const yaml = require('js-yaml');
const { isInformationNode } = require('./aiPresets');

const RESIDENTIAL_PROTOCOLS = Object.freeze(['socks5', 'http', 'https']);
const ISP_TAGS = Object.freeze(['双ISP家宽', '静态住宅', '原生住宅', 'ISP落地', '自定义']);
const STUN_BLOCK_RULES = Object.freeze([
  'AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT',
  'AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT',
  'AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT',
]);

const RESERVED_NAMES = Object.freeze(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE', 'COMPATIBLE', 'GLOBAL']);
// Keep the original spelling of scalar names and credentials, including leading zeros.
const nameSchema = yaml.DEFAULT_SCHEMA.extend({ implicit: ['int', 'float', 'bool', 'null', 'timestamp'].map(key => {
  const type = yaml.types[key];
  return new yaml.Type(type.tag, { kind: 'scalar', resolve: type.resolve, construct: value => value });
}) });
const CONTROL = /[\u0000-\u001f\u007f]/;
const CONTROL_ALL = /[\u0000-\u001f\u007f]/g;
const MAX_NAME = 64;
const MAX_NOTE = 128;
const MAX_CREDENTIAL = 512;
const MAX_HOST = 253;
const MAX_BATCH_CHARS = 32768;
const MAX_BATCH_NODES = 64;

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function fail(message) {
  throw Error(message);
}

function truncate(text, limit) {
  const chars = Array.from(text);
  return chars.length > limit ? chars.slice(0, limit).join('') : text;
}

// 名称与备注进入 Mihomo 后都会进 YAML/日志，逗号和不可见字符在这里统一清掉。
function cleanLabel(text, limit) {
  return truncate(String(text).replace(/,/g, ' ').replace(CONTROL_ALL, '').replace(/\s+/g, ' ').trim(), limit);
}

function cleanNote(value) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') fail('住宅 IP 备注必须是字符串。');
  return truncate(value.replace(CONTROL_ALL, '').trim(), MAX_NOTE);
}

function validateProtocol(value) {
  const protocol = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!RESIDENTIAL_PROTOCOLS.includes(protocol)) {
    fail('住宅 IP 协议不受支持：' + (value === undefined ? '' : value) + '（仅支持 socks5、http、https）');
  }
  return protocol;
}

function validateServer(value) {
  const server = typeof value === 'string' ? value.trim() : '';
  if (!server) fail('住宅 IP 主机不能为空。');
  if (server.length > MAX_HOST) fail('住宅 IP 主机长度不能超过 253 个字符。');
  if (CONTROL.test(server) || /\s/.test(server) || server.includes(',') || server.includes('/')) {
    fail('住宅 IP 主机包含非法字符（空格、逗号、控制字符或路径斜杠）。');
  }
  const bare = server.startsWith('[') && server.endsWith(']') ? server.slice(1, -1) : server;
  if (net.isIPv4(bare)) return bare;
  if (net.isIPv6(bare)) return bare;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(bare)) fail('住宅 IP 的 IPv4 地址无效。');
  if (/[^\x21-\x7e]/.test(server)) fail('住宅 IP 域名只能使用 ASCII 字符，请填写 punycode 域名。');
  if (server.startsWith('.') || server.endsWith('.') || server.includes('..')) fail('住宅 IP 域名格式无效。');
  for (const label of server.split('.')) {
    if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label)) fail('住宅 IP 域名格式无效。');
  }
  return server.toLowerCase();
}

function validatePort(value) {
  const text = String(value === undefined || value === null ? '' : value).trim();
  if (!/^\d{1,5}$/.test(text)) fail('住宅 IP 端口必须是 1..65535 的整数。');
  const port = Number(text);
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail('住宅 IP 端口必须是 1..65535 的整数。');
  return port;
}

function validateCredential(value, label) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') fail('住宅 IP ' + label + '必须是字符串。');
  if (value.length > MAX_CREDENTIAL) fail('住宅 IP ' + label + '长度不能超过 512 个字符。');
  if (CONTROL.test(value)) fail('住宅 IP ' + label + '不能包含换行或控制字符。');
  return value;
}

function resolveTag(tag, fallback) {
  const candidate = typeof tag === 'string' ? tag.trim() : '';
  if (ISP_TAGS.includes(candidate)) return candidate;
  return ISP_TAGS.includes(fallback) ? fallback : '静态住宅';
}

function buildName(remark, ispTag, server, port) {
  const custom = typeof remark === 'string' ? cleanLabel(remark, MAX_NAME) : '';
  if (custom) return custom;
  const prefix = ispTag || '住宅IP';
  return truncate(cleanLabel(prefix + ' · ' + maskEndpoint(server, port), MAX_NAME), MAX_NAME);
}

function decodePart(text) {
  if (!text) return '';
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function splitHostPort(text) {
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    if (end < 0) fail('住宅 IP 的 IPv6 地址缺少右方括号。');
    const host = text.slice(1, end);
    const rest = text.slice(end + 1);
    if (!rest.startsWith(':') || rest.length < 2) fail('住宅 IP 缺少端口，请使用 [IPv6]:端口 格式。');
    return { host, port: rest.slice(1) };
  }
  const colon = text.lastIndexOf(':');
  if (colon < 0 || colon === text.length - 1) fail('住宅 IP 缺少端口，请使用 主机:端口 格式。');
  return { host: text.slice(0, colon), port: text.slice(colon + 1) };
}

// 统一构造节点，所有入口（URI / user:pass@host / host:port:user:pass / host:port）
// 都汇聚到这里做最后一次严格校验。
function assemble({ protocol, server, port, username, password, remark, ispTag, note }, defaultTag) {
  const cleanProtocol = validateProtocol(protocol);
  const cleanServer = validateServer(server);
  const cleanPort = validatePort(port);
  const cleanUser = validateCredential(username, '用户名');
  const cleanPass = validateCredential(password, '密码');
  const tag = resolveTag(ispTag, defaultTag);
  const name = buildName(remark, tag, cleanServer, cleanPort);
  return {
    name,
    protocol: cleanProtocol,
    server: cleanServer,
    port: cleanPort,
    username: cleanUser,
    password: cleanPass,
    udp: false,
    tls: cleanProtocol === 'https',
    skipCertVerify: false,
    ispTag: tag,
    note: cleanNote(note),
  };
}

function parseUri(text, defaultTag, note) {
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$/.exec(text);
  const rawScheme = schemeMatch[1].toLowerCase();
  const protocol = rawScheme === 'socks5h' ? 'socks5' : rawScheme;
  if (!RESIDENTIAL_PROTOCOLS.includes(protocol)) {
    fail('住宅 IP 协议不受支持：' + schemeMatch[1] + '（仅支持 socks5、http、https，socks5h 会自动归一化为 socks5）');
  }
  let rest = schemeMatch[2];
  let remark = '';
  const hash = rest.indexOf('#');
  if (hash >= 0) {
    remark = decodePart(rest.slice(hash + 1));
    rest = rest.slice(0, hash);
  }
  const query = rest.indexOf('?');
  if (query >= 0) rest = rest.slice(0, query);
  let username = '';
  let password = '';
  const at = rest.lastIndexOf('@');
  if (at >= 0) {
    const info = rest.slice(0, at);
    rest = rest.slice(at + 1);
    const colon = info.indexOf(':');
    if (colon >= 0) {
      username = decodePart(info.slice(0, colon));
      password = decodePart(info.slice(colon + 1));
    } else {
      username = decodePart(info);
    }
  }
  const { host, port } = splitHostPort(rest);
  return assemble({ protocol, server: host, port, username, password, remark, note }, defaultTag);
}

function parsePlain(text, defaultTag, defaultProtocol, note) {
  let body = text;
  let remark = '';
  const hash = body.indexOf('#');
  if (hash >= 0) {
    remark = decodePart(body.slice(hash + 1));
    body = body.slice(0, hash);
  }
  let protocol = defaultProtocol;
  let username = '';
  let password = '';
  let host;
  let port;

  const at = body.lastIndexOf('@');
  if (at >= 0) {
    const info = body.slice(0, at);
    body = body.slice(at + 1);
    const colon = info.indexOf(':');
    if (colon < 0) fail('住宅 IP 缺少密码，请使用 用户名:密码@主机:端口 格式。');
    username = decodePart(info.slice(0, colon));
    password = decodePart(info.slice(colon + 1));
    ({ host, port } = splitHostPort(body));
  } else if (body.startsWith('[')) {
    const end = body.indexOf(']');
    if (end < 0) fail('住宅 IP 的 IPv6 地址缺少右方括号。');
    host = body.slice(1, end);
    const rest = body.slice(end + 1);
    if (!rest.startsWith(':')) fail('住宅 IP 缺少端口，请使用 [IPv6]:端口 格式。');
    const parts = rest.slice(1).split(':');
    if (!parts.length || !parts[0]) fail('住宅 IP 缺少端口。');
    port = parts[0];
    if (parts.length >= 2) username = parts[1];
    if (parts.length >= 3) password = parts.slice(2).join(':');
  } else {
    const parts = body.split(':');
    if (parts.length === 2) {
      [host, port] = parts;
    } else if (parts.length >= 4) {
      host = parts[0];
      port = parts[1];
      username = parts[2];
      password = parts.slice(3).join(':');
    } else {
      fail('住宅 IP 格式无法识别，请使用 主机:端口:用户名:密码 或 用户名:密码@主机:端口。');
    }
  }
  return assemble({ protocol, server: host, port, username, password, remark, note }, defaultTag);
}

function parseResidentialLine(line, options = {}) {
  if (typeof line !== 'string') fail('住宅 IP 行必须是文本。');
  const text = line.trim();
  if (!text || text.startsWith('#')) return null;
  const opts = isObject(options) ? options : {};
  const defaultProtocol = validateProtocol(opts.defaultProtocol === undefined ? 'socks5' : opts.defaultProtocol);
  const defaultTag = resolveTag(opts.defaultTag === undefined ? '静态住宅' : opts.defaultTag, '静态住宅');
  const note = opts.note;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(text)) return parseUri(text, defaultTag, note);
  return parsePlain(text, defaultTag, defaultProtocol, note);
}

function maskRawLine(line) {
  const text = typeof line === 'string' ? line.trim() : '';
  if (!text || text.startsWith('#')) return text;
  const hash = text.indexOf('#');
  const remark = hash >= 0 ? text.slice(hash) : '';
  let body = hash >= 0 ? text.slice(0, hash) : text;
  let prefix = '';
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(body);
  if (scheme) {
    prefix = scheme[0];
    body = body.slice(scheme[0].length);
  }
  let masked;
  const at = body.lastIndexOf('@');
  if (at >= 0) {
    const info = body.slice(0, at);
    const host = body.slice(at + 1);
    const colon = info.indexOf(':');
    masked = (colon >= 0 ? info.slice(0, colon + 1) : info + ':') + '***@' + host;
  } else if (body.startsWith('[')) {
    const end = body.indexOf(']');
    if (end < 0) {
      masked = body;
    } else {
      const parts = body.slice(end + 1).split(':');
      masked = parts.length >= 4
        ? body.slice(0, end + 1) + ':' + parts[1] + ':' + parts[2] + ':***'
        : body;
    }
  } else {
    const parts = body.split(':');
    masked = parts.length >= 4 ? parts[0] + ':' + parts[1] + ':' + parts[2] + ':***' : body;
  }
  return prefix + masked + remark;
}

function uniqueResidentialNodes(nodes, existing = []) {
  const key = n => JSON.stringify([n.protocol, n.server.toLowerCase(), Number(n.port), n.username || '']);
  const seen = new Set(existing.map(key));
  return nodes.filter(node => {
    const id = key(node);
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

// Only self-contained transports are portable. Never fetch a remote provider or
// drop provider overrides (which may carry a dialer or rename the proxy).
function staticProfileProxies(doc) {
  const result = Array.isArray(doc?.proxies) ? [...doc.proxies] : [];
  for (const provider of Object.values(doc?.['proxy-providers'] ?? {})) {
    if (provider?.type !== 'inline' || Object.hasOwn(provider, 'override') || !Array.isArray(provider.payload)) continue;
    for (const node of provider.payload) result.push(node);
  }
  return result;
}

// Keep the normal typed parse for ports, booleans and nested transport options.
// A second, lexical read is needed only when YAML coerced a text field.
const textFields = ['name', 'username', 'password', 'uuid', 'auth', 'auth-str', 'token', 'psk', 'private-key', 'public-key'];
function profileTransports(doc, rawYaml) {
  const proxies = staticProfileProxies(doc);
  let lexical;
  for (const [i, p] of proxies.entries()) {
    if (!isObject(p)) continue;
    for (const key of textFields) {
      if (!Object.hasOwn(p, key) || typeof p[key] === 'string') continue;
      lexical ??= staticProfileProxies(yaml.load(rawYaml, { schema: nameSchema }));
      if (lexical.length !== proxies.length) fail('配置节点映射无效。');
      const value = lexical[i]?.[key];
      if (typeof value !== 'string') continue;
      if (proxies[i] === p) proxies[i] = { ...p };
      proxies[i][key] = value;
    }
  }
  return proxies;
}

function extractResidentialFromYaml(text, options = {}) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > 8 * 1024 * 1024) fail('住宅 YAML 须在 8 MiB 以内。');
  let doc;
  try { doc = yaml.load(text, { schema: nameSchema }); }
  catch { fail('住宅 YAML 格式无效，请检查缩进和引号。'); }
  const proxies = staticProfileProxies(doc);
  if (!proxies.length) fail('住宅 YAML 需要 proxies 列表。');
  const nodes = [], errors = [];
  function flag(value) {
    if (value == null) return false;
    if (!/^(true|false)$/i.test(value)) fail('开关字段无效。');
    return /^true$/i.test(value);
  }
  for (const [index, p] of proxies.entries()) {
    if (!RESIDENTIAL_PROTOCOLS.includes(p?.type) || isInformationNode(p.name)) continue;
    try {
      if (p['dialer-proxy'] && p['dialer-proxy'] !== 'DIRECT') fail('依赖其他代理。');
      nodes.push(normalizeResidentialNode({
        name: p.name, protocol: p.type, server: p.server, port: p.port, username: p.username, password: p.password,
        tls: flag(p.tls), udp: flag(p.udp), skipCertVerify: flag(p['skip-cert-verify']),
        ispTag: resolveTag(options.defaultTag),
      }));
    } catch {
      errors.push({ line: index + 1, raw: '', message: '节点参数无效或依赖其他前置代理，已跳过。' });
    }
  }
  if (!nodes.length && !errors.length) fail('未找到可提取的 SOCKS5、HTTP 或 HTTPS 节点。');
  const unique = uniqueResidentialNodes(nodes, options.existing);
  if (unique.length > MAX_BATCH_NODES) fail('一次最多导入 64 个住宅 IP。');
  return { nodes: unique, errors };
}

function parseResidentialBatch(text, options = {}) {
  if (typeof text !== 'string') fail('批量粘贴内容必须是文本。');
  if (/(?:^|[{,])\s*["']?(?:proxies|proxy-providers)["']?\s*:/m.test(text)) return extractResidentialFromYaml(text, options);
  if (text.length > MAX_BATCH_CHARS) fail('批量粘贴内容过长，最多 32768 个字符。');
  const nodes = [];
  const errors = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (nodes.length >= MAX_BATCH_NODES) break;
    try {
      const node = parseResidentialLine(lines[i], options);
      if (node) nodes.push(node);
    } catch (error) {
      errors.push({ line: i + 1, raw: maskRawLine(lines[i]), message: error.message });
    }
  }
  return { nodes: uniqueResidentialNodes(nodes, options.existing), errors };
}

function uniqueName(base, taken) {
  let name = base;
  for (let i = 2; taken.has(name); i++) name = base + ' ' + i;
  return name;
}

function normalizeResidentialNode(raw, existingNames = []) {
  if (!isObject(raw)) fail('住宅 IP 节点数据无效。');
  const requestedProtocol = validateProtocol(raw.protocol);
  const protocol = requestedProtocol === 'http' && raw.tls === true ? 'https' : requestedProtocol;
  const server = validateServer(raw.server);
  const port = validatePort(raw.port);
  const username = validateCredential(raw.username, '用户名');
  const password = validateCredential(raw.password, '密码');
  if (raw.udp !== undefined && typeof raw.udp !== 'boolean') fail('住宅 IP 的 udp 字段必须是布尔值。');
  if (raw.tls !== undefined && typeof raw.tls !== 'boolean') fail('住宅 IP 的 tls 字段必须是布尔值。');
  if (raw.skipCertVerify !== undefined && typeof raw.skipCertVerify !== 'boolean') {
    fail('住宅 IP 的 skipCertVerify 字段必须是布尔值。');
  }
  const udp = protocol === 'socks5' ? raw.udp === true : false;
  const tls = protocol === 'https' ? true : (protocol === 'http' ? false : raw.tls === true);
  const skipCertVerify = raw.skipCertVerify === true;
  let ispTag = '自定义';
  if (raw.ispTag !== undefined && raw.ispTag !== null) {
    const candidate = typeof raw.ispTag === 'string' ? raw.ispTag.trim() : '';
    if (!ISP_TAGS.includes(candidate)) fail('住宅 IP 的 ISP 标签无效：' + raw.ispTag);
    ispTag = candidate;
  }
  let id = raw.id;
  if (id === undefined || id === null || id === '') id = crypto.randomUUID();
  if (typeof id !== 'string' || !id.trim()) fail('住宅 IP 的 id 必须是非空字符串。');
  let createdAt = raw.createdAt;
  if (createdAt === undefined || createdAt === null) createdAt = Date.now();
  if (!Number.isSafeInteger(createdAt) || createdAt < 0) fail('住宅 IP 的 createdAt 必须是毫秒时间戳。');
  const remark = typeof raw.name === 'string' ? raw.name : '';
  const name = buildName(remark, ispTag, server, port);
  const taken = new Set(Array.isArray(existingNames) ? existingNames.filter(n => typeof n === 'string') : []);
  return {
    id: id.trim(),
    createdAt,
    name: uniqueName(name, taken),
    protocol,
    server,
    port,
    username,
    password,
    udp,
    tls,
    skipCertVerify,
    ispTag,
    note: cleanNote(raw.note),
  };
}

function toMihomoProxy(node, resolvedName = node && node.name) {
  if (!isObject(node)) fail('住宅 IP 节点无效。');
  const protocol = validateProtocol(node.protocol);
  const name = typeof resolvedName === 'string' && resolvedName.trim() ? resolvedName.trim() : '';
  if (!name) fail('住宅 IP 节点名称不能为空。');
  const proxy = {
    name,
    // Mihomo 里 HTTPS 代理的 type 是 http + tls，不是 https。
    type: protocol === 'https' ? 'http' : protocol,
    server: node.server,
    port: node.port,
    udp: protocol === 'socks5' ? Boolean(node.udp) : false,
  };
  if (node.username) proxy.username = String(node.username);
  if (node.password) proxy.password = String(node.password);
  if (protocol === 'https' || node.tls) proxy.tls = true;
  if (node.skipCertVerify) proxy['skip-cert-verify'] = true;
  return proxy;
}

function maskEndpoint(server, port) {
  const host = typeof server === 'string' ? server : '';
  let masked;
  if (net.isIPv4(host)) {
    const parts = host.split('.');
    masked = parts[0] + '.' + parts[1] + '.*.*';
  } else if (host.includes(':')) {
    const groups = host.split(':').filter(Boolean);
    masked = (groups.length ? groups.slice(0, 3).join(':') : '****') + ':****:****';
  } else if (host.includes('.')) {
    const dot = host.lastIndexOf('.');
    const head = host.slice(0, dot);
    const tail = host.slice(dot + 1);
    masked = (head.length <= 2 ? head : head.slice(0, 2)) + '***.' + tail;
  } else {
    masked = host ? host.slice(0, 1) + '***' : '***';
  }
  return masked + ':' + port;
}

function redactResidentialNode(node) {
  if (!isObject(node)) fail('住宅 IP 节点无效。');
  return {
    id: node.id,
    name: node.name,
    protocol: node.protocol,
    maskedEndpoint: maskEndpoint(node.server, node.port),
    hasAuth: Boolean(node.username || node.password),
    udp: Boolean(node.udp),
    tls: Boolean(node.tls),
    skipCertVerify: Boolean(node.skipCertVerify),
    ispTag: node.ispTag,
    note: node.note ?? '',
  };
}

function allStringNames(doc) {
  const list = value => Array.isArray(value) ? value : [];
  const check = item => item?.name == null || typeof item.name === 'string';
  for (const item of list(doc?.proxies)) if (!check(item)) return false;
  for (const item of list(doc?.['proxy-groups'])) if (!check(item)) return false;
  const providers = isObject(doc?.['proxy-providers']) ? doc['proxy-providers'] : {};
  for (const provider of Object.values(providers)) {
    for (const item of list(provider?.payload)) if (!check(item)) return false;
  }
  return true;
}

function injectResidentialIntoYaml(rawYaml, residentialNodes, reserved = [], preParsedDoc) {
  if (typeof rawYaml !== 'string' || !rawYaml.trim()) fail('订阅 YAML 无效。');
  let doc;
  if (preParsedDoc !== undefined && (preParsedDoc === null || isObject(preParsedDoc)) && allStringNames(preParsedDoc)) {
    doc = preParsedDoc;
  } else {
    try {
      doc = yaml.load(rawYaml, { schema: nameSchema });
    } catch {
      fail('订阅 YAML 无效。');
    }
    if (doc !== null && doc !== undefined && !isObject(doc)) fail('订阅 YAML 无效。');
  }
  const list = value => Array.isArray(value) ? value : [];
  const taken = new Set([...RESERVED_NAMES, ...reserved]);
  function reserve(proxy) {
    if (proxy?.name != null && typeof proxy.name !== 'object') taken.add(String(proxy.name));
  }
  list(doc?.proxies).forEach(reserve);
  list(doc?.['proxy-groups']).forEach(reserve);
  const providers = isObject(doc?.['proxy-providers']) ? doc['proxy-providers'] : {};
  for (const [key, provider] of Object.entries(providers)) {
    taken.add(key);
    list(provider?.payload).forEach(reserve);
  }
  const nodes = [];
  const nameMap = new Map();
  for (const raw of list(residentialNodes)) {
    const node = normalizeResidentialNode(raw, [...taken]);
    taken.add(node.name);
    nodes.push(toMihomoProxy(node, node.name));
    nameMap.set(node.id, node.name);
  }
  return { nodes, nameMap };
}

module.exports = {
  RESERVED_NAMES,
  RESIDENTIAL_PROTOCOLS,
  ISP_TAGS,
  STUN_BLOCK_RULES,
  parseResidentialLine,
  parseResidentialBatch, extractResidentialFromYaml, uniqueResidentialNodes, profileTransports,
  normalizeResidentialNode,
  toMihomoProxy,
  maskEndpoint,
  redactResidentialNode,
  injectResidentialIntoYaml,
};
