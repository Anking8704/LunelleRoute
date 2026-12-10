'use strict';

const { AI_PRESETS } = require('./aiPresets');

const UNKNOWN_HOST = '未知目标';
// 合成链路在节点列表里始终以这两个名字出现（重名时会追加序号，见 chainProxy.js）。
const CHAIN_MARKERS = Object.freeze(['链式落地', '链式容灾']);
const FILTERS = new Set(['all', 'chained', 'ai', 'direct']);

// 把 AI 预设展开成一次性索引，避免每条连接都遍历全部预设。
const AI_EXACT = new Set();
const AI_SUFFIX = [];
const AI_PROCESSES = new Set();
for (const preset of Object.values(AI_PRESETS)) {
  for (const host of preset.exact) AI_EXACT.add(host);
  for (const host of preset.suffix) AI_SUFFIX.push(host);
  for (const proc of (preset.processes || [])) AI_PROCESSES.add(proc.toLowerCase());
}

const mapping = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const list = value => Array.isArray(value) ? value : [];

// Mihomo 的 metadata.host 可能是裸主机名、带端口的主机名，也可能被上游写成
// 带 userinfo 的 URL。统一取出主机名，去掉 userinfo、端口、路径与 IPv6 方括号。
function normalizeHostname(value) {
  if (typeof value !== 'string') return '';
  let text = value.trim();
  if (!text) return '';

  if (text.includes('://')) {
    try {
      return new URL(text).hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    } catch {
      return '';
    }
  }

  const cut = text.search(/[/?#]/);
  if (cut >= 0) text = text.slice(0, cut);
  const at = text.lastIndexOf('@');
  if (at >= 0) text = text.slice(at + 1);
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    return end > 0 ? text.slice(1, end) : '';
  }
  return text.replace(/:\d+$/, '').replace(/\.+$/, '');
}

// 合成链路重名时会追加序号（`链式落地 2`），因此按「标记本身」或「标记 + 空格」匹配。
function isChainName(name, marker) {
  return name === marker || name.startsWith(marker + ' ');
}

function isAiHost(host) {
  if (typeof host !== 'string' || !host) return false;
  const name = host.toLowerCase().replace(/\.$/, '');
  if (AI_EXACT.has(name)) return true;
  return AI_SUFFIX.some(suffix => name === suffix || name.endsWith('.' + suffix));
}

function isAiProcess(processName) {
  if (typeof processName !== 'string' || !processName) return false;
  const base = processName.trim().replace(/^.*[\\/]/, '').toLowerCase();
  return AI_PROCESSES.has(base);
}

function toBytes(value) {
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? Math.round(num) : 0;
}

function toPort(value) {
  const num = Number(value);
  return Number.isInteger(num) && num > 0 && num <= 65535 ? num : 0;
}

// Mihomo 的 start 是 RFC3339 字符串；兼容直接给数字时间戳的实现（秒或毫秒）。
function startMsOf(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value > 1e12 ? value : value * 1000;
  }
  if (typeof value === 'string') {
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? parsed : NaN;
  }
  return NaN;
}

function normalizeConnection(entry, index, nowMs) {
  const conn = mapping(entry) ? entry : {};
  const meta = mapping(conn.metadata) ? conn.metadata : {};

  const host = normalizeHostname(meta.host) || normalizeHostname(meta.destinationIP) || UNKNOWN_HOST;
  const chains = list(conn.chains)
    .filter(name => typeof name === 'string' && name.trim())
    .map(name => name.trim());
  const exitNode = chains[0] || '';
  const startMs = startMsOf(conn.start);
  const upload = toBytes(conn.upload);
  const download = toBytes(conn.download);

  const processName = typeof meta.process === 'string' ? meta.process : '';
  return {
    id: typeof conn.id === 'string' && conn.id ? conn.id : 'conn-' + index,
    host,
    dstPort: toPort(meta.destinationPort),
    network: typeof meta.network === 'string' ? meta.network : '',
    process: processName,
    rule: typeof conn.rule === 'string' ? conn.rule : '',
    chains,
    exitNode,
    isChained: false,
    isDirect: exitNode === 'DIRECT' || chains.includes('DIRECT'),
    isAi: isAiHost(host) || isAiProcess(processName),
    upload,
    download,
    totalBytes: upload + download,
    durationSec: Number.isFinite(startMs) && nowMs >= startMs ? Math.round((nowMs - startMs) / 1000) : 0,
    // 仅用于排序，返回前移除，保持对外字段稳定。
    startMs: Number.isFinite(startMs) ? startMs : -Infinity
  };
}

function matchesQuery(item, query) {
  if (!query) return true;
  const fields = [item.host, item.process, item.rule];
  for (const field of fields) {
    if (field && field.toLowerCase().includes(query)) return true;
  }
  return item.chains.some(name => name.toLowerCase().includes(query));
}

/**
 * 把 Mihomo `/connections` 的原始响应整理成界面可直接渲染的视图。
 *
 * - `summary` 是全局统计（全部连接），不随过滤条件变化；
 * - `items` 是过滤 + 搜索后的结果，按流量降序、同流量按最近建立优先。
 */
function formatConnectionsSnapshot(raw, options = {}) {
  const opts = mapping(options) ? options : {};
  const filter = FILTERS.has(opts.filter) ? opts.filter : 'all';
  const query = typeof opts.query === 'string' ? opts.query.trim().toLowerCase() : '';
  const chainName = typeof opts.chainName === 'string' ? opts.chainName.trim() : '';
  const failoverGroup = typeof opts.failoverGroup === 'string' ? opts.failoverGroup.trim() : '';
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();

  const source = mapping(raw) ? raw : {};
  const markers = [chainName, failoverGroup, ...CHAIN_MARKERS].filter(Boolean);

  const all = list(source.connections)
    .map((entry, index) => normalizeConnection(entry, index, nowMs))
    .map(item => ({ ...item, isChained: markers.some(marker => item.chains.some(name => isChainName(name, marker))) }));

  let downloadSum = 0;
  let uploadSum = 0;
  const summary = { totalActive: all.length, chainedCount: 0, aiCount: 0, directCount: 0, downloadTotal: 0, uploadTotal: 0 };
  for (const item of all) {
    if (item.isChained) summary.chainedCount++;
    if (item.isAi) summary.aiCount++;
    if (item.isDirect) summary.directCount++;
    downloadSum += item.download;
    uploadSum += item.upload;
  }
  // 内核给的累计值优先；旧版本或测试夹具未提供时回退到当前连接求和。
  summary.downloadTotal = toBytes(source.downloadTotal) || downloadSum;
  summary.uploadTotal = toBytes(source.uploadTotal) || uploadSum;

  const predicate = {
    all: () => true,
    chained: item => item.isChained,
    ai: item => item.isAi,
    direct: item => item.isDirect
  }[filter];

  const items = all
    .filter(item => predicate(item) && matchesQuery(item, query))
    .sort((a, b) => b.totalBytes - a.totalBytes || b.startMs - a.startMs)
    .map(({ startMs, ...item }) => item);

  return { summary, items };
}

module.exports = { formatConnectionsSnapshot, UNKNOWN_HOST };
