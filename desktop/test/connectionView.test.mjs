import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { formatConnectionsSnapshot, UNKNOWN_HOST } = require('../src/core/connectionView.js');
const { AI_PRESETS } = require('../src/core/aiPresets.js');

const NOW = Date.parse('2026-12-10T12:00:00.000Z');
const ago = minutes => new Date(NOW - minutes * 60_000).toISOString();

const conn = overrides => ({
  id: 'c',
  metadata: { host: 'example.com', destinationPort: 443, network: 'tcp', process: 'app.exe' },
  rule: 'MATCH',
  chains: ['节点 A', '自动选择'],
  upload: 0,
  download: 0,
  start: ago(1),
  ...overrides
});

const snapshot = () => ({
  downloadTotal: 40_000,
  uploadTotal: 4_000,
  connections: [
    conn({ id: 'gemini', metadata: { host: 'gemini.google.com', destinationIP: '203.0.113.10', destinationPort: 443,
      network: 'tcp', process: 'chrome.exe' }, rule: 'DOMAIN', chains: ['链式落地', 'AI 分组'],
      upload: 1_000, download: 9_000, start: ago(10) }),
    conn({ id: 'direct', metadata: { host: 'example.com', destinationPort: 80, network: 'tcp', process: 'code.exe' },
      rule: 'MATCH', chains: ['DIRECT'], upload: 500, download: 500, start: ago(5) }),
    conn({ id: 'chatgpt', metadata: { host: 'chatgpt.com', destinationPort: 443, network: 'tcp', process: 'msedge.exe' },
      rule: 'DOMAIN-SUFFIX', chains: ['节点 B', '自动选择'], upload: 2_000, download: 6_000, start: ago(2) }),
    conn({ id: 'failover', metadata: { host: 'api.anthropic.com', destinationPort: 443, network: 'tcp', process: 'claude.exe' },
      rule: 'DOMAIN', chains: ['链式容灾', '节点 C'], upload: 100, download: 300, start: ago(20) })
  ]
});

test('missing and malformed payloads degrade to an empty snapshot', () => {
  for (const raw of [undefined, null, 0, 'x', {}, { connections: null }, { connections: 'nope' }]) {
    const { summary, items } = formatConnectionsSnapshot(raw, { nowMs: NOW });
    assert.deepEqual(items, []);
    assert.deepEqual(summary, { totalActive: 0, chainedCount: 0, aiCount: 0, directCount: 0, downloadTotal: 0, uploadTotal: 0 });
  }
});

test('each connection is normalised to a clean, stable shape', () => {
  const { items } = formatConnectionsSnapshot({ connections: [conn({ id: 'one', upload: 120, download: 880, start: ago(3) })] },
    { nowMs: NOW });
  assert.equal(items.length, 1);
  assert.deepEqual(items[0], {
    id: 'one',
    host: 'example.com',
    dstPort: 443,
    network: 'tcp',
    process: 'app.exe',
    rule: 'MATCH',
    chains: ['节点 A', '自动选择'],
    exitNode: '节点 A',
    isChained: false,
    isDirect: false,
    isAi: false,
    upload: 120,
    download: 880,
    totalBytes: 1_000,
    durationSec: 180
  });
  assert.deepEqual(Object.keys(items[0]).sort(), [
    'chains', 'download', 'dstPort', 'durationSec', 'exitNode', 'host', 'id', 'isAi', 'isChained',
    'isDirect', 'network', 'process', 'rule', 'totalBytes', 'upload'
  ]);
});

test('empty connection entries stay safe and keep unique fallback ids', () => {
  const { items, summary } = formatConnectionsSnapshot({
    connections: [null, 'junk', 42, {}, { metadata: null, chains: 'bad' },
      { id: '', metadata: { host: '', destinationIP: '198.51.100.7', destinationPort: 'abc' }, chains: [null, '  ', 'DIRECT'] }]
  }, { nowMs: NOW });

  assert.equal(summary.totalActive, 6);
  assert.equal(new Set(items.map(item => item.id)).size, 6);
  for (const item of items.slice(0, 4)) {
    assert.equal(item.host, UNKNOWN_HOST);
    assert.equal(item.dstPort, 0);
    assert.equal(item.network, '');
    assert.equal(item.process, '');
    assert.equal(item.rule, '');
    assert.deepEqual(item.chains, []);
    assert.equal(item.exitNode, '');
    assert.equal(item.totalBytes, 0);
    assert.equal(item.durationSec, 0);
  }
  // host 缺失时回退到 destinationIP，端口非法时归零。
  const ipOnly = items.find(item => item.host === '198.51.100.7');
  assert.equal(ipOnly.dstPort, 0);
  assert.deepEqual(ipOnly.chains, ['DIRECT']);
  assert.equal(ipOnly.isDirect, true);
});

test('host normalisation strips URL userinfo, ports and brackets', () => {
  const hosts = [
    ['https://user:pw@claude.ai/chat?x=1', 'claude.ai'],
    ['user:pw@api.openai.com', 'api.openai.com'],
    ['example.org:8443', 'example.org'],
    ['http://[2001:db8::1]:8080/path', '2001:db8::1'],
    ['cdn.oaistatic.com.', 'cdn.oaistatic.com'],
    ['  spaced.example  ', 'spaced.example']
  ];
  for (const [input, expected] of hosts) {
    const { items } = formatConnectionsSnapshot({ connections: [conn({ metadata: { host: input } })] }, { nowMs: NOW });
    assert.equal(items[0].host, expected, input);
    assert.ok(!items[0].host.includes('pw'), input);
  }
});

test('chained connections are recognised from chains, chainName and failover group', () => {
  const base = { connections: [
    conn({ id: 'a', chains: ['链式落地 2', 'AI 分组'] }),
    conn({ id: 'b', chains: ['链式容灾', '自动选择'] }),
    conn({ id: 'c', chains: ['公司容灾组', '自动选择'] }),
    conn({ id: 'd', chains: ['香港中转', '自定义落地'] }),
    conn({ id: 'e', chains: ['单跳节点'] })
  ] };
  let { items, summary } = formatConnectionsSnapshot(base, { nowMs: NOW });
  assert.equal(summary.chainedCount, 2);
  assert.deepEqual(items.filter(item => item.isChained).map(item => item.id).sort(), ['a', 'b']);

  ({ items, summary } = formatConnectionsSnapshot(base, { nowMs: NOW, chainName: '自定义落地' }));
  assert.equal(summary.chainedCount, 3);
  assert.equal(items.find(item => item.id === 'd').isChained, true);

  ({ items, summary } = formatConnectionsSnapshot(base, { nowMs: NOW, failoverGroup: '公司容灾组' }));
  assert.equal(summary.chainedCount, 3);
  assert.equal(items.find(item => item.id === 'c').isChained, true);

  // 空字符串既不能命中全部连接，也不能让 DIRECT 误判为链式。
  ({ summary } = formatConnectionsSnapshot({ connections: [conn({ chains: [] }), conn({ chains: ['DIRECT'] })] },
    { nowMs: NOW, chainName: '', failoverGroup: '' }));
  assert.equal(summary.chainedCount, 0);
});

test('AI hosts are detected through the shared aiPresets list', () => {
  const hosts = [
    ...AI_PRESETS.gemini.exact,
    ...AI_PRESETS.antigravity.exact,
    ...AI_PRESETS.antigravity.suffix.map(suffix => 'api.' + suffix),
    ...AI_PRESETS.chatgpt.exact,
    ...AI_PRESETS.chatgpt.suffix.map(suffix => 'static.' + suffix),
    ...AI_PRESETS.claude.exact,
    ...AI_PRESETS.claude.suffix.map(suffix => 'console.' + suffix),
    'GEMINI.GOOGLE.COM'
  ];
  const { items, summary } = formatConnectionsSnapshot({ connections: hosts.map(host => conn({ metadata: { host } })) },
    { nowMs: NOW });
  assert.ok(items.every(item => item.isAi), items.filter(item => !item.isAi).map(item => item.host).join(','));
  assert.equal(summary.aiCount, hosts.length);

  const plain = formatConnectionsSnapshot({ connections: ['example.com', 'notgemini.google.com', 'anthropic.com.evil.test']
    .map(host => conn({ metadata: { host } })) }, { nowMs: NOW });
  assert.deepEqual(plain.items.map(item => item.isAi), [false, false, false]);
});

test('DIRECT connections are flagged independently of chaining', () => {
  const { items, summary } = formatConnectionsSnapshot({ connections: [
    conn({ id: 'direct', chains: ['DIRECT'] }),
    conn({ id: 'tail', chains: ['节点 A', 'DIRECT'] }),
    conn({ id: 'proxy', chains: ['节点 A'] })
  ] }, { nowMs: NOW });
  assert.deepEqual(items.map(item => [item.id, item.isDirect, item.exitNode]), [
    ['direct', true, 'DIRECT'],
    ['tail', true, '节点 A'],
    ['proxy', false, '节点 A']
  ]);
  assert.equal(summary.directCount, 2);
});

test('filters and keyword search narrow the item list but not the summary', () => {
  const raw = snapshot();
  const all = formatConnectionsSnapshot(raw, { nowMs: NOW });
  assert.equal(all.items.length, 4);
  assert.deepEqual(all.summary, { totalActive: 4, chainedCount: 2, aiCount: 3, directCount: 1,
    downloadTotal: 40_000, uploadTotal: 4_000 });

  assert.deepEqual(formatConnectionsSnapshot(raw, { nowMs: NOW, filter: 'chained' }).items.map(item => item.id),
    ['gemini', 'failover']);
  assert.deepEqual(formatConnectionsSnapshot(raw, { nowMs: NOW, filter: 'ai' }).items.map(item => item.id),
    ['gemini', 'chatgpt', 'failover']);
  assert.deepEqual(formatConnectionsSnapshot(raw, { nowMs: NOW, filter: 'direct' }).items.map(item => item.id), ['direct']);

  // 未知过滤器回落为全部，摘要保持全局值。
  const unknown = formatConnectionsSnapshot(raw, { nowMs: NOW, filter: 'bogus' });
  assert.deepEqual(unknown.items.map(item => item.id), all.items.map(item => item.id));
  for (const filter of ['all', 'chained', 'ai', 'direct']) {
    assert.deepEqual(formatConnectionsSnapshot(raw, { nowMs: NOW, filter }).summary, all.summary);
  }

  const byProcess = formatConnectionsSnapshot(raw, { nowMs: NOW, query: 'CHROME' });
  assert.deepEqual(byProcess.items.map(item => item.id), ['gemini']);
  assert.deepEqual(formatConnectionsSnapshot(raw, { nowMs: NOW, query: 'ai 分组' }).items.map(item => item.id), ['gemini']);
  assert.deepEqual(formatConnectionsSnapshot(raw, { nowMs: NOW, query: 'domain-suffix' }).items.map(item => item.id),
    ['chatgpt']);
  assert.deepEqual(formatConnectionsSnapshot(raw, { nowMs: NOW, query: '   ' }).items.map(item => item.id),
    all.items.map(item => item.id));
  assert.deepEqual(formatConnectionsSnapshot(raw, { nowMs: NOW, query: 'no-such-thing' }).items, []);
});

test('items sort by traffic then by most recently established', () => {
  const { items } = formatConnectionsSnapshot({ connections: [
    conn({ id: 'small', upload: 10, download: 10, start: ago(30) }),
    conn({ id: 'big', upload: 5_000, download: 5_000, start: ago(60) }),
    conn({ id: 'old-tie', upload: 1_000, download: 0, start: ago(40) }),
    conn({ id: 'new-tie', upload: 1_000, download: 0, start: ago(2) })
  ] }, { nowMs: NOW });
  assert.deepEqual(items.map(item => item.id), ['big', 'new-tie', 'old-tie', 'small']);
});

test('summary totals fall back to per-connection sums when kernel totals are absent', () => {
  const connections = [conn({ upload: 300, download: 700 }), conn({ upload: 2, download: 3 })];
  const fallback = formatConnectionsSnapshot({ connections }, { nowMs: NOW });
  assert.equal(fallback.summary.downloadTotal, 703);
  assert.equal(fallback.summary.uploadTotal, 302);

  const provided = formatConnectionsSnapshot({ connections, downloadTotal: 999_999, uploadTotal: 12_345 }, { nowMs: NOW });
  assert.equal(provided.summary.downloadTotal, 999_999);
  assert.equal(provided.summary.uploadTotal, 12_345);

  const negative = formatConnectionsSnapshot({ connections, downloadTotal: -5, uploadTotal: 'x' }, { nowMs: NOW });
  assert.equal(negative.summary.downloadTotal, 703);
  assert.equal(negative.summary.uploadTotal, 302);
});

test('durations are clamped and tolerate odd start values', () => {
  const { items } = formatConnectionsSnapshot({ connections: [
    conn({ id: 'iso', start: ago(90) }),
    conn({ id: 'future', start: new Date(NOW + 60_000).toISOString() }),
    conn({ id: 'bad', start: 'not-a-date' }),
    conn({ id: 'missing', start: undefined }),
    conn({ id: 'epoch', start: Math.round(NOW / 1000) - 120 })
  ] }, { nowMs: NOW });
  const byId = Object.fromEntries(items.map(item => [item.id, item.durationSec]));
  assert.deepEqual(byId, { iso: 5_400, future: 0, bad: 0, missing: 0, epoch: 120 });
});
