import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { extractProxyServerMap, interleaveByServer, runSmartDelayBatch } = require('../src/core/delayTest.js');

test('interleaveByServer spreads shared-entry nodes across distinct servers', () => {
  const map = extractProxyServerMap([
    'proxies:',
    '  - {name: A1, type: vmess, server: entry-a.example, port: 443}',
    '  - {name: A2, type: vmess, server: entry-a.example, port: 444}',
    '  - {name: A3, type: vmess, server: entry-a.example, port: 445}',
    '  - {name: B1, type: vmess, server: entry-b.example, port: 443}',
    '  - {name: B2, type: vmess, server: entry-b.example, port: 444}',
    '  - {name: C1, type: vmess, server: entry-c.example, port: 443}',
  ].join('\n'));
  const ordered = interleaveByServer(['A1', 'A2', 'A3', 'B1', 'B2', 'C1'], map);
  assert.deepEqual(ordered, ['A1', 'B1', 'C1', 'A2', 'B2', 'A3']);
});

test('runSmartDelayBatch enforces per-host concurrency cap and gently retries failed nodes once', async () => {
  const map = new Map([
    ['A1', 'shared.example'], ['A2', 'shared.example'], ['A3', 'shared.example'], ['A4', 'shared.example'],
    ['B1', 'other.example'], ['B2', 'other.example'],
  ]);
  const inFlight = new Map();
  const maxSeenPerHost = new Map();
  const attempts = new Map();
  const updates = [];

  const results = await runSmartDelayBatch({
    nodes: ['A1', 'A2', 'A3', 'A4', 'B1', 'B2'],
    serverMap: map,
    maxTotal: 4,
    maxPerHost: 2,
    retryDelayMs: 10,
    probe: async (node) => {
      const host = map.get(node);
      const cur = (inFlight.get(host) || 0) + 1;
      inFlight.set(host, cur);
      maxSeenPerHost.set(host, Math.max(maxSeenPerHost.get(host) || 0, cur));
      const n = (attempts.get(node) || 0) + 1;
      attempts.set(node, n);
      await new Promise((r) => setTimeout(r, 15));
      inFlight.set(host, inFlight.get(host) - 1);
      // A2 recovers on retry; A4 stays failed; others pass on first try.
      if (node === 'A2') return n === 1 ? -1 : 95;
      if (node === 'A4') return -1;
      return 60;
    },
    onUpdate: (node, delay) => updates.push([node, delay]),
  });

  assert.ok((maxSeenPerHost.get('shared.example') || 0) <= 2, 'shared host concurrency <= 2');
  assert.equal(attempts.get('A1'), 1);
  assert.equal(attempts.get('A2'), 2, 'transiently failed node retried once');
  assert.equal(attempts.get('A4'), 2, 'persistently failed node retried at most once');
  assert.equal(results.A2, 95, 'recovered node updates final result');
  assert.equal(results.A4, -1, 'persistently failed node remains -1');
  assert.ok(updates.some(([n, d]) => n === 'A2' && d === 95), 'recovered node published to UI');
});

test('runSmartDelayBatch stops immediately when cancelled', async () => {
  let cancelled = false;
  let calls = 0;
  const results = await runSmartDelayBatch({
    nodes: ['N1', 'N2', 'N3', 'N4'],
    maxTotal: 1,
    maxPerHost: 1,
    retryDelayMs: 5,
    isCancelled: () => cancelled,
    probe: async () => {
      calls++;
      cancelled = true;
      return -1;
    },
  });
  assert.equal(calls, 1);
  assert.deepEqual(Object.keys(results), []);
});
