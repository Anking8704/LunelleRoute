'use strict';

const yaml = require('js-yaml');

const schema = yaml.CORE_SCHEMA.extend({ implicit: [yaml.types.merge] });

function extractProxyServerMap(rawYaml) {
  const map = new Map();
  if (typeof rawYaml !== 'string' || !rawYaml.trim()) return map;
  try {
    const doc = yaml.load(rawYaml, { schema });
    const proxies = Array.isArray(doc?.proxies) ? doc.proxies : [];
    for (const p of proxies) {
      if (p && typeof p.name === 'string' && p.name && typeof p.server === 'string' && p.server.trim()) {
        map.set(p.name, p.server.trim().toLowerCase());
      }
    }
  } catch {
    // Best-effort grouping; fall back to per-node buckets on parse error.
  }
  return map;
}

function serverKeyOf(name, serverMap) {
  const key = serverMap && typeof serverMap.get === 'function' ? serverMap.get(name) : '';
  return key ? 'host:' + key : 'node:' + name;
}

// Round-robin across entry servers so consecutive probes do not hammer one shared entry.
function interleaveByServer(nodes, serverMap) {
  const buckets = new Map();
  for (const name of nodes) {
    const key = serverKeyOf(name, serverMap);
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key).push(name);
  }
  const queues = [...buckets.values()];
  const ordered = [];
  let added = true;
  while (added) {
    added = false;
    for (const q of queues) {
      if (q.length) {
        ordered.push(q.shift());
        added = true;
      }
    }
  }
  return ordered;
}

function sleep(ms) {
  return ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve();
}

async function runPass({ queue, serverMap, probe, timeoutMs, maxTotal, maxPerHost, isCancelled, onResult }) {
  const pending = [...queue];
  const inFlightPerHost = new Map();
  let activeCount = 0;

  return new Promise((resolve) => {
    const pickNextIndex = () => {
      for (let i = 0; i < pending.length; i++) {
        const key = serverKeyOf(pending[i], serverMap);
        if ((inFlightPerHost.get(key) || 0) < maxPerHost) return i;
      }
      return -1;
    };

    const launch = () => {
      if (isCancelled()) {
        if (activeCount === 0) resolve();
        return;
      }
      while (activeCount < maxTotal && pending.length > 0) {
        const idx = pickNextIndex();
        if (idx < 0) break;
        const [node] = pending.splice(idx, 1);
        const key = serverKeyOf(node, serverMap);
        inFlightPerHost.set(key, (inFlightPerHost.get(key) || 0) + 1);
        activeCount++;
        Promise.resolve()
          .then(() => probe(node, timeoutMs))
          .catch(() => -1)
          .then((delay) => {
            const normalized = Number.isFinite(delay) && delay > 0 ? Math.round(delay) : -1;
            if (!isCancelled()) onResult(node, normalized);
          })
          .finally(() => {
            const left = (inFlightPerHost.get(key) || 1) - 1;
            if (left <= 0) inFlightPerHost.delete(key);
            else inFlightPerHost.set(key, left);
            activeCount--;
            if ((pending.length === 0 || isCancelled()) && activeCount === 0) resolve();
            else launch();
          });
      }
      if ((pending.length === 0 || isCancelled()) && activeCount === 0) resolve();
    };

    launch();
  });
}

async function runSmartDelayBatch({
  nodes,
  serverMap = new Map(),
  probe,
  onUpdate = () => {},
  isCancelled = () => false,
  maxTotal = 4,
  maxPerHost = 2,
  initialTimeoutMs = 5000,
  retryFailed = true,
  retryDelayMs = 350,
  retryTimeoutMs = 5500,
}) {
  const results = Object.create(null);
  if (!Array.isArray(nodes) || !nodes.length) return results;

  const ordered = interleaveByServer(nodes, serverMap);
  const failed = [];

  await runPass({
    queue: ordered,
    serverMap,
    probe,
    timeoutMs: initialTimeoutMs,
    maxTotal: Math.max(1, maxTotal),
    maxPerHost: Math.max(1, maxPerHost),
    isCancelled,
    onResult(node, delay) {
      results[node] = delay;
      onUpdate(node, delay);
      if (delay <= 0) failed.push(node);
    },
  });

  if (retryFailed && failed.length > 0 && !isCancelled()) {
    await sleep(retryDelayMs);
    if (!isCancelled()) {
      const retryQueue = interleaveByServer(failed, serverMap);
      await runPass({
        queue: retryQueue,
        serverMap,
        probe,
        timeoutMs: retryTimeoutMs,
        maxTotal: Math.min(2, Math.max(1, maxTotal)),
        maxPerHost: 1,
        isCancelled,
        onResult(node, delay) {
          if (delay > 0) {
            results[node] = delay;
            onUpdate(node, delay);
          }
        },
      });
    }
  }

  return results;
}

module.exports = {
  extractProxyServerMap,
  interleaveByServer,
  runSmartDelayBatch,
};
