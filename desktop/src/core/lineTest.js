'use strict';

const http = require('node:http');
const tls = require('node:tls');
const { randomUUID } = require('node:crypto');

const GOOGLE = 'www.gstatic.com';
const SPEED = 'speed.cloudflare.com';
const DOWN = 4 * 1024 * 1024, UP = 2 * 1024 * 1024;
const labels = { dns: '上游域名解析失败', connect: '代理连接失败', tls: 'TLS 握手失败', http: 'HTTPS 响应异常' };

// Only the loopback proxy resolves the destination. CONNECT does not expose a
// separate DNS duration. Attribute that failure only when the proxy reports it.
function transfer({ mixedPort, host, path, body, expectedBytes, limit = expectedBytes ?? 16384,
  expectedStatus, timeoutMs = 30000, signal }) {
  return new Promise((resolve, reject) => {
    if (!Number.isInteger(mixedPort) || mixedPort < 1 || mixedPort > 65535) throw Error('无效代理端口。');
    signal?.throwIfAborted();
    const started = performance.now();
    const timings = { dns: null, connect: null, tls: null, http: null };
    const resources = new Set();
    let stage = 'connect', since = started, settled = false, status = 0;
    const elapsed = () => Math.max(1, Math.round(performance.now() - started));
    function finish(error) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
      if (stage !== 'dns') timings[stage] = Math.round(performance.now() - since);
      const latencyMs = elapsed();
      if (signal?.aborted) reject(signal.reason);
      else if (error) reject(Object.assign(new Error(labels[stage]), { stage, status, timings, latencyMs }));
      else resolve({ status, timings, latencyMs, durationMs: performance.now() - started });
      for (const resource of resources) resource.destroy();
    }
    function track(resource) {
      resources.add(resource);
      resource.on('error', finish);
      return resource;
    }
    function advance(next) {
      const now = performance.now();
      timings[stage] = Math.round(now - since);
      since = now;
      stage = next;
    }
    const cancel = () => finish(true);
    const timer = setTimeout(cancel, timeoutMs);
    signal?.addEventListener('abort', cancel, { once: true });
    const tunnel = track(http.request({ host: '127.0.0.1', port: mixedPort, method: 'CONNECT',
      path: host + ':443', agent: false, headers: { Host: host + ':443' } }));
    tunnel.once('connect', (response, socket, head) => {
      track(socket);
      if (settled) { socket.destroy(); return; }
      if (response.statusCode !== 200) {
        status = response.statusCode;
        if (/dns|name.?resolution|nxdomain|no such host/i.test(response.statusMessage + ' ' + (response.headers['proxy-status'] ?? ''))) advance('dns');
        finish(true);
        return;
      }
      if (head.length) socket.unshift(head);
      advance('tls');
      const secure = track(tls.connect({ socket, servername: host, rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] }));
      secure.once('close', () => { if (!settled && stage === 'tls') finish(true); });
      secure.once('secureConnect', () => {
        if (settled) return;
        advance('http');
        const agent = new http.Agent({ keepAlive: false });
        resources.add(agent);
        // HTTP framing over this verified TLS socket, with no direct-connect path.
        agent.createConnection = () => secure;
        const headers = { Host: host, 'Cache-Control': 'no-store', 'Accept-Encoding': 'identity', Connection: 'close' };
        if (body) Object.assign(headers, { 'Content-Type': 'application/octet-stream', 'Content-Length': body.length });
        const req = track(http.request({ host, path, method: body ? 'POST' : 'GET', agent, headers }, res => {
          track(res);
          status = res.statusCode;
          if (expectedStatus ? status !== expectedStatus : status < 200 || status >= 300) { finish(true); return; }
          let bytes = 0;
          res.on('data', chunk => { bytes += chunk.length; if (bytes > limit) finish(true); });
          res.once('aborted', cancel);
          res.once('end', () => finish(expectedBytes !== undefined && bytes !== expectedBytes));
        }));
        req.end(body);
      });
    });
    tunnel.end();
  });
}

async function testGoogleWeb({ mixedPort, timeoutMs = 10000, signal }) {
  try {
    const { status, latencyMs, timings } = await transfer({ mixedPort, timeoutMs, signal, host: GOOGLE,
      path: '/generate_204', expectedStatus: 204, expectedBytes: 0 });
    const summary = 'Google HTTPS 通过 · ' + latencyMs + ' ms';
    return { ok: true, status, latencyMs, timings, stage: 'http', summary, detail: 'HTTP 204', tone: 'good' };
  } catch (error) {
    signal?.throwIfAborted();
    const stage = error.stage ?? 'connect';
    const summary = labels[stage] + (error.status ? ' · HTTP ' + error.status : '');
    return { ok: false, status: error.status ?? 0, latencyMs: error.latencyMs ?? 0, timings: error.timings,
      stage, summary, detail: summary, tone: 'bad' };
  }
}

async function testNodeLatency({ client, mixedPort, group, node, timeoutMs, signal }) {
  signal?.throwIfAborted();
  if (client && group && node) await client.selectProxy(group, node);
  const samples = [];
  for (let i = 0; i < 3; i++) {
    const { latencyMs } = await transfer({ mixedPort, host: SPEED, path: '/__down?bytes=0&r=' + randomUUID(),
      expectedBytes: 0, timeoutMs, signal });
    samples.push(latencyMs);
  }
  const latencyMs = [...samples].sort((a, b) => a - b)[1];
  return { ok: true, latencyMs, samples, summary: '延迟 ' + latencyMs + ' ms',
    tone: latencyMs <= 120 ? 'good' : latencyMs <= 300 ? 'warning' : 'bad' };
}

async function testNodeBandwidth({ mixedPort, signal, timeoutMs }) {
  const common = { mixedPort, signal, timeoutMs, host: SPEED };
  const down = await transfer({ ...common, path: '/__down?bytes=' + DOWN + '&r=' + randomUUID(), expectedBytes: DOWN });
  const up = await transfer({ ...common, path: '/__up?r=' + randomUUID(), body: Buffer.alloc(UP) });
  const downMbps = DOWN * 8 / (down.durationMs * 1000);
  const upMbps = UP * 8 / (up.durationMs * 1000);
  return { ok: true, downMbps, upMbps, tone: 'good', summary: '↓ ' + downMbps.toFixed(1) + ' Mbps · ↑ ' + upMbps.toFixed(1) + ' Mbps' };
}

module.exports = { testGoogleWeb, testNodeLatency, testNodeBandwidth };
