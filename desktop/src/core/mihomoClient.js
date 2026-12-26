'use strict';

const http = require('node:http');
const { setTimeout: sleep } = require('node:timers/promises');

const DELAY_URL = 'https://www.gstatic.com/generate_204';

function createMihomoClient({ host = '127.0.0.1', port, secret }) {
  if (host !== '127.0.0.1' || !Number.isInteger(port) || port < 1 || port > 65535 || !secret) {
    throw Error('本机控制器参数无效。');
  }
  const life = new AbortController();
  const agent = new http.Agent({ keepAlive: true, maxSockets: 16, keepAliveMsecs: 10000 });
  const authHeader = 'Bearer ' + secret;

  function request(method, path, options = {}) {
    const { body, timeoutMs = 5000, signal = life.signal, streaming = false } = options;
    return new Promise((resolve, reject) => {
      const data = body === undefined ? null : Buffer.from(JSON.stringify(body));
      const req = http.request({ host, port, method, path, agent: streaming ? false : agent, signal,
        headers: { Authorization: authHeader,
          ...(data && { 'Content-Type': 'application/json', 'Content-Length': data.length }) }
      }, res => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          res.destroy();
          reject(Error('控制器返回 HTTP ' + res.statusCode));
        } else resolve(res);
      });
      const timer = timeoutMs > 0 && setTimeout(() => req.destroy(Error('控制器请求超时。')), timeoutMs);
      req.once('close', () => clearTimeout(timer));
      req.on('error', reject);
      req.end(data);
    });
  }
  async function json(method, path, options) {
    const res = await request(method, path, options);
    const chunks = [];
    let length = 0;
    for await (const chunk of res) {
      length += chunk.length;
      if (length > 16 * 1024 * 1024) throw Error('控制器响应过大。');
      chunks.push(chunk);
    }
    return length ? JSON.parse(Buffer.concat(chunks, length).toString('utf8')) : null;
  }
  function stream(path, onItem) {
    const local = new AbortController();
    const signal = AbortSignal.any([local.signal, life.signal]);
    // HTTP form of the controller stream is newline-delimited JSON. A partial
    // UTF-8 character or frame can span several socket reads.
    async function pump() {
      const res = await request('GET', path, { signal, timeoutMs: 0, streaming: true });
      res.setEncoding('utf8');
      let pending = '';
      for await (const chunk of res) {
        pending += chunk;
        let start = 0;
        let newline;
        while ((newline = pending.indexOf('\n', start)) !== -1) {
          const line = pending.slice(start, newline).trim();
          start = newline + 1;
          if (line && !signal.aborted) onItem(JSON.parse(line));
        }
        if (start > 0) pending = pending.slice(start);
        if (pending.length > 1024 * 1024) throw Error('控制器流数据过大。');
      }
      if (pending.trim() && !signal.aborted) onItem(JSON.parse(pending));
    }
    pump().catch(() => local.abort());
    return () => local.abort();
  }
  const getVersion = () => json('GET', '/version');
  const getConfigs = () => json('GET', '/configs');
  const getProxies = () => json('GET', '/proxies');
  function groupsFromProxies(proxies) {
    return Object.entries(proxies).filter(([, group]) => Array.isArray(group.all) && group.hidden !== true)
      .map(([name, group]) => ({
        name, type: group.type, now: group.now ?? '', count: group.all.length,
        proxies: group.all.map(memberName => {
          const node = Object.hasOwn(proxies, memberName) ? proxies[memberName] : {};
          const latest = node.history?.length ? node.history.at(-1) : null;
          const delay = latest ? (latest.delay > 0 ? latest.delay : -1) : null;
          return { name: memberName, type: node.type ?? '', delay, isGroup: Array.isArray(node.all) };
        })
      }));
  }
  async function getGroups() {
    const { proxies } = await getProxies();
    return groupsFromProxies(proxies);
  }
  function delay(path, url, timeout) {
    const query = new URLSearchParams({ url, timeout: String(timeout) });
    return json('GET', path + '/delay?' + query, { timeoutMs: timeout + 1000 });
  }
  const startTrafficStream = callback => stream('/traffic', callback);
  const startLogStream = callback => stream('/logs?level=info', callback);
  return {
    getVersion, getConfigs, getProxies, getGroups, groupsFromProxies, startTrafficStream, startLogStream,
    getConnections: () => json('GET', '/connections'),
    async closeConnection(id) {
      if (typeof id !== 'string' || !id.trim()) throw Error('无效连接标识。');
      await json('DELETE', '/connections/' + encodeURIComponent(id));
    },
    closeAllConnections: () => json('DELETE', '/connections'),
    getTrafficStream: startTrafficStream, getLogStream: startLogStream,
    async waitReady(timeoutMs = 10000, externalSignal) {
      const signal = externalSignal ? AbortSignal.any([life.signal, externalSignal]) : life.signal;
      const until = performance.now() + timeoutMs;
      let backoff = 20;
      while (performance.now() < until) {
        signal.throwIfAborted();
        try {
          const version = await json('GET', '/version', { signal, timeoutMs: Math.max(1, Math.min(700, until - performance.now())) });
          if (version?.version) return version;
        } catch { signal.throwIfAborted(); }
        await sleep(Math.max(0, Math.min(backoff, until - performance.now())), undefined, { signal });
        backoff = Math.min(100, backoff * 2);
      }
      throw Error('等待本机控制器就绪超时。');
    },
    async selectProxy(group, name) {
      await json('PUT', '/proxies/' + encodeURIComponent(group), { body: { name } });
      return { ok: true };
    },
    async testDelay(name, url = DELAY_URL, timeoutMs = 5000) {
      const result = await delay('/proxies/' + encodeURIComponent(name), url, timeoutMs);
      return result.delay;
    },
    testGroupDelays: (group, url = DELAY_URL, timeoutMs = 5000) => delay('/group/' + encodeURIComponent(group), url, timeoutMs),
    closeAll() {
      life.abort();
      agent.destroy();
    }
  };
}

module.exports = { createMihomoClient };
