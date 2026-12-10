'use strict';

const https = require('node:https');
const { isIPv6 } = require('node:net');

const endpoints = Object.entries({
  ali: ['223.5.5.5', '223.6.6.6', '2400:3200::1', '2400:3200:baba::1'],
  cf: ['1.1.1.1', '1.0.0.1', '2606:4700:4700::1111', '2606:4700:4700::1001']
}).flatMap(([provider, addresses]) => addresses.map(address => ({
  provider, ipv6: isIPv6(address), url: 'https://' + (isIPv6(address) ? '[' + address + ']' : address) + '/dns-query'
})));
const QUERY = Buffer.from('000001000001000000000000076578616d706c6503636f6d0000010001', 'hex');
const MIME = 'application/dns-message';

// Follow backwards-only RFC 1035 pointers. Limit both expanded names and pointer work.
function readName(data, offset) {
  let next = null, length = 0, hops = 0;
  const labels = [];
  while (offset < data.length && ++hops <= 255) {
    const size = data[offset++];
    if (size === 0) return { name: labels.join('.').toLowerCase(), next: next ?? offset };
    if ((size & 0xc0) === 0xc0) {
      if (offset >= data.length) break;
      const pointer = ((size & 63) << 8) | data[offset++];
      if (pointer < 12 || pointer >= offset - 2) break;
      next ??= offset;
      offset = pointer;
    } else {
      length += size + 1;
      if (size > 63 || length > 254 || offset + size > data.length) break;
      labels.push(data.toString('latin1', offset, offset + size));
      offset += size;
    }
  }
  throw Error('无效 DNS 名称。');
}

function validAnswer(data) {
  if (data.length < QUERY.length || !data.subarray(12, QUERY.length).equals(QUERY.subarray(12)) ||
      data.readUInt16BE(0) !== 0 || (data[2] & 0xfa) !== 0x80 || (data[3] & 15) !== 0 ||
      data.readUInt16BE(4) !== 1) return false;
  const counts = [6, 8, 10].map(i => data.readUInt16BE(i));
  const aliases = new Map(), addresses = new Set();
  let offset = QUERY.length;
  for (let section = 0; section < counts.length; section++) {
    for (let i = 0; i < counts[section]; i++) {
      const owner = readName(data, offset);
      const rr = owner.next;
      if (rr + 10 > data.length) return false;
      const type = data.readUInt16BE(rr), cls = data.readUInt16BE(rr + 2), length = data.readUInt16BE(rr + 8);
      offset = rr + 10 + length;
      if (offset > data.length) return false;
      if (section !== 0 || cls !== 1) continue;
      if (type === 1 && length === 4) addresses.add(owner.name);
      if (type === 5) {
        const alias = readName(data, rr + 10);
        if (alias.next !== offset) return false;
        aliases.set(owner.name, alias.name);
      }
    }
  }
  if (offset !== data.length) return false;
  let name = 'example.com';
  for (let i = 0; name && i <= aliases.size; i++) {
    if (addresses.has(name)) return true;
    name = aliases.get(name);
  }
  return false;
}

function exchange(endpoint, signal) {
  return new Promise((resolve, reject) => {
    const req = https.request(endpoint.url, { method: 'POST', signal, agent: false,
      headers: { Accept: MIME, 'Content-Type': MIME, 'Content-Length': QUERY.length } }, async res => {
      try {
        if (res.statusCode !== 200 || res.headers['content-type']?.split(';')[0].trim().toLowerCase() !== MIME) {
          res.destroy(); resolve(false); return;
        }
        const chunks = [];
        let bytes = 0;
        for await (const chunk of res) {
          bytes += chunk.length;
          if (bytes > 65535) { res.destroy(); resolve(false); return; }
          chunks.push(chunk);
        }
        resolve(validAnswer(Buffer.concat(chunks, bytes)));
      } catch (err) { reject(err); }
    });
    req.on('error', reject);
    req.end(QUERY);
  });
}

async function probeDoh({ provider = 'auto', ipv6 = false, budgetMs = 4900, probe = exchange } = {}) {
  function failure(errorCode) {
    return { ok: false, provider, winnerUrl: '', runtimeUrls: [], errorCode,
      errorMessage: errorCode === 'CONFIG' ? '隐私 DNS 设置无效。' : '隐私 DNS 端点不可达。', probedAt: Date.now() };
  }
  if (!['auto', 'cf', 'ali'].includes(provider) || !Number.isFinite(budgetMs)) return failure('CONFIG');
  if (budgetMs <= 0) return failure('UNREACHABLE');
  const candidates = endpoints.filter(e => (!e.ipv6 || ipv6) && (provider === 'auto' || e.provider === provider));
  const controller = new AbortController();
  let timer;
  try {
    const deadline = new Promise(resolve => { timer = setTimeout(resolve, budgetMs, null); });
    const attempts = candidates.map(async e => {
      if (!await probe(e, controller.signal)) throw Error('不可达');
      return e;
    });
    const winner = await Promise.race([Promise.any(attempts).catch(() => null), deadline]);
    if (!winner) return failure('UNREACHABLE');
    const backups = endpoints.filter(e => e.provider === winner.provider && !e.ipv6 && e.url !== winner.url);
    return { ok: true, provider: winner.provider, winnerUrl: winner.url, runtimeUrls: [winner.url, ...backups.map(e => e.url)],
      errorCode: '', errorMessage: '', probedAt: Date.now() };
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

function buildQuery(hostname, qtype = 1) {
  const clean = String(hostname || '').replace(/\.$/, '').toLowerCase();
  const labels = clean.split('.');
  if (!clean || labels.some(l => !l || l.length > 63 || !/^[a-z0-9_-]+$/.test(l))) {
    throw Error('无效域名。');
  }
  const qnameParts = [];
  for (const label of labels) {
    const buf = Buffer.from(label, 'ascii');
    qnameParts.push(Buffer.from([buf.length]), buf);
  }
  qnameParts.push(Buffer.from([0]));
  const header = Buffer.from([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
  const footer = Buffer.from([0, qtype, 0, 1]);
  return Buffer.concat([header, ...qnameParts, footer]);
}

function extractIps(data, query, targetName, qtype = 1) {
  if (data.length < query.length || !data.subarray(12, query.length).equals(query.subarray(12)) ||
      data.readUInt16BE(0) !== 0 || (data[2] & 0xfa) !== 0x80 || (data[3] & 15) !== 0 ||
      data.readUInt16BE(4) !== 1) return [];
  const counts = [6, 8, 10].map(i => data.readUInt16BE(i));
  const aliases = new Map(), ips = new Map();
  let offset = query.length;
  for (let section = 0; section < counts.length; section++) {
    for (let i = 0; i < counts[section]; i++) {
      const owner = readName(data, offset);
      const rr = owner.next;
      if (rr + 10 > data.length) return [];
      const type = data.readUInt16BE(rr), cls = data.readUInt16BE(rr + 2), length = data.readUInt16BE(rr + 8);
      offset = rr + 10 + length;
      if (offset > data.length) return [];
      if (section !== 0 || cls !== 1) continue;
      if (type === 1 && qtype === 1 && length === 4) {
        const ip = `${data[rr + 10]}.${data[rr + 11]}.${data[rr + 12]}.${data[rr + 13]}`;
        if (!ips.has(owner.name)) ips.set(owner.name, []);
        ips.get(owner.name).push({ address: ip, family: 4 });
      }
      if (type === 28 && qtype === 28 && length === 16) {
        const groups = [];
        for (let g = 0; g < 16; g += 2) groups.push(data.readUInt16BE(rr + 10 + g).toString(16));
        if (!ips.has(owner.name)) ips.set(owner.name, []);
        ips.get(owner.name).push({ address: groups.join(':'), family: 6 });
      }
      if (type === 5) {
        const alias = readName(data, rr + 10);
        if (alias.next !== offset) return [];
        aliases.set(owner.name, alias.name);
      }
    }
  }
  if (offset !== data.length) return [];
  let name = targetName.replace(/\.$/, '').toLowerCase();
  for (let i = 0; name && i <= aliases.size; i++) {
    if (ips.has(name) && ips.get(name).length) return ips.get(name);
    name = aliases.get(name);
  }
  return [];
}

function queryDohEndpoint(url, query, targetName, qtype, signal) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, { method: 'POST', signal, agent: false,
      headers: { Accept: MIME, 'Content-Type': MIME, 'Content-Length': query.length } }, async res => {
      try {
        if (res.statusCode !== 200 || res.headers['content-type']?.split(';')[0].trim().toLowerCase() !== MIME) {
          res.destroy(); resolve([]); return;
        }
        const chunks = [];
        let bytes = 0;
        for await (const chunk of res) {
          bytes += chunk.length;
          if (bytes > 65535) { res.destroy(); resolve([]); return; }
          chunks.push(chunk);
        }
        resolve(extractIps(Buffer.concat(chunks, bytes), query, targetName, qtype));
      } catch (err) { reject(err); }
    });
    req.on('error', reject);
    req.end(query);
  });
}

async function resolveHostViaDoh(hostname, { provider = 'auto', ipv6 = false, budgetMs = 4900 } = {}) {
  const candidates = endpoints.filter(e => (!e.ipv6 || ipv6) && (provider === 'auto' || e.provider === provider));
  if (!candidates.length) throw Error('隐私 DNS 设置无效。');
  const queryA = buildQuery(hostname, 1);
  const controller = new AbortController();
  let timer;
  try {
    const deadline = new Promise(resolve => { timer = setTimeout(resolve, budgetMs, null); });
    const attempts = candidates.map(async e => {
      const records = await queryDohEndpoint(e.url, queryA, hostname, 1, controller.signal);
      if (!records.length) throw Error('无 A 记录');
      return records[0];
    });
    const resolved = await Promise.race([Promise.any(attempts).catch(() => null), deadline]);
    if (resolved) return resolved;
    if (ipv6) {
      const queryAAAA = buildQuery(hostname, 28);
      const v6Attempts = candidates.map(async e => {
        const records = await queryDohEndpoint(e.url, queryAAAA, hostname, 28, controller.signal);
        if (!records.length) throw Error('无 AAAA 记录');
        return records[0];
      });
      const v6 = await Promise.race([Promise.any(v6Attempts).catch(() => null), deadline]);
      if (v6) return v6;
    }
    throw Error('隐私 DNS 无法加密解析订阅域名，请检查网络或切换 DoH 服务商。');
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

module.exports = { probeDoh, resolveHostViaDoh };
