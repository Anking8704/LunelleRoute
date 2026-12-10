import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  RESIDENTIAL_PROTOCOLS,
  ISP_TAGS,
  STUN_BLOCK_RULES,
  parseResidentialLine,
  parseResidentialBatch,
  normalizeResidentialNode,
  toMihomoProxy,
  maskEndpoint,
  redactResidentialNode,
  injectResidentialIntoYaml,
} = require('../src/core/residentialProxy.js');

test('exports the frozen residential protocol, tag and STUN rule catalogs', () => {
  assert.deepEqual([...RESIDENTIAL_PROTOCOLS], ['socks5', 'http', 'https']);
  assert.deepEqual([...ISP_TAGS], ['双ISP家宽', '静态住宅', '原生住宅', 'ISP落地', '自定义']);
  assert.equal(STUN_BLOCK_RULES.length, 3);
  assert.deepEqual([...STUN_BLOCK_RULES], [
    'AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT',
    'AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT',
    'AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT',
  ]);
  assert.ok(Object.isFrozen(RESIDENTIAL_PROTOCOLS));
  assert.ok(Object.isFrozen(STUN_BLOCK_RULES));
});

test('parses the seller-style host:port:user:pass format and keeps colons inside the password', () => {
  const node = parseResidentialLine('203.0.113.7:1080:alice:a:b:c');
  assert.equal(node.protocol, 'socks5');
  assert.equal(node.server, '203.0.113.7');
  assert.equal(node.port, 1080);
  assert.equal(node.username, 'alice');
  assert.equal(node.password, 'a:b:c');
  assert.equal(node.udp, false);
  assert.equal(node.tls, false);
  assert.equal(node.name, '静态住宅 · 203.0.*.*:1080');
});

test('parses user:pass@host:port with a Chinese remark and no scheme', () => {
  const node = parseResidentialLine('bob:pw@residential.example.com:1080#洛杉矶家宽');
  assert.equal(node.protocol, 'socks5');
  assert.equal(node.server, 'residential.example.com');
  assert.equal(node.port, 1080);
  assert.equal(node.username, 'bob');
  assert.equal(node.password, 'pw');
  assert.equal(node.name, '洛杉矶家宽');
});

test('parses socks5:// URIs and URL-decodes credentials and remarks', () => {
  const node = parseResidentialLine('socks5://us%40er:p%3Ass@203.0.113.8:1080#%E9%A6%99%E6%B8%AF');
  assert.equal(node.protocol, 'socks5');
  assert.equal(node.username, 'us@er');
  assert.equal(node.password, 'p:ss');
  assert.equal(node.name, '香港');
});

test('normalizes socks5h:// to socks5 and supports no-auth hosts', () => {
  const node = parseResidentialLine('socks5h://198.51.100.9:1080');
  assert.equal(node.protocol, 'socks5');
  assert.equal(node.username, '');
  assert.equal(node.password, '');
  assert.equal(node.name, '静态住宅 · 198.51.*.*:1080');
});

test('http:// proxies keep type http and force udp off in Mihomo output', () => {
  const node = parseResidentialLine('http://user:pass@203.0.113.10:8080');
  const proxy = toMihomoProxy(node);
  assert.equal(node.protocol, 'http');
  assert.equal(node.udp, false);
  assert.equal(node.tls, false);
  assert.equal(proxy.type, 'http');
  assert.equal(proxy.udp, false);
  assert.equal(proxy.tls, undefined);
});

test('https:// becomes Mihomo type http with tls, udp false and optional skip-cert-verify', () => {
  const node = parseResidentialLine('https://user:pass@[2001:db8::1]:8443#HK');
  const proxy = toMihomoProxy(node);
  assert.equal(node.server, '2001:db8::1');
  assert.equal(node.tls, true);
  assert.equal(proxy.type, 'http');
  assert.equal(proxy.tls, true);
  assert.equal(proxy.udp, false);
  assert.equal(proxy.username, 'user');
  assert.equal(proxy.password, 'pass');
  assert.equal(proxy['skip-cert-verify'], undefined);
  const strict = toMihomoProxy({ ...node, skipCertVerify: true });
  assert.equal(strict['skip-cert-verify'], true);
});

test('parses bracketed IPv6 in URI and host:port:user:pass forms', () => {
  const uri = parseResidentialLine('socks5://u:p@[2001:db8::2]:1080');
  assert.equal(uri.server, '2001:db8::2');
  assert.equal(uri.port, 1080);
  const plain = parseResidentialLine('[2001:db8::1]:1080:u:p');
  assert.equal(plain.server, '2001:db8::1');
  assert.equal(plain.username, 'u');
  assert.equal(plain.password, 'p');
  const bare = parseResidentialLine('[2001:db8::3]:1080');
  assert.equal(bare.server, '2001:db8::3');
  assert.equal(bare.username, '');
});

test('cleans commas and control characters out of node names', () => {
  const node = parseResidentialLine('1.2.3.4:1080:u:p#美国,家宽\u0007节点');
  assert.equal(node.name, '美国 家宽节点');
  assert.ok(!node.name.includes(','));
});

test('batch parsing skips blanks and comments, reports line numbers and masks secrets', () => {
  const text = [
    '# 这是注释',
    '',
    'socks5://u1:p1@1.1.1.1:1080#A',
    '1.2.3.4:99999:alice:TopSecret',
    'ss://bob:TopSecret2@1.2.3.4:1080',
    'https://u2:p2@[2001:db8::2]:443#B',
  ].join('\r\n');
  const result = parseResidentialBatch(text);
  assert.equal(result.nodes.length, 2);
  assert.deepEqual(result.nodes.map(n => n.name), ['A', 'B']);
  assert.equal(result.errors.length, 2);
  assert.equal(result.errors[0].line, 4);
  assert.equal(result.errors[0].raw, '1.2.3.4:99999:alice:***');
  assert.equal(result.errors[1].line, 5);
  assert.equal(result.errors[1].raw, 'ss://bob:***@1.2.3.4:1080');
  for (const error of result.errors) {
    assert.ok(!error.raw.includes('TopSecret'), 'masked raw must never contain the plaintext password');
  }
});

test('batch parsing caps the paste size and the number of accepted nodes', () => {
  assert.throws(() => parseResidentialBatch('a'.repeat(32769)), /32768/);
  const lines = Array.from({ length: 70 }, (_, i) => `10.0.${Math.floor(i / 250)}.${(i % 250) + 1}:1080:u:p`);
  assert.equal(parseResidentialBatch(lines.join('\n')).nodes.length, 64);
});

test('rejects out-of-range ports, unsupported protocols and malformed hosts', () => {
  assert.throws(() => parseResidentialLine('1.2.3.4:0:u:p'), /端口/);
  assert.throws(() => parseResidentialLine('1.2.3.4:65536:u:p'), /端口/);
  assert.throws(() => parseResidentialLine('1.2.3.4:1080:u:p', { defaultProtocol: 'vmess' }), /协议/);
  assert.throws(() => parseResidentialLine('ss://u:p@1.2.3.4:1080'), /协议/);
  assert.throws(() => parseResidentialLine('exa mple.com:1080:u:p'), /主机/);
  assert.throws(() => parseResidentialLine('exa,mple.com:1080:u:p'), /主机/);
  assert.throws(() => parseResidentialLine('exa\u0007mple.com:1080:u:p'), /主机/);
  assert.throws(() => parseResidentialLine('a/b.example:1080:u:p'), /主机/);
  assert.throws(() => parseResidentialLine('999.1.1.1:1080:u:p'), /IPv4/);
  assert.throws(() => parseResidentialLine('例子.中国:1080:u:p'), /ASCII/);
});

test('socks5 proxies keep udp off by default and honor an explicit opt-in', () => {
  const node = parseResidentialLine('1.2.3.4:1080:u:p');
  assert.equal(toMihomoProxy(node).udp, false);
  assert.equal(toMihomoProxy({ ...node, udp: true }).udp, true);
  assert.equal(toMihomoProxy({ ...node, protocol: 'http', udp: true }).udp, false);
});

test('injectResidentialIntoYaml appends residential proxies without renaming existing nodes', () => {
  const rawYaml = [
    'proxies:',
    '  - {name: 住宅A, type: vmess, server: a.example, port: 443}',
    'proxy-groups:',
    '  - {name: 出口, type: select, proxies: [住宅A]}',
    'proxy-providers:',
    '  hk: {type: http, url: "https://example.com/sub", interval: 3600}',
  ].join('\n');
  const residential = [
    { name: '住宅A', protocol: 'socks5', server: '203.0.113.20', port: 1080, username: 'u', password: 'p', udp: false, tls: false, skipCertVerify: false, ispTag: '静态住宅', note: '' },
    { name: '出口', protocol: 'http', server: '203.0.113.21', port: 8080, username: '', password: '', udp: false, tls: false, skipCertVerify: false, ispTag: '双ISP家宽', note: '' },
    { name: 'hk', protocol: 'https', server: '203.0.113.22', port: 443, username: 'u', password: 'p', udp: false, tls: true, skipCertVerify: true, ispTag: '原生住宅', note: '落地' },
  ];
  const { nodes, nameMap } = injectResidentialIntoYaml(rawYaml, residential);
  assert.deepEqual(nodes.map(n => n.name), ['住宅A 2', '出口 2', 'hk 2']);
  assert.equal(nodes[0].type, 'socks5');
  assert.equal(nodes[1].type, 'http');
  assert.equal(nodes[2].type, 'http');
  assert.equal(nodes[2].tls, true);
  assert.equal(nodes[2]['skip-cert-verify'], true);
  assert.deepEqual([...nameMap.values()], ['住宅A 2', '出口 2', 'hk 2']);
  assert.equal(nameMap.size, 3);
});

test('injectResidentialIntoYaml deduplicates repeated residential names in order', () => {
  const base = { protocol: 'socks5', server: '203.0.113.30', port: 1080, username: '', password: '', udp: false, tls: false, skipCertVerify: false, ispTag: '静态住宅', note: '' };
  const { nodes } = injectResidentialIntoYaml('proxies: []\n', [{ ...base, name: '家宽' }, { ...base, name: '家宽' }]);
  assert.deepEqual(nodes.map(n => n.name), ['家宽', '家宽 2']);
});

test('maskEndpoint hides IPv4 host bits, IPv6 tail and domain middle', () => {
  assert.equal(maskEndpoint('203.0.113.7', 1080), '203.0.*.*:1080');
  assert.equal(maskEndpoint('2001:db8:1234:5678::1', 443), '2001:db8:1234:****:****:443');
  assert.match(maskEndpoint('residential.example.com', 1080), /^re\*\*\*\.com:1080$/);
  assert.equal(maskEndpoint('localhost', 1080), 'l***:1080');
});

test('redactResidentialNode never leaks the password and keeps hasAuth plus masked endpoint', () => {
  const node = parseResidentialLine('https://alice:TopSecret@203.0.113.40:8443#落地');
  const safe = redactResidentialNode(node);
  const json = JSON.stringify(safe);
  assert.ok(!json.includes('TopSecret'));
  assert.ok(!json.includes('alice'));
  assert.equal(safe.hasAuth, true);
  assert.equal(safe.maskedEndpoint, '203.0.*.*:8443');
  assert.equal(safe.name, '落地');
  assert.equal(node.password, 'TopSecret', 'redaction must not mutate the original node');
});

test('normalizeResidentialNode fills id/createdAt, dedupes names and rejects invalid fields', () => {
  const base = { name: '住宅A', protocol: 'socks5', server: '203.0.113.50', port: 1080, username: 'u', password: 'p', udp: false, tls: false, skipCertVerify: false, ispTag: '静态住宅', note: '' };
  const node = normalizeResidentialNode(base, ['住宅A']);
  assert.equal(node.name, '住宅A 2');
  assert.match(node.id, /^[0-9a-f-]{36}$/i);
  assert.ok(Number.isSafeInteger(node.createdAt) && node.createdAt > 0);
  assert.throws(() => normalizeResidentialNode({ ...base, protocol: 'vmess' }), /协议/);
  assert.throws(() => normalizeResidentialNode({ ...base, port: '80a' }), /端口/);
  assert.throws(() => normalizeResidentialNode({ ...base, udp: 1 }), /udp/);
  assert.throws(() => normalizeResidentialNode({ ...base, ispTag: '不存在的标签' }), /标签/);
  assert.throws(() => normalizeResidentialNode(null), /无效/);
});

test('http with explicit TLS is saved as HTTPS and emitted as TLS-only HTTP', () => {
  const node = normalizeResidentialNode({ protocol: 'http', tls: true, udp: true, server: 'example.org', port: 443 });
  assert.equal(node.protocol, 'https');
  assert.equal(node.tls, true);
  assert.equal(node.udp, false);
  assert.equal(toMihomoProxy(node).tls, true);
  assert.equal(node.name, '自定义 · ex***.org:443');
});

test('reserved and numeric subscription names cannot collide with residential nodes', () => {
  const raw = 'proxies: [{name: 001234, type: http, port: !!int 80}, {name: 9876, type: http}]';
  const nodes = ['PASS-RULE', '001234', '9876'].map(name => ({ name, protocol: 'http', server: 'localhost', port: 80 }));
  assert.deepEqual(injectResidentialIntoYaml(raw, nodes).nodes.map(n => n.name), ['PASS-RULE 2', '001234 2', '9876 2']);
});
