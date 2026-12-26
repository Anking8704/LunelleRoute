import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import yaml from 'js-yaml';
import chain from '../src/core/chainProxy.js';
import profile from '../src/core/profileConfig.js';
import residential from '../src/core/residentialProxy.js';
import storage from '../src/core/store.js';
import coreRunner from '../src/system/coreRunner.js';

const rawYaml = `proxies:
  - {name: IPRoyal-US, type: http, server: 127.0.0.1, port: 8080}
  - {name: 链式落地, type: http, server: 127.0.0.1, port: 8081}
proxy-groups:
  - {name: Relay, type: select, proxies: [IPRoyal-US]}
  - {name: Auto, type: select, include-all-proxies: true, exclude-filter: old}
rules: ['MATCH,Relay']
dns:
  enable: true
  nameserver: ['https://1.1.1.1/dns-query#Relay']
`;
const foreignYaml = `defaults: &base
  type: socks5
  server: home.example
  port: 1080
  username: 000007
  password: 001234567890123456789012345
  udp: true
proxies:
  - {name: IPRoyal-US, <<: *base}
  - {name: duplicate, <<: *base, password: 'changed'}
  - {name: TLS, type: http, server: example.org, port: 443, tls: true, skip-cert-verify: true, username: 'true', password: 'a:b#c'}
  - {name: external, <<: *base, dialer-proxy: Relay}
  - {name: 剩余流量：172.25 GB, <<: *base}
  - {name: Block, type: reject}
  - {name: Transit, type: trojan, server: other.invalid, port: 443, password: 0000123, network: ws, ws-opts: {path: /abc, headers: {Token: 000000007}}}
rules: ['MATCH,DIRECT']
`;
const ref = { exitProfileId: 'b', exitProxyName: 'IPRoyal-US' };
const crossProfileExits = chain.scanProfileExits({ id: 'b', name: 'IPRoyal-simple-v2', rawYaml: foreignYaml });
const chainConfig = { enabled: true, scope: 'gemini', entry: 'IPRoyal-US', ...ref, strictNoFallback: true, failover: true };
const runtime = extra => profile.renderRuntimeConfig({ rawYaml, crossProfileExits, chainConfig, mixedPort: 7890, ...extra });
function temp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lr-test-cross-'));
  t.after(() => fs.rmSync(dir, { force: true, recursive: true }));
  return dir;
}

test('foreign catalog only exposes safe metadata, supported transports and unambiguous identities', () => {
  const catalog = chain.extractChainCatalog(rawYaml, { crossProfileExits });
  assert.deepEqual(catalog.exits.filter(e => e.exitProfileId).map(e => e.name), ['IPRoyal-US', 'duplicate', 'TLS', 'Transit']);
  assert.equal(catalog.exits.filter(e => e.name === 'IPRoyal-US').length, 2);
  assert.ok(catalog.entries.every(e => !e.exitProfileId));
  assert.doesNotMatch(JSON.stringify(catalog), /password|username|server|home\.example|000007|Token/);
  assert.deepEqual(chain.scanProfileExits({ id: 'x', rawYaml: 'proxies: [broken' }), []);
  const inline = "proxy-providers: {flat: {type: inline, payload: [{name: Flat, type: socks5, server: example.org, port: 80, password: 0009}]}}";
  assert.equal(chain.scanProfileExits({ id: 'x', rawYaml: inline })[0].name, 'Flat');
  assert.equal(residential.parseResidentialBatch(inline).nodes[0].password, '0009');
  assert.throws(() => profile.validateProfile('proxies: [{password: unsafe-token'), e => !e.message.includes('unsafe-token'));
  assert.deepEqual(chain.scanProfileExits({ id: 'x', rawYaml: foreignYaml.replace('name: duplicate', 'name: IPRoyal-US') })
    .map(p => p.name), ['TLS', 'Transit']);
  const types = 'ss ssr vmess vless trojan hysteria2 tuic wireguard http socks5 snell ssh anytls'.split(' ');
  const source = yaml.dump({ proxies: [...types, 'direct', 'reject', 'pass', 'dns', 'unrecognized'].map(type =>
    ({ name: type + '-test', type, server: 'fixture.invalid', port: 1080 })) });
  assert.deepEqual(chain.scanProfileExits({ id: 'x', rawYaml: source }).map(e => e.type), types);
});

test('render resolves source identity before display name, clones only the selected node and guards DNS/STUN', t => {
  const rendered = runtime();
  const cfg = yaml.load(rendered.yaml);
  const copy = cfg.proxies.at(-1);
  assert.equal(cfg.proxies.length, 3);
  assert.equal(copy.name, '链式落地 2');
  assert.equal(copy.server, 'home.example');
  assert.equal(copy['dialer-proxy'], 'IPRoyal-US');
  assert.equal(copy.username, '000007');
  assert.equal(copy.password, '001234567890123456789012345');
  assert.equal(cfg['log-level'], 'silent');
  assert.equal(rendered.appliedSummary.chain.isResidentialExit, true);
  assert.equal(rendered.appliedSummary.chain.failoverActive, false);
  assert.doesNotMatch(rendered.yaml, /other\.invalid|a:b#c/);
  assert.match(cfg['proxy-groups'].find(g => g.name === 'Auto')['exclude-filter'], /链式落地 2/);
  assert.deepEqual(cfg.dns['proxy-server-nameserver'], ['https://1.1.1.1/dns-query']);
  assert.ok(residential.STUN_BLOCK_RULES.every(rule => cfg.rules.includes(rule)));
  assert.ok(cfg.rules.includes('DOMAIN,gemini.google.com,链式落地 2'));
  const trojan = runtime({ chainConfig: { ...chainConfig, exitProxyName: 'Transit' } });
  const ws = yaml.load(trojan.yaml).proxies.at(-1);
  assert.equal(ws['ws-opts'].headers.Token, '000000007');
  assert.equal(ws.password, '0000123');
  assert.equal(trojan.appliedSummary.chain.isResidentialExit, false);
  const direct = runtime({ chainConfig: {}, geminiTarget: ref });
  assert.ok(yaml.load(direct.yaml).rules.includes('DOMAIN,gemini.google.com,跨配置落地'));
  assert.equal(yaml.load(direct.yaml).proxies.at(-1)['dialer-proxy'], undefined);
  assert.doesNotMatch(runtime({ chainConfig: { ...chainConfig, enabled: false } }).yaml, /home\.example/);
  if (process.platform === 'win32') {
    const dir = temp(t), file = path.join(dir, 'check.yaml');
    for (const result of [rendered, trojan, direct]) {
      fs.writeFileSync(file, result.yaml);
      execFileSync(coreRunner.resolveBinaryPath(), ['-t', '-d', dir, '-f', file], { windowsHide: true, timeout: 5000 });
    }
  }
});

test('numeric source names and YAML-looking credentials keep their exact text without changing transport flags', t => {
  const text = 'proxies: [{name: 710, type: socks5, server: 127.0.0.1, port: 1080, username: True, password: null, udp: false}]';
  const sources = chain.scanProfileExits({ id: 'b', rawYaml: text });
  assert.equal(sources[0]?.name, '710');
  const result = runtime({ crossProfileExits: sources, chainConfig: { ...chainConfig, exitProxyName: '710' } });
  const proxy = yaml.load(result.yaml).proxies.at(-1);
  assert.deepEqual([proxy.username, proxy.password, proxy.udp, proxy.port], ['True', 'null', false, 1080]);
  const home = residential.extractResidentialFromYaml(text).nodes[0];
  assert.deepEqual([home.name, home.username, home.password], ['710', 'True', 'null']);
  if (process.platform === 'win32') {
    const dir = temp(t), file = path.join(dir, 'scalars.yaml');
    fs.writeFileSync(file, result.yaml);
    execFileSync(coreRunner.resolveBinaryPath(), ['-t', '-d', dir, '-f', file], { windowsHide: true, timeout: 5000 });
  }
});

test('stable foreign identity survives edits and unrelated corruption, never rebinds to a local namesake', t => {
  const dir = temp(t), store = storage.createStore(dir);
  const a = store.importYaml({ text: rawYaml }).activeId;
  const b = store.importYaml({ text: foreignYaml }).activeId;
  const broken = store.importYaml({ text: rawYaml }).activeId;
  fs.writeFileSync(path.join(dir, 'profiles', broken, 'import.yaml'), 'invalid: [');
  store.setActiveProfile(a);
  store.setChainConfig(a, { ...chainConfig, exitProfileId: b });
  store.setGeminiTarget(a, { ...ref, exitProfileId: b });
  store.renameProfile(b, 'changed');
  store.saveResidentialNode({ name: 'IPRoyal-US', protocol: 'http', server: '127.0.0.1', port: 80 });
  const fresh = storage.createStore(dir);
  const state = fresh.getState(), saved = state.chainConfigs[a];
  assert.equal(saved.exitProfileId, b);
  assert.equal(saved.exitProxyName, ref.exitProxyName);
  assert.equal(saved.exitResidentialId, undefined);
  assert.equal(state.geminiTargets[a].exitProfileId, b);
  assert.equal(fresh.readProfileExits(state, a).length, 4);
  assert.doesNotMatch(JSON.stringify([...fresh.readProfileCatalog(state)]), /home\.example|password|000007/);
  assert.throws(() => fresh.setChainConfig(a, { ...ref, exitProfileId: a }), /跨配置/);
  const update = fresh.importYaml({ existingId: b, text: foreignYaml.replace('IPRoyal-US', 'renamed') });
  assert.ok(update.chainConfigs[a].enabled && update.chainConfigs[a].missingExit);
  assert.equal(fresh.readProfileCatalog(update).get(b)[0].name, 'renamed');
  assert.throws(() => runtime({ chainConfig: update.chainConfigs[a], crossProfileExits: fresh.readProfileExits(update, a) }), /跨配置落地已失效/);
  fresh.importYaml({ existingId: b, text: foreignYaml });
  const deleted = fresh.deleteProfile(b);
  assert.ok(deleted.chainConfigs[a].missingExit);
  assert.throws(() => runtime({ chainConfig: deleted.chainConfigs[a] }), /跨配置落地已失效/);
  assert.equal(fresh.setChainConfig(a, { strictNoFallback: false }).chainConfigs[a].enabled, false);
  const loose = runtime({ chainConfig: { ...saved, strictNoFallback: false } });
  assert.ok(!loose.appliedSummary.chain.enabled && loose.appliedSummary.chain.warnings.length);
  assert.equal(yaml.load(loose.yaml).proxies.length, 2);
});

test('Clash paste preserves scalar credentials, flags, and deduplicates against the independent vault', () => {
  const { nodes, errors } = residential.parseResidentialBatch(foreignYaml);
  assert.equal(nodes.length, 2);
  assert.equal(errors.length, 1);
  assert.equal(nodes[0].username, '000007');
  assert.equal(nodes[0].password, '001234567890123456789012345');
  assert.ok(nodes[0].udp);
  assert.equal(nodes[1].protocol, 'https');
  assert.ok(nodes[1].tls && nodes[1].skipCertVerify && !nodes[1].udp);
  assert.equal(nodes[1].username, 'true');
  assert.equal(nodes[1].password, 'a:b#c');
  assert.deepEqual(residential.extractResidentialFromYaml(foreignYaml, { existing: nodes }).nodes, []);
  assert.equal(residential.parseResidentialBatch('example.org:443:u:x\nu:y@EXAMPLE.ORG:443').nodes.length, 1);
  assert.throws(() => residential.parseResidentialBatch('proxies: [broken: secret-unsafe'), e => !e.message.includes('secret-unsafe'));
});

test('information rows, independent homes and foreign exits never consume the six automatic relay slots', () => {
  const fake = ['剩余流量：172 GB', '套餐到期：长期有效', '过滤掉14条线路', 'Traffic', 'Expire', '重置', '官网', '公告'];
  const real = Array.from({ length: 7 }, (_, i) => 'HK ' + i);
  const rawYaml = yaml.dump({ proxies: [...fake, ...real].map(name => ({ name, type: 'http', server: '127.0.0.1', port: 80 })) });
  const options = { rawYaml, ...ref, crossProfileExits,
    residentialNodes: [{ name: 'Vault', protocol: 'socks5', server: 'home.example', port: 80 }] };
  const batch = chain.prepareChainProbes(options);
  assert.deepEqual(batch.pairs.map(p => p.entry), real.slice(0, 6));
  assert.deepEqual(chain.prepareChainProbes({ ...options, candidates: ['Vault', 'Traffic', 'Transit', 'HK 2'] })
    .pairs.map(p => p.entry), ['HK 2']);
  assert.deepEqual(chain.extractChainCatalog(rawYaml, options).entries.slice(-fake.length).map(p => p.name), fake);
  const one = chain.prepareChainProbes({ ...options, entry: real[0] });
  assert.ok(one.nodes.some(n => n.name === one.directProbe && n.server === 'home.example' && !n['dialer-proxy']));
});

test('selecting a residential exit by stable exitResidentialId resists same-count subscription name collisions', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lunelle-res-collision-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = storage.createStore(dir);
  const subV1 = yaml.dump({
    proxies: [
      { name: 'Relay', type: 'http', server: 'relay.example', port: 8080 },
      { name: 'Old', type: 'http', server: 'subscription.example', port: 8081 },
    ],
    rules: ['MATCH,Relay'],
  });
  const subV2 = yaml.dump({
    proxies: [
      { name: 'Relay', type: 'http', server: 'relay.example', port: 8080 },
      { name: 'Home', type: 'http', server: 'subscription.example', port: 8081 },
    ],
    rules: ['MATCH,Relay'],
  });
  const pid = store.importYaml({ name: 'Airport', text: subV1 }).activeId;
  const { added } = store.addResidentialNodes([
    { name: 'Home', protocol: 'socks5', server: 'res.example', port: 1080, username: 'u', password: 'p', ispTag: '静态住宅' },
  ]);
  const resId = added[0].id;
  // Same-count subscription update renames Old -> Home, pushing residential node to "Home 2".
  store.importYaml({ existingId: pid, name: 'Airport', text: subV2 });
  // Even if caller submits stale display name "Home" alongside stable exitResidentialId, store resolves "Home 2".
  const saved = store.setChainConfig(pid, {
    enabled: true, entry: 'Relay', exit: 'Home', exitResidentialId: resId, strictNoFallback: true, scope: 'all',
  });
  assert.equal(saved.chainConfigs[pid].exit, 'Home 2');
  assert.equal(saved.chainConfigs[pid].exitResidentialId, resId);
  const rendered = profile.renderRuntimeConfig({
    rawYaml: store.readRawProfile(pid),
    settings: saved.settings,
    mixedPort: 7890,
    controllerAddr: '127.0.0.1:9090',
    controllerSecret: 'secret',
    chainConfig: saved.chainConfigs[pid],
    residentialNodes: saved.residentialNodes,
  });
  const doc = yaml.load(rendered.yaml);
  const chained = doc.proxies.find(p => p.name === rendered.appliedSummary.chain.chainName);
  assert.equal(chained.server, 'res.example');
  assert.equal(chained['dialer-proxy'], 'Relay');
  assert.throws(
    () => store.setChainConfig(pid, { exit: 'Home', exitResidentialId: 'deleted-id', strictNoFallback: true }),
    /住宅节点不存在/
  );
});
