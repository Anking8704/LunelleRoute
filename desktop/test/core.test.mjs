import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { once } from 'node:events';
import net from 'node:net';
import dgram from 'node:dgram';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { runInThisContext } from 'node:vm';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const yaml = require('js-yaml');
const core = name => require('../src/core/' + name);
const raw = `base: &base {name: Relay, type: vmess, tls: true, servername: sni.example, network: ws, alpn: [h2]}
proxies:
  - <<: *base
    ws-opts: {path: '/ws?x=1', headers: {Host: ws.example, Token: '007', ID: 0000000000001234567890123456789, Flag: on}}
proxy-providers: {feed: {type: inline, payload: [*base]}}
proxy-groups: [{name: Main, type: select, proxies: [Relay]}]
rules:
  - DOMAIN-SUFFIX,googleapis.com,Main
  - DOMAIN-SUFFIX,google.com,Main
  - GEOSITE,google,Main
  - IP-CIDR,192.0.2.0/24,REJECT-DROP,no-resolve
  - DOMAIN-REGEX,x{1,3},REJECT
  - SUB-RULE,(NETWORK,TCP),REJECT
  - FINAL,Main
  - DOMAIN,late.example,REJECT
`;
const opts = { rawYaml: raw, mixedPort: 7890, controllerAddr: '127.0.0.1:9090', controllerSecret: 'example-secret' };
const render = options => core('profileConfig').renderRuntimeConfig({ ...opts, ...options }).yaml;
const config = options => yaml.load(render(options));
const quic = 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT';
const domains = 'gemini.google.com bard.google.com generativelanguage.googleapis.com alkalimakersuite-pa.clients6.google.com proactivebackend-pa.googleapis.com robinfrontend-pa.googleapis.com assistant-s3-pa.googleapis.com geller-pa.googleapis.com aistudio.google.com makersuite.google.com ai.google.dev deepmind.google deepmind.com'.split(' ');

const chainRaw = `proxies:
  - {name: Entry, type: http, server: 127.0.0.1, port: 80}
  - {name: Exit, type: trojan, server: exit.example, port: 443, password: 0001234567890123456789, udp: true, smux: {enabled: true}}
proxy-groups:
  - {name: Via, type: select, proxies: [Entry]}
  - {name: Main, type: select, proxies: [Via, Exit]}
  - {name: 链式落地, type: select, proxies: [DIRECT], hidden: true}
rules:
  - DOMAIN-SUFFIX,cn,DIRECT
  - DOMAIN,junk.example,REJECT
  - IP-CIDR,192.0.2.0/24,Main,no-resolve
  - FINAL,Main
`;
const chainOptions = { enabled: true, entry: 'Via', exit: 'Exit', optimizeMux: true };

test('chain rejects invalid endpoints, indirect dialer/member cycles and chained self-selection', () => {
  const { analyzeChain, extractChainCatalog } = core('chainProxy');
  const analyze = (entry, exit, rawYaml = chainRaw) => analyzeChain({ rawYaml, entry, exit });
  for (const [a, b] of [['Entry', 'Entry'], ['Main', 'Exit'], ['DIRECT', 'Exit'], ['Via', 'Main'], ['Via', 'REJECT'], ['Missing', 'Exit']]) {
    assert.equal(analyze(a, b).ok, false, a + ' -> ' + b);
  }
  for (const member of ['Entry', 'Via', 'Main']) {
    const loop = chainRaw.replace('port: 80}', 'port: 80, dialer-proxy: ' + member + '}');
    assert.equal(analyze('Entry', 'Exit', loop).ok, false);
  }
  assert.deepEqual(extractChainCatalog(chainRaw).exits.map(p => p.name), ['Entry', 'Exit']);
  const checked = analyze('Via', 'Exit');
  assert.equal(checked.ok, true);
  assert.equal(checked.supportsUdp, false);
  assert.equal(checked.strippedSmux, true);
  assert.match(checked.warnings.join(' '), /smux/i);
  assert.match(checked.warnings.join(' '), /UDP/);
});

test('chain scopes preserve transports and policy precedence without creating selector cycles', () => {
  for (const scope of ['gemini', 'all', 'select']) {
    const { yaml: out, appliedSummary } = core('profileConfig').renderRuntimeConfig({ ...opts,
      rawYaml: chainRaw, chainConfig: { ...chainOptions, scope }, geminiTarget: 'Entry',
      settings: { privacyDns: true }, dnsTarget: 'Via', dohRuntimeUrls: ['https://1.1.1.1/dns-query'] });
    const cfg = yaml.load(out), chain = appliedSummary.chain, node = cfg.proxies.at(-1);
    assert.equal(chain.scope, scope);
    assert.equal(node.name, chain.chainName);
    assert.notEqual(node.name, '链式落地');
    assert.equal(node['dialer-proxy'], 'Via');
    assert.ok(!node.smux?.enabled);
    assert.ok(out.includes(chainRaw.split('proxy-groups:')[0]));
    assert.equal(out.match(/0001234567890123456789/g)?.length, 2);
    assert.deepEqual(cfg.dns['proxy-server-nameserver'], ['https://1.1.1.1/dns-query']);
    assert.deepEqual(cfg.rules.slice(0, 2), ['DOMAIN,junk.example,REJECT', quic]);
    assert.ok(cfg.rules.includes('DOMAIN-SUFFIX,cn,DIRECT'));
    assert.ok(cfg.rules.includes('MATCH,' + (scope === 'all' ? node.name : 'Main')));
    assert.ok(cfg.rules.includes('IP-CIDR,192.0.2.0/24,' + (scope === 'all' ? node.name : 'Main') + ',no-resolve'));
    for (const domain of domains) assert.ok(cfg.rules.includes('DOMAIN,' + domain + ',' + (scope === 'select' ? 'Entry' : node.name)));
    assert.ok(!cfg['proxy-groups'].find(g => g.name === 'Via').proxies.includes(node.name));
    if (scope === 'select') assert.ok(cfg['proxy-groups'].find(g => g.name === 'Main').proxies.includes(node.name));
  }
  const cfg = config({ rawYaml: chainRaw, chainConfig: { ...chainOptions, optimizeMux: false } });
  assert.equal(cfg.proxies.at(-1).smux.enabled, true);
});

test('chain cloning preserves VMess, VLESS, Trojan, Shadowsocks and Hysteria2 transport options', () => {
  const { buildChainedProxy, analyzeChain } = core('chainProxy');
  const vmess = yaml.load(fs.readFileSync(new URL('./fixtures/sample-vmess.yaml', import.meta.url), 'utf8')).proxies[0];
  const via = { name: 'Via', type: 'socks5', port: 1080, server: 'localhost', udp: true };
  const exits = [vmess,
    { type: 'vless', servername: 'sni.example', tls: true, network: 'grpc', 'grpc-opts': { 'grpc-service-name': 'relay' },
      'reality-opts': { 'public-key': 'public', 'short-id': '0123' } },
    { type: 'trojan', password: '0123', alpn: ['http/1.1'], network: 'ws', 'ws-opts': vmess['ws-opts'] },
    { type: 'ss', cipher: 'aes-128-gcm', password: 'secret', plugin: 'v2ray-plugin', 'plugin-opts': { mode: 'websocket', path: '/ws' } },
    { type: 'hysteria2', password: '0123', ports: '2290-2310', obfs: 'salamander', 'obfs-password': '0456' },
  ];
  for (const options of exits) {
    const last = { ...options, name: 'Exit', udp: true };
    const rawYaml = yaml.dump({ proxies: [via, { ...via, name: 'Entry', 'dialer-proxy': 'Via' }, last] });
    const chain = { rawYaml, entry: 'Entry', exit: 'Exit' };
    assert.deepEqual(buildChainedProxy(chain).proxyNode, { ...last, name: '链式落地', 'dialer-proxy': 'Entry' });
    assert.match(analyzeChain(chain).warnings.join(' '), /三跳/);
  }
});

test('chain rendering retains flow source, aliases, and multi-line credential whitespace', () => {
  const a = '{name: A, type: http, server: localhost, port: 8}';
  const b = '{name: B, type: http, password: 000001234567890123456789}';
  const providers = '{p: {type: inline, payload: [' + a + ']}}';
  const chainConfig = { enabled: true, entry: 'A', exit: 'B', scope: 'gemini' };
  const flow = '{proxies: [' + a + ', ' + b + '], proxy-providers: ' + providers + '}';
  const out = render({ rawYaml: flow, chainConfig });
  for (const original of [a, b, providers]) assert.ok(out.includes(original));
  const anchored = 'proxies: &original [' + a + ', ' + b + ']\nproxy-providers: {p: {type: inline, payload: *original}}';
  const withAlias = render({ rawYaml: anchored, chainConfig });
  assert.ok(withAlias.includes('proxy-providers: {p: {type: inline, payload: *original}}'));
  assert.equal(yaml.load(withAlias)['proxy-providers'].p.payload.length, 2);
  const merged = 'base: &b ' + flow + '\n<<: *b\n';
  const inherited = render({ rawYaml: merged, chainConfig });
  for (const original of [a, b, providers]) assert.ok(inherited.includes(original));
  assert.equal(yaml.load(inherited).proxies.at(-1)['dialer-proxy'], 'A');
  const block = 'proxies:\n  - ' + a + '\n  - name: B\n    type: http\n    password: |+\n      first\n      last  \n\n';
  const cfg = config({ rawYaml: block, chainConfig });
  assert.equal(cfg.proxies.at(-1).password, yaml.load(block).proxies[1].password);
});

test('select scope keeps provider-only selectors on their existing default until selected', () => {
  const rawYaml = chainRaw.replace('proxy-groups:\n', 'proxy-providers: {feed: {type: inline, payload: [{name: Remote, type: http, server: localhost, port: 80}]}}\nproxy-groups:\n  - {name: Feed, type: select, use: [feed]}\n');
  const cfg = config({ rawYaml, chainConfig: { ...chainOptions, scope: 'select' } });
  const feed = cfg['proxy-groups'].find(g => g.name === 'Feed'), clone = cfg.proxies.at(-1).name;
  assert.ok(feed.proxies.includes(clone));
  assert.notEqual(feed.proxies[0], clone);
  assert.deepEqual(cfg['proxy-groups'].find(g => g.name === feed.proxies[0])?.use, ['feed']);
});

test('chain bootstrap resolves proxy hostnames independently of proxy-routed custom DNS', () => {
  const resolver = 'https://1.1.1.1/dns-query';
  const dns = { enable: true, 'respect-rules': true, nameserver: [resolver + '#Main&h3=true'],
    'proxy-server-nameserver-policy': { '+.example': [resolver + '#RULES'] } };
  const cfg = config({ rawYaml: chainRaw + yaml.dump({ dns }), chainConfig: chainOptions });
  assert.deepEqual(cfg.dns.nameserver, dns.nameserver);
  assert.deepEqual(cfg.dns['proxy-server-nameserver'], [resolver + '#h3=true']);
  assert.deepEqual(cfg.dns['proxy-server-nameserver-policy']['+.example'], [resolver]);
});

test('chain settings persist independently, reject invalid patches and clean up on deletion', t => {
  const { store, dir } = tempStore(t);
  const { activeId: id } = store.importYaml({ text: chainRaw });
  assert.equal(store.getState().chainConfigs[id].enabled, false);
  store.setChainConfig(id, { ...chainOptions, rendererExtension: true });
  assert.throws(() => store.setChainConfig(id, { entry: 'Main' }));
  const saved = core('store').createStore(dir).getState().chainConfigs[id];
  assert.deepEqual(saved, { ...chainOptions, scope: 'gemini', failover: true, strictNoFallback: false, aiPresets: ['gemini', 'antigravity'], customDomains: [] });
  store.setChainConfig(id, { failover: true, aiPresets: ['gemini', 'chatgpt', 'claude'], customDomains: ['https://Perplexity.AI/search'] });
  const extended = core('store').createStore(dir).getState().chainConfigs[id];
  assert.deepEqual(extended.aiPresets, ['gemini', 'chatgpt', 'claude']);
  assert.deepEqual(extended.customDomains, ['perplexity.ai']);
  const rendered = core('profileConfig').renderRuntimeConfig({ ...opts, rawYaml: chainRaw, chainConfig: extended });
  const cfg = yaml.load(rendered.yaml);
  const failoverGroup = cfg['proxy-groups'].find(g => g.name === rendered.appliedSummary.chain.failoverGroup);
  assert.equal(failoverGroup?.type, 'fallback');
  assert.equal(failoverGroup?.proxies[0], rendered.appliedSummary.chain.chainName);
  assert.ok(cfg.rules.includes('DOMAIN,chatgpt.com,' + failoverGroup.name));
  assert.ok(cfg.rules.includes('DOMAIN,claude.ai,' + failoverGroup.name));
  assert.ok(cfg.rules.includes('DOMAIN-SUFFIX,perplexity.ai,' + failoverGroup.name));
  assert.equal(store.deleteProfile(id).chainConfigs[id], undefined);
});

test('chain optimizer shortlists by known delay and ranks measured end-to-end results with progress', async () => {
  const { prepareChainProbes, measureChainProbes } = core('chainProxy');
  const rawYaml = chainRaw.replace('  - {name: Exit', ['Fast', 'Slow'].map(name =>
    '  - {name: ' + name + ', type: http, server: 127.0.0.1, port: 80}\n').join('') + '  - {name: Exit');
  const batch = prepareChainProbes({ rawYaml, exit: 'Exit', maxCandidates: 2, delays: new Map([['Fast', 10], ['Slow', 20]]) });
  assert.deepEqual(batch.pairs.map(p => p.entry), ['Fast', 'Slow']);
  assert.equal(new Set(batch.nodes.map(p => p.name)).size, 2);
  const ms = new Map([['Fast', 10], ['Slow', 20], [batch.pairs[0].chainName, 70], [batch.pairs[1].chainName, 35]]);
  const progress = [];
  const result = await measureChainProbes(batch, async n => ms.get(n) ?? null, r => progress.push(r.entry));
  assert.deepEqual(result.results.map(r => r.entry), ['Slow', 'Fast']);
  assert.equal(result.bestOverheadMs, 15);
  assert.deepEqual(progress.sort(), ['Fast', 'Slow']);
  const single = prepareChainProbes({ rawYaml, entry: 'Fast', exit: 'Exit' });
  const tested = await measureChainProbes(single, async n => n === 'Exit' ? null : 12);
  assert.equal(tested.ok, true);
  assert.equal(tested.exitDirectMs, null);
  assert.equal(tested.overheadMs, 0);
});

test('chain IPC keeps a running GLOBAL selection and opens one private controller per benchmark', { skip: process.platform !== 'win32', timeout: 45000 }, async t => {
  // Drive the production main/preload IPC contract without taking over the host's system proxy.
  const { store, dir } = tempStore(t);
  const observedIp = '203.0.113.87';
  const checkedHosts = [];
  let firstResponse = 'valid', secondResponse = 'valid';
  const origin = https.createServer(loopbackTls, (req, res) => {
    if (!['ipwho.is', 'ipapi.co'].includes(req.headers.host)) {
      setTimeout(() => res.writeHead(204).end(), 25);
      return;
    }
    checkedHosts.push([req.headers.host, req.url]);
    const response = req.headers.host === 'ipwho.is' ? firstResponse : secondResponse;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (response === 'oversize') return res.end(' '.repeat(32768) + JSON.stringify({ ip: observedIp }));
    if (response === 'invalid') return res.end('{"ip": "' + observedIp + '"} invalid');
    if (response === 'stall') return;
    res.end(JSON.stringify(req.headers.host === 'ipwho.is'
      ? { ip: observedIp, success: true, country: 'Example', connection: { isp: 'Fixture ISP', org: 'Test Org', asn: 64500 } }
      : { ip: observedIp, country_name: 'Backup', org: 'Backup ISP', asn: 'AS64501' }));
  });
  const port = await serverPort(t, origin);
  const entryRelay = http.createServer(), exitRelay = http.createServer(), entryConnections = new Set();
  let exitPort, allowDirectExit = true;
  function forward(req, socket, head) {
    const [name, dest] = req.url.split(':');
    const checker = this === exitRelay && ['ipwho.is', 'ipapi.co'].includes(name) && dest === '443';
    if (!checker && (name !== '127.0.0.1' || ![port, exitPort].includes(Number(dest)))) return socket.destroy();
    if (this === exitRelay && !allowDirectExit && !entryConnections.has(socket.remotePort)) {
      return socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
    }
    const upstream = net.connect(checker ? port : Number(dest), checker ? '127.0.0.1' : name, () => {
      if (this === entryRelay && Number(dest) === exitPort) {
        const sourcePort = upstream.localPort;
        entryConnections.add(sourcePort);
        upstream.once('close', () => entryConnections.delete(sourcePort));
      }
      socket.write('HTTP/1.1 200 OK\r\n\r\n');
      if (head.length) upstream.write(head);
      socket.pipe(upstream).pipe(socket);
    });
    socket.on('error', () => upstream.destroy()).on('close', () => upstream.destroy());
    upstream.on('error', () => socket.destroy()).on('close', () => socket.destroy());
  }
  entryRelay.on('connect', forward); exitRelay.on('connect', forward);
  const entryPort = await serverPort(t, entryRelay);
  exitPort = await serverPort(t, exitRelay);
  const names = ['Entry A', 'Entry B', 'Exit'];
  const { activeId } = store.importYaml({ text: yaml.dump({ proxies: names.map(name =>
    ({ name, type: 'http', server: '127.0.0.1', port: name === 'Exit' ? exitPort : entryPort })), rules: ['MATCH,Entry A'] }) });
  store.saveSettings({ mode: 'global' });
  store.setSelection(activeId, 'GLOBAL', 'Entry B');

  const mainPath = fileURLToPath(new URL('../electron/main.js', import.meta.url));
  const load = createRequire(mainPath), starts = [], progress = [], handlers = new Map();
  const ready = Promise.withResolvers();
  let contents;
  class Window {
    constructor() { contents = this.webContents = { mainFrame: {}, setWindowOpenHandler() {}, on() {},
      session: { setPermissionRequestHandler() {}, setPermissionCheckHandler() {} }, isDestroyed: () => false,
      send: (channel, value) => { if (channel === 'lunelle:testProgress') progress.push(value); } }; }
    loadFile(file) { contents.mainFrame.url = pathToFileURL(file).href; ready.resolve(); }
    on() {} once() {} isDestroyed() { return false; }
  }
  const app = { requestSingleInstanceLock: () => true, getVersion: () => '1.0.0', getPath: () => dir, getAppPath: () => path.resolve(path.dirname(mainPath), '..'),
    setAppUserModelId() {}, on() {}, whenReady: () => Promise.resolve() };
  const hostProcess = { platform: process.platform, on() {} };
  const replacements = {
    electron: { app, BrowserWindow: Window, ipcMain: { handle: (name, handler) => handlers.set(name, handler) },
      dialog: { showErrorBox: (_title, error) => ready.reject(Error(error)),
        showOpenDialog: async () => ({ filePaths: [path.join(dir, 'home.yml')] }) } },
    '../src/system/winProxy': { recoverStaleProxy() {}, restoreSystemProxy() {}, applySystemProxy: () => true, checkElevated: () => false },
    '../src/system/tray': { createTray: () => ({ update() {} }) },
    '../src/system/coreRunner': { ...load('../src/system/coreRunner'), createCoreRunner(opts) {
      const runner = load('../src/system/coreRunner').createCoreRunner(opts);
      return Object.assign(Object.create(runner), { async start(args) {
        starts.push(args);
        // Trust only the fixture CA inside this test process's temporary Mihomo directory.
        fs.appendFileSync(args.configPath, yaml.dump({ tls: { 'custom-certifactes': [loopbackTls.cert] } }));
        return runner.start(args);
      } });
    } },
    '../src/core/mihomoClient': { createMihomoClient(opts) {
      const client = core('mihomoClient').createMihomoClient(opts), testDelay = client.testDelay;
      client.testDelay = (name, url, timeout) => {
        assert.equal(url, 'https://www.gstatic.com/generate_204');
        return testDelay(name, 'https://127.0.0.1:' + port + '/generate_204', timeout);
      };
      return client;
    } },
  };
  const evaluate = runInThisContext('(function(require,__dirname,process){' + fs.readFileSync(mainPath, 'utf8') + '\n})', { filename: mainPath });
  evaluate(id => replacements[id] ?? load(id), path.dirname(mainPath), hostProcess);
  await ready.promise;
  const dispatch = (channel, ...args) => handlers.get(channel)({ sender: contents, senderFrame: contents.mainFrame }, ...args);
  const invoke = (name, ...args) => dispatch('lunelle:' + name, ...args);
  let api;
  const preloadPath = path.join(path.dirname(mainPath), 'preload.js');
  runInThisContext('(function(require){' + fs.readFileSync(preloadPath, 'utf8') + '\n})', { filename: preloadPath })(() => ({
    contextBridge: { exposeInMainWorld: (_name, value) => { api = value; } },
    ipcRenderer: { invoke: dispatch },
  }));
  assert.deepEqual(await api.getConnections(), { downloadTotal: 0, uploadTotal: 0, connections: [] });
  const state = await invoke('setChainConfig', { enabled: true, entry: 'Entry A', exit: 'Exit', scope: 'all' });
  assert.deepEqual(state.profiles[0].chainCatalog.exits.map(n => n.name), names);
  const live = await invoke('connect');
  try {
    const globalChoice = async () => (await invoke('getGroups')).find(g => g.name === 'GLOBAL').now;
    const expectedGlobal = live.appliedSettings.chain.effectiveTarget || live.appliedSettings.chain.chainName;
    assert.equal(await globalChoice(), expectedGlobal);
    const authority = '127.0.0.1:' + port;
    const tunnel = http.request({ host: '127.0.0.1', port: live.mixedPort, method: 'CONNECT', path: authority, headers: { Host: authority },
      signal: AbortSignal.timeout(5000) });
    const connected = once(tunnel, 'connect');
    tunnel.end();
    const [response, socket] = await connected;
    try {
      assert.equal(response.statusCode, 200);
      const secure = tls.connect({ socket, servername: 'www.gstatic.com', ca: loopbackTls.cert });
      secure.setTimeout(5000, () => secure.destroy(Error('TLS probe timed out')));
      await once(secure, 'secureConnect');
      const snapshot = await api.getConnections();
      const connection = snapshot.connections.find(c => c.metadata.destinationPort === String(port));
      assert.ok(connection?.id);
      const closed = once(secure, 'close');
      assert.deepEqual(await api.closeConnection(connection.id), { ok: true });
      await closed;
      assert.deepEqual(await api.closeAllConnections(), { ok: true });
    } finally { socket.destroy(); }
    assert.deepEqual(await invoke('selectNode', 'GLOBAL', 'Entry B'), { ok: false });
    const check = await invoke('testChain', { entry: 'Entry A', exit: 'Exit' });
    assert.ok(check.ok && check.entryMs > 0 && check.exitDirectMs > 0 && check.chainMs > 0);
    const ranked = await invoke('optimizeChainEntry', { exit: 'Exit', maxCandidates: 2 });
    assert.equal(ranked.results.length, 2);
    assert.ok(ranked.results.every(r => r.ok));
    assert.ok(ranked.bestChainMs > 0 && ranked.bestChainMs <= ranked.results[1].chainMs);
    assert.equal(starts.length, 3);
    assert.equal(new Set(starts.map(s => s.coreDir)).size, 3);
    assert.ok(starts.slice(1).every(s => !fs.existsSync(s.coreDir)));
    assert.equal(await globalChoice(), expectedGlobal);
    assert.deepEqual(progress.filter(p => p.mode === 'chain-optimize').map(p => p.completed), [0, 1, 2]);
    t.diagnostic('Loopback HTTPS (ms): entry=' + check.entryMs + ', exit=' + check.exitDirectMs +
      ', chain=' + check.chainMs + ', overhead=' + check.overheadMs + ', best=' + ranked.bestChainMs);
  } finally { await invoke('disconnect'); }
  allowDirectExit = false;
  const offline = await invoke('testChain', { entry: 'Entry B', exit: 'Exit' });
  assert.ok(offline.ok && offline.chainMs > 0);
  assert.equal(offline.exitDirectMs, null);
  assert.equal(starts.length, 4);
  assert.equal((await api.checkResidentialExit()).ok, false);
  const imported = await api.importResidentialNodes({ text: 'https://guest:fixture-hidden@home.example:443#Home' });
  assert.equal(imported.added[0].hasPassword, true);
  for (const value of ['guest', 'home.example']) assert.ok(!JSON.stringify(imported).includes(value));
  for (const n of [imported.added[0], imported.state.residentialNodes[0]]) {
    for (const key of ['username', 'server', 'password', 'port']) assert.ok(!Object.hasOwn(n, key));
  }
  assert.ok(!JSON.stringify(imported).includes('fixture-hidden'));
  assert.equal(imported.state.profiles[0].chainCatalog.exits[0].recommendedRole, 'exit');
  const edited = await api.saveResidentialNode({ id: imported.added[0].id, keepPassword: true, password: '' });
  assert.equal(edited.node.hasPassword, true);
  assert.ok(!JSON.stringify(edited).includes('fixture-hidden'));
  await api.saveResidentialNode({ id: edited.node.id, protocol: 'http', server: '127.0.0.1', port: exitPort, tls: false, clearUsername: true, clearPassword: true });
  await api.setChainConfig({ enabled: true, scope: 'gemini', entry: 'Entry A', exit: 'Home', strictNoFallback: true, failover: true });
  await api.connect();
  try {
    // The local origin's certificate has www.gstatic.com as its DNS SAN.
    const connectTls = tls.connect;
    const tlsFixture = t.mock.method(tls, 'connect', options => {
      if (!['ipwho.is', 'ipapi.co'].includes(options.servername)) return connectTls(options);
      assert.equal(options.rejectUnauthorized, true);
      return connectTls({ ...options, ca: loopbackTls.cert,
        checkServerIdentity: (_name, cert) => tls.checkServerIdentity('www.gstatic.com', cert) });
    });
    try {
      const primary = await api.checkResidentialExit();
      assert.equal(primary.ok, true);
      assert.equal(primary.probeRoute, 'chain');
      assert.equal(primary.ip, observedIp);
      assert.equal(primary.maskedIp, '203.0.*.*');
      assert.equal(primary.asn, 'AS64500');
      assert.equal(primary.isp, 'Fixture ISP');
      assert.ok(primary.chainEnabled && primary.isResidentialExit && primary.strictNoFallback);
      firstResponse = 'oversize';
      const backup = await api.checkResidentialExit();
      assert.equal(backup.country, 'Backup');
      assert.equal(backup.asn, 'AS64501');
      firstResponse = 'stall';
      const delayed = await api.checkResidentialExit();
      assert.equal(delayed.country, 'Backup');
      assert.ok(delayed.latencyMs < 6000);
      firstResponse = secondResponse = 'invalid';
      const failure = await api.checkResidentialExit();
      assert.equal(failure.ok, false);
      assert.ok(!failure.error.includes(observedIp));
      assert.deepEqual(checkedHosts, [['ipwho.is', '/'], ...Array.from({ length: 3 }, () => [['ipwho.is', '/'], ['ipapi.co', '/json/']]).flat()]);
      assert.ok(!fs.readFileSync(path.join(dir, 'state.json'), 'utf8').includes(observedIp));
      assert.ok(!(await api.exportDiagnostics({ copy: false })).text.includes(observedIp));
      await api.disconnect();
      await api.setChainConfig({ enabled: false });
      store.setSelection(activeId, 'GLOBAL', 'Exit');
      firstResponse = 'valid';
      allowDirectExit = true;
      await api.connect();
      const ordinary = await api.checkResidentialExit();
      assert.equal(ordinary.ip, observedIp);
      assert.equal(ordinary.probeRoute, 'default');
      assert.equal(ordinary.isResidentialExit, false);
      assert.equal(ordinary.strictNoFallback, false);
      await api.disconnect();

      // Live cross-profile path, including two obsolete selections that used to kill strict startup.
      const originalYaml = store.readRawProfile(activeId);
      store.importYaml({ existingId: activeId, text: originalYaml +
        'proxy-groups: [{name: ChatGPT, type: select, proxies: [Entry A, Entry B]}]\n' });
      const sourceId = store.importYaml({ name: 'Fixture residential', text: yaml.dump({ proxies: [
        { name: 'Home', type: 'http', server: '127.0.0.1', port: exitPort },
        { name: 'unused', type: 'socks5', server: 'unused.invalid', port: 1080, username: 'private-user', password: 'private-token' },
      ] }) }).activeId;
      store.setSelection(activeId, 'GLOBAL', '链式代理');
      store.setSelection(activeId, 'ChatGPT', '旧节点名');
      await api.setActiveProfile(activeId);
      await api.updateSettings({ mode: 'rule' });
      const foreign = { exitProfileId: sourceId, exitProxyName: 'Home' };
      const saved = await api.setChainConfig({ ...foreign, entry: 'Entry A', enabled: true, strictNoFallback: true });
      assert.doesNotMatch(JSON.stringify(saved), /unused\.invalid|private-user|private-token/);
      const privateItem = saved.profiles[0].chainCatalog.exits.find(e => e.exitProfileId === sourceId);
      assert.equal(privateItem.name, 'Home');
      assert.equal(privateItem.profileName, 'Fixture residential');
      assert.equal(privateItem.isResidential, true);
      assert.equal((await api.connect()).state, 'running');
      const probe = await api.testChain({ ...foreign, entry: 'Entry A', exit: 'Home' });
      assert.ok(probe.ok && probe.exitDirectMs > 0);
      const ranking = await api.optimizeChainEntry({ ...foreign, exit: 'Home', maxCandidates: 2 });
      assert.deepEqual(ranking.results.map(row => row.entry).sort(), ['Entry A', 'Entry B']);
      allowDirectExit = false;
      const crossCheck = await api.checkResidentialExit();
      assert.ok(crossCheck.ok && crossCheck.isResidentialExit && crossCheck.strictNoFallback);
      const extracted = await api.extractResidential(sourceId);
      assert.equal(extracted.added.length, 1);
      assert.doesNotMatch(JSON.stringify(extracted), /unused\.invalid|private-user|private-token/);
      assert.equal((await api.extractResidential(sourceId)).added.length, 0);
      fs.writeFileSync(path.join(dir, 'home.yml'), store.readRawProfile(sourceId));
      const fileImport = await api.importResidentialYaml();
      assert.equal(fileImport.added.length, 0);
      assert.doesNotMatch(JSON.stringify(fileImport), /unused\.invalid|private-user|private-token/);
      fs.writeFileSync(path.join(dir, 'home.yml'), 'proxies: [{password: bad-private-token');
      await assert.rejects(api.importResidentialYaml(), error => !error.message.includes('bad-private-token'));
      await api.deleteResidentialNode(extracted.added[0].id);
      await api.deleteProfile(sourceId);
      await assert.rejects(api.connect(), /跨配置落地已失效/);
      assert.equal((await api.getBootstrap()).status.state, 'error');
      await api.disconnect();
      store.importYaml({ existingId: activeId, text: originalYaml });
      store.setSelection(activeId, 'GLOBAL', 'Exit');
      await api.updateSettings({ mode: 'global' });
      await api.setChainConfig({ exit: 'Home', enabled: true });
      await api.connect();
    } finally { tlsFixture.mock.restore(); }
  } finally { await api.disconnect(); }
  assert.deepEqual((await api.deleteResidentialNode(edited.node.id)).state.residentialNodes, []);
  await assert.rejects(api.connect(), /住宅落地已被删除/);
  await api.setChainConfig({ exit: 'Exit', scope: 'select' });
  await api.connect();
  try {
    assert.deepEqual(await api.selectNode('GLOBAL', '链式落地'), { ok: true });
  } finally { await api.disconnect(); }
  const revised = yaml.load(store.readRawProfile(activeId));
  revised.proxies.push({ ...revised.proxies[0], name: '链式落地' });
  store.importYaml({ existingId: activeId, text: yaml.dump(revised) });
  const resumed = await api.connect();
  try {
    assert.equal(resumed.appliedSettings.chain.chainName, '链式落地 2');
    assert.equal((await api.getGroups()).find(g => g.name === 'GLOBAL').now, '链式落地 2');
  } finally { await api.disconnect(); }
  store.setSelection(activeId, 'GLOBAL', 'removed upstream');
  try {
    await assert.rejects(api.connect(), /策略组.*出口/);
    assert.equal((await api.getBootstrap()).status.state, 'error');
  } finally { await api.disconnect(); }
});

test('bundled Mihomo validates the rendered config and actually traverses Entry -> Exit -> Target', { skip: process.platform !== 'win32', timeout: 20000 }, async t => {
  const trace = [];
  const sockets = new Set();
  const origin = https.createServer(loopbackTls, (_req, res) => { trace.push('target'); res.writeHead(204).end(); });
  const originPort = await serverPort(t, origin);
  async function relay(name, destinationPort) {
    const proxy = http.createServer();
    proxy.on('connect', (req, downstream, head) => {
      trace.push(name + ' ' + req.url);
      if (req.url !== '127.0.0.1:' + destinationPort) return downstream.destroy();
      const upstream = net.connect(destinationPort, '127.0.0.1', () => {
        downstream.write('HTTP/1.1 200 OK\r\n\r\n');
        if (head.length) upstream.write(head);
        downstream.pipe(upstream).pipe(downstream);
      });
      for (const [a, b] of [[upstream, downstream], [downstream, upstream]]) {
        sockets.add(a);
        a.on('error', () => b.destroy());
        a.on('close', () => { sockets.delete(a); b.destroy(); });
      }
    });
    return serverPort(t, proxy);
  }
  const exitPort = await relay('exit', originPort);
  const entryPort = await relay('entry', exitPort);
  t.after(() => { for (const socket of sockets) socket.destroy(); });
  const { allocatePorts, resolveBinaryPath } = require('../src/system/coreRunner');
  const { mixedPort, controllerPort, controllerSecret } = await allocatePorts({ preferredMixedPort: 0 });
  const rawYaml = yaml.dump({ proxies: [['Entry', entryPort], ['Exit', exitPort]].map(([name, port]) =>
    ({ name, port, type: 'http', server: '127.0.0.1' })), rules: ['MATCH,Exit'] });
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'lunelle-chain-'));
  const file = path.join(directory, 'config.yaml'), binary = resolveBinaryPath();
  try {
    fs.writeFileSync(file, render({ rawYaml, mixedPort, controllerAddr: '127.0.0.1:' + controllerPort, controllerSecret,
      chainConfig: { enabled: true, scope: 'all', entry: 'Entry', exit: 'Exit' } }));
    await promisify(execFile)(binary, ['-t', '-d', directory, '-f', file], { windowsHide: true, timeout: 5000 });
    const child = spawn(binary, ['-d', directory, '-f', file], { windowsHide: true, stdio: 'ignore' });
    const closed = once(child, 'close');
    const client = core('mihomoClient').createMihomoClient({ port: controllerPort, secret: controllerSecret });
    try {
      await client.waitReady(5000);
      const authority = '127.0.0.1:' + originPort;
      const tunnel = http.request({ host: '127.0.0.1', port: mixedPort, method: 'CONNECT', path: authority,
        headers: { Host: authority }, signal: AbortSignal.timeout(5000) });
      const connected = once(tunnel, 'connect');
      tunnel.end();
      const [res, socket] = await connected;
      try {
        assert.equal(res.statusCode, 200);
        const secure = tls.connect({ socket, servername: 'www.gstatic.com', ca: loopbackTls.cert });
        secure.setTimeout(5000, () => secure.destroy(Error('HTTPS probe timed out')));
        await once(secure, 'secureConnect');
        secure.write('GET /probe HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n');
        let reply = '';
        for await (const chunk of secure) reply += chunk;
        assert.match(reply, /^HTTP\/1\.1 204 /);
      } finally { socket.destroy(); }
      assert.deepEqual(trace, ['entry 127.0.0.1:' + exitPort, 'exit 127.0.0.1:' + originPort, 'target']);
    } finally {
      client.closeAll(); child.kill(); await closed;
    }
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('VMess values, long scalar spelling, anchors and providers survive rendering', () => {
  const text = render({});
  for (const key of ['proxies', 'proxy-providers']) assert.deepEqual(yaml.load(text)[key], yaml.load(raw)[key]);
  assert.match(text, /0000000000001234567890123456789/);
  const cfg = yaml.load(text);
  assert.equal(cfg['allow-lan'], false);
  assert.equal(cfg['mixed-port'], 7890);
  assert.equal(cfg['external-controller'], opts.controllerAddr);
  assert.equal(cfg.secret, opts.controllerSecret);
  assert.equal(cfg['log-level'], 'info');
});

test('reachable denies, QUIC and thirteen exact domains precede broad subscription rules', () => {
  const cfg = config({ settings: { mode: 'rule', blockQuic: true }, geminiTarget: 'Relay' });
  const original = yaml.load(raw).rules.map(r => r === 'FINAL,Main' ? 'MATCH,Main' : r);
  assert.deepEqual(cfg.rules, [original[3], original[4], quic, ...domains.map(d => 'DOMAIN,' + d + ',Relay'),
    ...original.slice(0, 3), ...original.slice(5)]);
  assert.ok(!config({ settings: { blockQuic: false } }).rules.includes(quic));
  const withAg = config({ settings: { mode: 'rule', blockQuic: true, antigravityPreset: true }, geminiTarget: 'Relay' });
  assert.ok(withAg.rules.includes('DOMAIN,daily-cloudcode-pa.googleapis.com,Relay'));
  assert.ok(withAg.rules.includes('DOMAIN-SUFFIX,antigravity.google,Relay'));
  assert.ok(withAg.rules.includes('AND,((PROCESS-NAME,language_server_windows_x64.exe),(NOT,((IP-CIDR,127.0.0.0/8,no-resolve))),(NOT,((IP-CIDR6,::1/128,no-resolve)))),Relay'));
  assert.ok(withAg.rules.indexOf('DOMAIN,daily-cloudcode-pa.googleapis.com,Relay') < withAg.rules.indexOf(original[0]));
  for (const mode of ['global', 'direct']) {
    assert.deepEqual(config({ settings: { mode, blockQuic: true }, geminiTarget: 'Relay' }).rules, original);
  }
});

test('node-only and provider-only subscriptions acquire a usable MATCH selector', () => {
  for (const rawYaml of ['proxies: [{name: One, type: http}]', 'proxy-providers: {one: {type: inline, payload: []}}']) {
    const cfg = config({ rawYaml });
    assert.equal(cfg.rules.at(-1), 'MATCH,代理节点');
    assert.ok(core('profileConfig').extractTargets(rawYaml).includes('代理节点'));
  }
  assert.throws(() => core('profileConfig').validateProfile('rules: []'));
  assert.throws(() => config({ geminiTarget: 'missing' }));
});

test('website DoH routing cannot loop node bootstrap, manual DNS and TUN follow settings', () => {
  const urls = ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query'];
  const cfg = config({ dohRuntimeUrls: urls, dnsTarget: 'Main', tunEnabled: true,
    settings: { privacyDns: true, customDns: true, customDnsYaml: 'invalid', ipv6: true } });
  for (const k of ['default-nameserver', 'proxy-server-nameserver']) assert.deepEqual(cfg.dns[k], urls);
  for (const k of ['nameserver', 'direct-nameserver']) assert.deepEqual(cfg.dns[k], urls.map(u => u + '#Main'));
  assert.deepEqual(cfg.dns.fallback, []);
  assert.deepEqual(cfg.dns['nameserver-policy'], {});
  assert.deepEqual(cfg.tun, { enable: true, stack: 'mixed', device: 'LunelleTun', 'endpoint-independent-nat': true,
    'auto-route': true, 'auto-detect-interface': true,
    'strict-route': true, 'dns-hijack': ['any:53', 'tcp://any:53'] });
  assert.ok(cfg.dns['fake-ip-filter'].includes('+.msftconnecttest.com'));
  assert.ok(cfg.dns['fake-ip-filter'].includes('*.lan'));
  // Even if legacy state saved dnsHijack: false, TUN + privacyDns or fake-ip MUST still hijack port 53 UDP/TCP.
  const forcedPrivacy = config({ dohRuntimeUrls: urls, tunEnabled: true,
    settings: { privacyDns: true, dnsHijack: false } });
  assert.deepEqual(forcedPrivacy.tun['dns-hijack'], ['any:53', 'tcp://any:53']);
  const forcedFakeIp = config({ tunEnabled: true, settings: { privacyDns: false, dnsHijack: false } });
  assert.deepEqual(forcedFakeIp.tun['dns-hijack'], ['any:53', 'tcp://any:53']);
  const customNoHijack = config({ tunEnabled: true,
    settings: { privacyDns: false, customDns: true, dnsHijack: false,
      customDnsYaml: 'dns: {enable: true, enhanced-mode: redir-host, nameserver: [223.5.5.5]}' } });
  assert.deepEqual(customNoHijack.tun['dns-hijack'], []);
  assert.throws(() => config({ settings: { privacyDns: true }, dohRuntimeUrls: [] }));
  assert.throws(() => config({ settings: { privacyDns: true }, dohRuntimeUrls: ['https://resolver.example/dns-query'] }));
  assert.throws(() => config({ settings: { privacyDns: true }, dnsTarget: 'REJECT', dohRuntimeUrls: urls }));
  const custom = config({ settings: { customDns: true, customDnsYaml: 'dns: {nameserver: [192.0.2.1]}' } });
  assert.deepEqual(custom.dns.nameserver, ['192.0.2.1']);
  assert.throws(() => core('profileConfig').validateDnsOverride('dns: {nameserver: []}'));
});

const home = { name: 'Home', protocol: 'socks5', server: 'home.example', port: 1080, username: 'fixture-user', password: 'fixture-password' };
const stunRules = core('residentialProxy').STUN_BLOCK_RULES;

test('residential store keeps identity, credentials and targets across subscription changes', t => {
  const { store, dir } = tempStore(t);
  assert.equal(store.getState().settings.residentialGuard, true);
  const { activeId } = store.importYaml({ text: chainRaw });
  const { added } = store.addResidentialNodes([home, home]);
  assert.deepEqual(added.map(n => n.name), ['Home', 'Home 2']);
  store.setGeminiTarget(activeId, 'Home');
  store.setChainConfig(activeId, { ...chainOptions, exit: 'Home', failover: true, strictNoFallback: true });
  const refreshed = chainRaw.replace('name: Exit', 'name: Home').replace('Via, Exit', 'Via, Home');
  store.importYaml({ existingId: activeId, text: refreshed });
  const second = store.importYaml({ text: chainRaw }).activeId;
  store.setActiveProfile(activeId);
  store.deleteProfile(second);
  const fresh = core('store').createStore(dir);
  assert.deepEqual(fresh.getState().residentialNodes, added);
  assert.equal(fresh.getState().geminiTargets[activeId], 'Home 2');
  assert.equal(fresh.getState().chainConfigs[activeId].exit, 'Home 2');
  assert.equal(fresh.getState().chainConfigs[activeId].strictNoFallback, true);
  const edited = fresh.saveResidentialNode({ id: added[0].id, name: 'New', password: '', keepPassword: true });
  assert.equal(edited.node.password, home.password);
  assert.equal(edited.state.chainConfigs[activeId].exit, 'New');
  assert.throws(() => fresh.setChainConfig(activeId, { strictNoFallback: 'true' }));
  fresh.deleteResidentialNode(edited.node.id);
  const blocked = core('store').createStore(dir).getState().chainConfigs[activeId];
  assert.equal(blocked.enabled, true);
  assert.equal(blocked.missingExit, true);
  assert.equal(blocked.exitResidentialId, edited.node.id);
  assert.equal(blocked.exit, '');
  assert.throws(() => config({ rawYaml: refreshed, chainConfig: blocked }), /住宅落地已被删除/);
  assert.throws(() => config({ rawYaml: refreshed, chainConfig: { ...blocked, missingExit: false, exit: 'Home' } }), /住宅落地已被删除/);
  const repaired = fresh.setChainConfig(activeId, { exit: 'Home' }).chainConfigs[activeId];
  assert.ok(!repaired.missingExit && !repaired.exitResidentialId);
  assert.doesNotThrow(() => config({ rawYaml: refreshed, chainConfig: repaired }));
  assert.equal(fresh.getState().geminiTargets[activeId], '');
  assert.deepEqual(fresh.getState().residentialNodes, [added[1]]);
});

test('residential edits survive an in-flight subscription refresh and deletion of the subscription', async t => {
  const { store, dir } = tempStore(t);
  const reply = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', () => reply.promise);
  const { activeId } = store.importYaml({ text: chainRaw });
  const updating = store.importSubscription({ existingId: activeId, url: 'https://subscription.example/feed' });
  const { node } = store.saveResidentialNode(home);
  store.setChainConfig(activeId, { ...chainOptions, exit: node.name, strictNoFallback: true });
  reply.resolve(new Response(chainRaw.replaceAll('Exit', 'Home')));
  const updated = await updating;
  assert.equal(updated.chainConfigs[activeId].exit, 'Home 2');
  assert.deepEqual(store.deleteProfile(activeId).residentialNodes, [node]);
  assert.deepEqual(core('store').createStore(dir).getState().residentialNodes, [node]);
});

test('a missing profile file cannot block residential credential edits or deletion', t => {
  const { dir, store } = tempStore(t);
  const { activeId } = store.importYaml({ text: chainRaw });
  const { node } = store.saveResidentialNode({ ...home, name: 'Exit' });
  store.setChainConfig(activeId, { ...chainOptions, exit: 'Exit 2' });
  fs.unlinkSync(path.join(dir, 'profiles', activeId, 'import.yaml'));
  assert.equal(store.saveResidentialNode({ id: node.id, password: 'new' }).node.password, 'new');
  const state = store.deleteResidentialNode(node.id);
  assert.equal(state.chainConfigs[activeId].enabled, false);
  assert.deepEqual(state.residentialNodes, []);
});

test('residential imports and edits enforce validation and the 64-node limit atomically', t => {
  const { store } = tempStore(t);
  assert.throws(() => store.addResidentialNodes([home, { ...home, port: 0 }]), /端口/);
  assert.deepEqual(store.getState().residentialNodes, []);
  const { node } = store.saveResidentialNode(home);
  assert.throws(() => store.saveResidentialNode({ id: 'missing', ...home }), /不存在/);
  assert.throws(() => store.addResidentialNodes(Array(64).fill(home)), /64/);
  assert.equal(store.getState().residentialNodes.length, 1);
  store.addResidentialNodes(Array(63).fill(home));
  assert.throws(() => store.saveResidentialNode(home), /64/);
  assert.equal(store.saveResidentialNode({ id: node.id, password: 'changed' }).node.password, 'changed');
});

test('residential catalog and probes use collision-safe names and bounded metadata', () => {
  const residentialNodes = [{ ...home, id: 'res', name: 'Exit' }];
  const options = { rawYaml: chainRaw, residentialNodes, entry: 'Entry', exit: 'Exit 2', ipv6: true, strictNoFallback: false, failover: true };
  const api = core('chainProxy');
  const first = api.extractChainCatalog(chainRaw, options).exits[0];
  assert.deepEqual(first, { name: 'Exit 2', type: 'socks5', residentialId: 'res', isResidential: true, ispTag: '自定义', maskedEndpoint: 'ho***.example:1080', udp: false });
  const analysis = api.analyzeChain(options);
  assert.equal(analysis.isResidentialExit, true);
  for (const expected of [/IPv6/, /QUIC/, /回退/]) assert.match(analysis.warnings.join(' '), expected);
  assert.doesNotMatch(api.analyzeChain({ ...options, strictNoFallback: true }).warnings.join(' '), /回退/);
  assert.equal(api.buildChainedProxy(options).proxyNode.password, home.password);
  assert.equal(api.prepareChainProbes(options).nodes[0]['dialer-proxy'], 'Entry');
});

test('residential names preserve subscription actions, lexical names and include-all filters', () => {
  const rawYaml = 'proxies: [{name: 2025-01-01, type: http, server: 127.0.0.1, port: 80}]\n' +
    "proxy-groups: [{name: Via, type: select, include-all: true, exclude-filter: 'old'}]\nrules: ['MATCH,Via']";
  const residentialNodes = ['2025-01-01', 'DIRECT', 'Home.*'].map((name, i) => ({ ...home, id: String(i), name }));
  const { exits } = core('chainProxy').extractChainCatalog(rawYaml, { residentialNodes });
  assert.deepEqual(exits.map(n => n.name), ['2025-01-01 2', 'DIRECT 2', 'Home.*', '2025-01-01']);
  const chainConfig = { enabled: true, entry: 'Via', exit: 'Home.*', scope: 'all', failover: true, strictNoFallback: true };
  const cfg = config({ rawYaml, residentialNodes, chainConfig, probeNodes: [{ name: '单跳基线', type: 'http', server: 'localhost', port: 8888 }] });
  const filters = cfg['proxy-groups'][0]['exclude-filter'].split('\x60').map(pattern => new RegExp(pattern, 'u'));
  for (const name of ['old', 'Home.*', '单跳基线', cfg.proxies.at(-1).name]) assert.ok(filters.some(re => re.test(name)));
  for (const name of ['HomeXYZ', '2025-01-01']) assert.ok(filters.every(re => !re.test(name)));
});

test('residential imports cannot take over an existing generated default selector', t => {
  const { store } = tempStore(t), rawYaml = 'proxies: [{name: Relay, type: http, server: 127.0.0.1, port: 80}]';
  const { activeId } = store.importYaml({ text: rawYaml });
  store.setGeminiTarget(activeId, '代理节点');
  const { state } = store.saveResidentialNode({ ...home, name: '代理节点' });
  const cfg = config({ rawYaml, residentialNodes: state.residentialNodes, geminiTarget: state.geminiTargets[activeId] });
  assert.equal(cfg['proxy-groups'][0].name, '代理节点');
  assert.equal(cfg.proxies.at(-1).name, '代理节点 2');
  assert.ok(cfg.rules.includes('DOMAIN,gemini.google.com,代理节点'));
});

test('residential injection preserves inline provider payloads in provider-only profiles', () => {
  const rawYaml = "proxy-providers: {feed: {type: inline, payload: [{name: Home, type: http, server: 127.0.0.1, port: 80}]}}";
  const cfg = config({ rawYaml, residentialNodes: [home] });
  assert.deepEqual(cfg.proxies.map(n => n.name), ['Home 2']);
  assert.equal(cfg['proxy-providers'].feed.payload[0].name, 'Home');
  assert.deepEqual(cfg['proxy-groups'][0].use, ['feed']);
});

test('residential guard puts each STUN reject before MATCH in rule and guarded global modes', () => {
  const base = { rawYaml: chainRaw + '  - ' + stunRules[0] + '\n', residentialNodes: [home] };
  for (const mode of ['rule', 'global', 'direct']) {
    for (const residentialGuard of [true, false]) {
      const { yaml: out, appliedSummary } = core('profileConfig').renderRuntimeConfig({ ...opts, ...base, settings: { mode, residentialGuard, blockQuic: false } });
      const rules = yaml.load(out).rules, active = mode !== 'direct' && residentialGuard;
      assert.equal(appliedSummary.residentialGuardActive, active);
      assert.equal(appliedSummary.residentialCount, 1);
      assert.equal(rules.filter(r => r === stunRules[0]).length, 1);
      for (const r of stunRules) assert.equal(rules.slice(0, rules.findIndex(r => r.startsWith('MATCH,'))).includes(r), active);
    }
  }
  assert.ok(config({ rawYaml: chainRaw, chainConfig: chainOptions }).rules.includes(stunRules[2]));
  assert.ok(!config({ rawYaml: chainRaw }).rules.includes(stunRules[2]));
});

test('residential strict config validates in bundled Mihomo for SOCKS5 and HTTPS', { skip: process.platform !== 'win32' }, async t => {
  const { dir } = tempStore(t);
  const binary = require('../src/system/coreRunner').resolveBinaryPath();
  const file = path.join(dir, 'check.yaml');
  const residentialNodes = ['socks5', 'http', 'https'].map(protocol => ({ ...home, name: protocol, protocol }));
  const rawYaml = 'proxies: [{name: Relay, type: http, server: 127.0.0.1, port: 8181}]\n' +
    "dns: {enable: true, nameserver: ['https://resolver.example/dns-query#Relay']}\n";
  for (const exit of ['socks5', 'https']) {
    const chainConfig = { enabled: true, entry: 'Relay', exit, scope: 'all', strictNoFallback: true, failover: true };
    const result = core('profileConfig').renderRuntimeConfig({ ...opts, rawYaml, residentialNodes, chainConfig });
    const cfg = yaml.load(result.yaml), chain = result.appliedSummary.chain;
    assert.equal(chain.strictNoFallback, true);
    assert.equal(chain.isResidentialExit, true);
    assert.equal(chain.failoverActive, false);
    assert.equal(chain.effectiveTarget, chain.chainName);
    assert.ok(!cfg['proxy-groups'].some(g => g.type === 'fallback'));
    assert.equal(cfg.proxies.at(-1)['dialer-proxy'], 'Relay');
    assert.equal(cfg.proxies.find(p => p.name === 'https').tls, true);
    assert.equal(cfg.proxies.find(p => p.name === 'http').type, 'http');
    assert.deepEqual(cfg.dns['proxy-server-nameserver'], ['https://resolver.example/dns-query']);
    for (const rule of stunRules) assert.ok(cfg.rules.includes(rule));
    fs.writeFileSync(file, result.yaml);
    await promisify(execFile)(binary, ['-t', '-d', dir, '-f', file], { windowsHide: true, timeout: 5000 });
  }
});

test('residential diagnostics only expose count and flags', () => {
  const report = core('diagnostics').exportRedactedDiagnostics({ residentialCount: 1, strictNoFallback: true,
    settings: { residentialGuard: false }, residentialNodes: [home] });
  for (const field of ['住宅 IP 数量 1', '住宅防泄漏 关闭', '防串 IP 严格模式 开启']) assert.ok(report.includes(field));
  for (const value of [home.server, home.username, home.password]) assert.ok(!report.includes(value));
  assert.ok(!core('diagnostics').exportRedactedDiagnostics({ residentialCount: home.server }).includes(home.server));
});

function tempStore(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lunelle-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return { dir, store: core('store').createStore(dir) };
}
test('performance settings round-trip and reject invalid values', t => {
  const { dir, store } = tempStore(t);
  fs.writeFileSync(path.join(dir, 'state.json'), '{"settings":{"ipv6":true}}');
  const defaults = store.getState().settings;
  assert.equal(defaults.tunStack, 'mixed');
  assert.equal(defaults.tcpConcurrent, true);
  assert.equal(defaults.unifiedDelay, true);
  for (const tunStack of ['system', 'mixed', 'gvisor']) {
    store.saveSettings({ tunStack, tcpConcurrent: false, unifiedDelay: true });
    const settings = core('store').createStore(dir).getState().settings;
    assert.equal(settings.tunStack, tunStack);
    assert.equal(settings.tcpConcurrent, false);
    assert.equal(settings.unifiedDelay, true);
  }
  for (const patch of [{ tunStack: 'auto' }, { tcpConcurrent: 'false' }, { unifiedDelay: 1 }]) {
    assert.throws(() => store.saveSettings(patch), /无效设置/);
  }
});

test('runtime performance settings override subscription values and match the applied summary', () => {
  const rawYaml = 'tcp-concurrent: false\nunified-delay: false\nkeep-alive-idle: 120\n' +
    'keep-alive-interval: 30\nfind-process-mode: off\n' + chainRaw;
  for (const [settings, stack, concurrent, unified] of [
    [{}, 'mixed', true, true],
    [{ tunStack: 'invalid' }, 'mixed', true, true],
    [{ tunStack: 'gvisor', tcpConcurrent: false }, 'gvisor', false, true],
    [{ tunStack: 'system', unifiedDelay: false }, 'system', true, false],
  ]) {
    const { yaml: output, appliedSummary } = core('profileConfig').renderRuntimeConfig({ ...opts, rawYaml, settings, tunEnabled: true });
    const cfg = yaml.load(output);
    assert.equal(cfg.tun.stack, stack);
    assert.equal(cfg['tcp-concurrent'], concurrent);
    assert.equal(cfg['unified-delay'], unified);
    assert.equal(cfg['keep-alive-idle'], 15);
    assert.equal(cfg['keep-alive-interval'], 15);
    assert.equal(cfg['find-process-mode'], 'strict');
    assert.equal(appliedSummary.tunStack, stack);
    assert.equal(appliedSummary.tcpConcurrent, concurrent);
    assert.equal(appliedSummary.unifiedDelay, unified);
  }
});

test('bundled Mihomo validates performance settings with each TUN stack', { skip: process.platform !== 'win32' }, async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lunelle-tun-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const binary = require('../src/system/coreRunner').resolveBinaryPath();
  const file = path.join(dir, 'config.yaml');
  for (const tunStack of ['mixed', 'gvisor', 'system']) {
    await t.test(tunStack, async () => {
      const output = render({ rawYaml: chainRaw, settings: { tunStack }, tunEnabled: true });
      const cfg = yaml.load(output);
      assert.equal(cfg.tun.stack, tunStack);
      assert.equal(cfg.tun['endpoint-independent-nat'], true);
      assert.equal(cfg['tcp-concurrent'], true);
      assert.equal(cfg['unified-delay'], true);
      fs.writeFileSync(file, output);
      await promisify(execFile)(binary, ['-t', '-d', dir, '-f', file], { windowsHide: true, timeout: 5000 });
    });
  }
});

test('store mutations persist, invalid replacement rolls back, deletion clears selections', t => {
  const { dir, store } = tempStore(t);
  store.importYaml({ text: raw });
  const id = store.getState().activeId;
  store.importYaml({ text: raw });
  const second = store.getState().activeId;
  assert.deepEqual(store.getState().profiles.map(p => p.name), ['我的订阅', '我的订阅 2']);
  store.renameProfile(id, '本地线路');
  store.setActiveProfile(id);
  store.setSelection(id, '__proto__', 'Relay');
  store.setGeminiTarget(id, 'Main');
  store.setDnsTarget(id, 'Relay');
  store.setLastTestSummary('完成');
  store.saveSettings({ ipv6: true });
  assert.throws(() => store.importYaml({ existingId: id, text: 'invalid' }));
  assert.equal(store.readRawProfile(id), raw);
  assert.equal(fs.readFileSync(path.join(dir, 'profiles', id, 'import.yaml'), 'utf8'), raw);
  const disk = core('store').createStore(dir).getState();
  assert.deepEqual(disk, store.getState());
  assert.equal(disk.selections[id].__proto__, 'Relay');
  assert.equal(disk.lastTestSummary, '完成');
  assert.equal(disk.settings.ipv6, true);
  assert.equal(disk.settings.strictRoute, true);
  assert.throws(() => store.readRawProfile('../state.json'));
  store.deleteProfile(id);
  assert.equal(store.getState().activeId, second);
  assert.equal(store.getState().selections[id], undefined);
  assert.equal(fs.existsSync(path.join(dir, 'state.json.tmp')), false);
});

test('quota handles partial, overage and warning thresholds', () => {
  const { parseQuota } = core('store');
  const q = parseQuota('Upload=70; download=10; total=100; expire=1800000000');
  assert.deepEqual([q.used, q.total, q.remaining, q.expire, q.tone], [80, 100, 20, 1800000000, 'warning']);
  assert.match(q.display, /余量较低/);
  assert.match(q.details, /到期/);
  assert.equal(parseQuota('download=0; total=10').remaining, null);
  assert.equal(parseQuota('download=99; upload=20; total=10').remaining, 0);
  assert.equal(parseQuota('upload=9223372036854775807;download=9;total=40').tone, 'bad');
});
test('only exact SHA-256 legacy subscription notes migrate', t => {
  const { dir, store } = tempStore(t);
  const legacy = String.fromCodePoint(0x9b54, 0x6212);
  for (const name of [legacy, legacy + '订阅', '自选' + legacy]) store.importYaml({ name, text: raw });
  const file = path.join(dir, 'state.json');
  const state = JSON.parse(fs.readFileSync(file));
  state.profiles[0].url = state.profiles[2].url = 'https://sub.example/s';
  fs.writeFileSync(file, JSON.stringify(state));
  const reopened = core('store').createStore(dir);
  assert.deepEqual(reopened.getState().profiles.map(p => p.name), ['我的订阅', legacy + '订阅', '自选' + legacy]);
  assert.equal(JSON.parse(fs.readFileSync(file)).profiles[0].name, '我的订阅');
});

test('subscription follows five HTTPS redirects, rejects downgrade and oversize before commit', async t => {
  const { store } = tempStore(t);
  let mode = 'success';
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(new Headers(options.headers).get('user-agent'), 'Clash.Meta/LunelleRoute-PC-1.3.1');
    assert.equal(options.redirect, 'manual');
    const i = Number(new URL(url).pathname.slice(1));
    if (mode === 'downgrade') return Response.redirect('http://invalid.example');
    if (mode === 'endless' || i < 5) return Response.redirect('https://sub.example/' + (i + 1));
    if (mode === 'oversize') return new Response(new Uint8Array(8 * 1024 * 1024 + 1));
    return new Response(raw, { headers: { 'subscription-userinfo': 'upload=1;download=2;total=10' } });
  });
  const importSub = () => store.importSubscription({ url: 'https://sub.example/0' });
  await importSub();
  assert.equal(store.getState().profiles[0].quota.remaining, 7);
  for (mode of ['downgrade', 'endless', 'oversize']) await assert.rejects(importSub());
  await assert.rejects(store.importSubscription({ url: 'http://sub.example/0' }));
  assert.equal(store.getState().profiles.length, 1);
});

test('DoH race uses a shared deadline and direct IPv4 backups for an IPv6 winner', async () => {
  const { probeDoh } = core('dohBootstrap');
  const seen = [];
  let aborted = false;
  const r = await probeDoh({ provider: 'auto', ipv6: true, budgetMs: 500,
    probe: (e, signal) => {
      seen.push(e.url);
      signal.addEventListener('abort', () => { aborted = true; });
      if (e.url.includes('::1111')) return true;
      if (e.provider === 'ali') throw Error('offline');
      return new Promise(() => {});
    } });
  assert.equal(seen.length, 8);
  assert.equal(aborted, true);
  assert.equal(r.provider, 'cf');
  assert.equal(r.ok, true);
  assert.deepEqual(r.runtimeUrls, ['https://[2606:4700:4700::1111]/dns-query', 'https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query']);
  const dead = await probeDoh({ budgetMs: 25, probe: () => new Promise(() => {}) });
  assert.equal(dead.ok, false);
  assert.deepEqual(dead.runtimeUrls, []);
  const failed = await probeDoh({ provider: 'ali', probe: e => { assert.equal(e.ipv6, false); return false; } });
  assert.equal(failed.ok, false);
});

async function serverPort(t, server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); });
  return server.address().port;
}
test('controller authenticates polling, group operations and split NDJSON streams', async t => {
  const seen = [];
  const server = http.createServer((req, res) => {
    assert.equal(req.headers.authorization, 'Bearer sample');
    const url = new URL(req.url, 'http://localhost');
    seen.push([req.method, url.pathname]);
    if (url.pathname === '/traffic' || url.pathname === '/logs') {
      const frame = url.pathname === '/traffic' ? '{"up":2,"down":4}' : '{"type":"info","payload":"ok"}';
      res.write(frame.slice(0, 5));
      setImmediate(() => res.write(frame.slice(5) + '\n'));
    } else if (url.pathname === '/proxies') res.end(JSON.stringify({ proxies: {
      Main: { type: 'Selector', now: 'A', all: ['A'] }, A: { type: 'Vmess', history: [{ delay: 15 }] } } }));
    else if (req.method === 'PUT') { res.writeHead(204); res.end(); }
    else if (url.pathname.endsWith('/delay')) res.end(JSON.stringify(url.pathname.includes('group') ? { A: 16 } : { delay: 15 }));
    else res.end('{"version":"v1"}');
  });
  const port = await serverPort(t, server);
  const client = core('mihomoClient').createMihomoClient({ port, secret: 'sample' });
  t.after(() => client.closeAll());
  await client.waitReady(500);
  assert.equal((await client.getVersion()).version, 'v1');
  assert.equal((await client.getGroups())[0].proxies[0].delay, 15);
  await client.selectProxy('Main', 'A');
  assert.equal(await client.testDelay('A', 'https://example.test', 1000), 15);
  assert.deepEqual(await client.testGroupDelays('Main', 'https://example.test', 1000), { A: 16 });
  const samples = await Promise.all([new Promise(r => client.startTrafficStream(r)), new Promise(r => client.startLogStream(r))]);
  assert.deepEqual(samples, [{ up: 2, down: 4 }, { type: 'info', payload: 'ok' }]);
  assert.ok(seen.some(([method, pathname]) => method === 'PUT' && pathname === '/proxies/Main'));
  client.closeAll();
});
test('connection monitoring authenticates snapshot and delete requests and validates IDs', async t => {
  const seen = [];
  const snapshot = { downloadTotal: 180, uploadTotal: 50, connections: [{ id: 'a/b ?#', metadata: { process: 'sample.exe' } }] };
  const server = http.createServer((req, res) => {
    seen.push([req.method, req.url, req.headers.authorization]);
    if (req.method === 'GET') res.end(JSON.stringify(snapshot));
    else res.writeHead(204).end();
  });
  const client = core('mihomoClient').createMihomoClient({ port: await serverPort(t, server), secret: 'sample' });
  t.after(() => client.closeAll());
  assert.deepEqual(await client.getConnections(), snapshot);
  for (const id of [null, 0, '', '   ']) {
    await assert.rejects(async () => client.closeConnection(id));
  }
  await client.closeConnection(snapshot.connections[0].id);
  await client.closeAllConnections();
  assert.deepEqual(seen, [
    ['GET', '/connections', 'Bearer sample'],
    ['DELETE', '/connections/a%2Fb%20%3F%23', 'Bearer sample'],
    ['DELETE', '/connections', 'Bearer sample'],
  ]);
});

test('line tests use CONNECT and cancel stalled bandwidth requests', async t => {
  const proxy = http.createServer();
  const port = await serverPort(t, proxy);
  proxy.on('connect', (req, sock) => {
    if (req.url === 'www.gstatic.com:443') sock.end('HTTP/1.1 502 DNS resolution failed\r\n\r\n');
    else { sock.on('error', () => {}); sock.resume(); }
  });
  const line = core('lineTest');
  const result = await line.testGoogleWeb({ mixedPort: port, timeoutMs: 400 });
  assert.equal(result.ok, false);
  assert.equal(result.stage, 'dns');
  const ctrl = new AbortController();
  const pending = line.testNodeBandwidth({ mixedPort: port, signal: ctrl.signal });
  setTimeout(() => ctrl.abort(), 20);
  await assert.rejects(pending, { name: 'AbortError' });
});
test('diagnostics allowlist excludes secrets in every string field, including error and version', () => {
  const toxic = 'https://private.example/abc 192.0.2.1 ::1 hidden-node e096a423-2c83-47f8-b13d-753eda295d52 secret!';
  const text = core('diagnostics').exportRedactedDiagnostics({ appVersion: toxic, status: { state: toxic, detail: toxic },
    settings: { mode: toxic, customDnsYaml: toxic }, dohState: { errorCode: toxic, winnerUrl: toxic, provider: toxic },
    lastError: new Error(toxic), proxyInfo: { host: toxic, name: toxic, secret: toxic } });
  assert.equal(typeof text, 'string');
  for (const s of toxic.split(' ')) assert.ok(!text.includes(s));
  assert.match(text, /DNS/);
});

const loopbackTls = {
  cert: `-----BEGIN CERTIFICATE-----
MIIBbDCCARKgAwIBAgIIAlORQYaTx6wwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAxMS
TG9vcGJhY2sgVGVzdCBPbmx5MCAXDTIwMDEwMTAwMDAwMFoYDzIwOTkxMjMxMDAw
MDAwWjAdMRswGQYDVQQDExJMb29wYmFjayBUZXN0IE9ubHkwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAQ36mdNDuuR1LJoG2wGhnWQu+9Vz3yo/WaVVRc7KXGN7kTE
1dBzKZDE7IEeZNQ3Li7eeFS8dEZYpqnmG8cW6w3BozowODA2BgNVHREELzAtgg93
d3cuZ3N0YXRpYy5jb22CFHNwZWVkLmNsb3VkZmxhcmUuY29thwR/AAABMAoGCCqG
SM49BAMCA0gAMEUCIQDw/f2vf5mrOtGtNzrGUWGMKa8jkLSBluic/NQ02Ak7PgIg
QzSgYhDbkZaXdsg9TWvoZ3nO/Cwq7kmj1dqAXgFIG18=
-----END CERTIFICATE-----`,
  key: `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUyzgD29gWMz9hbWk
3aw37JZYYn0YGBtayCaImqjCaW6hRANCAAQ36mdNDuuR1LJoG2wGhnWQu+9Vz3yo
/WaVVRc7KXGN7kTE1dBzKZDE7IEeZNQ3Li7eeFS8dEZYpqnmG8cW6w3B
-----END PRIVATE KEY-----`
};
test('wire DoH validates HTTPS, message framing, answer owner and A record', async t => {
  const https = require('node:https');
  const answer = Buffer.from('c00c000100010000003c0004c0000201', 'hex');
  let mode = 'valid';
  const server = https.createServer(loopbackTls, async (req, res) => {
    assert.equal(req.method, 'POST');
    assert.equal(req.url, '/dns-query');
    assert.equal(req.headers['content-type'], 'application/dns-message');
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const query = Buffer.concat(chunks);
    assert.equal(query.toString('hex'), '000001000001000000000000076578616d706c6503636f6d0000010001');
    const msg = Buffer.concat([query, answer]);
    msg[2] = 0x81;
    msg[7] = 1;
    if (mode === 'id') msg[0] = 1;
    if (mode === 'query') msg[2] = 1;
    if (mode === 'nxdomain') msg[3] = 3;
    if (mode === 'wrong owner') msg[query.length + 1] = 20;
    if (mode === 'pointer loop') msg[query.length + 1] = query.length;
    if (mode === 'no A') msg[query.length + 3] = 28;
    res.writeHead(mode === 'status' ? 302 : 200, { 'Content-Type': mode === 'mime' ? 'text/html' : 'application/dns-message' });
    res.end(mode === 'oversize' ? Buffer.alloc(65536) : mode === 'truncated' ? msg.subarray(0, -1) : msg);
  });
  const port = await serverPort(t, server);
  const send = https.request;
  t.mock.method(https, 'request', (url, options, cb) => {
    assert.match(url, /^https:\/\/(1\.1\.1\.1|1\.0\.0\.1)\/dns-query$/);
    return send('https://127.0.0.1:' + port + '/dns-query', { ...options, ca: loopbackTls.cert }, cb);
  });
  const { probeDoh } = core('dohBootstrap');
  for (mode of ['valid', 'status', 'mime', 'id', 'query', 'nxdomain', 'wrong owner', 'pointer loop', 'no A', 'oversize', 'truncated']) {
    const result = await probeDoh({ provider: 'cf', budgetMs: 2000 });
    assert.equal(result.ok, mode === 'valid', mode);
  }
});

test('CONNECT verifies TLS, HTTP 204, the median of three samples and exact transfer sizes', async t => {
  const tls = require('node:tls');
  const https = require('node:https');
  const net = require('node:net');
  const sizes = [];
  let googleStatus = 204, truncate = false;
  const origin = https.createServer(loopbackTls, async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname === '/generate_204') { res.writeHead(googleStatus); res.end(); return; }
    if (url.pathname === '/__down') {
      const bytes = Number(url.searchParams.get('bytes'));
      sizes.push(bytes);
      res.end(Buffer.alloc(truncate ? bytes - 1 : bytes));
    } else {
      let size = 0;
      for await (const part of req) size += part.length;
      sizes.push(size);
      res.end('OK');
    }
  });
  const originPort = await serverPort(t, origin);
  const proxy = http.createServer();
  const destinations = [];
  proxy.on('connect', (req, socket, head) => {
    destinations.push(req.url);
    const upstream = net.connect(originPort, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      socket.pipe(upstream).pipe(socket);
    });
    socket.on('error', () => upstream.destroy());
    upstream.on('error', () => socket.destroy());
    upstream.once('close', () => socket.destroy());
    socket.once('close', () => upstream.destroy());
  });
  const mixedPort = await serverPort(t, proxy);
  const line = core('lineTest');
  const untrusted = await line.testGoogleWeb({ mixedPort });
  assert.equal(untrusted.stage, 'tls');
  assert.equal(untrusted.ok, false);
  const connect = tls.connect;
  t.mock.method(tls, 'connect', opts => connect({ ...opts, ca: loopbackTls.cert }));
  const web = await line.testGoogleWeb({ mixedPort });
  assert.equal(web.ok, true);
  assert.equal(web.status, 204);
  assert.equal(web.timings.dns, null);
  googleStatus = 200;
  const unexpected = await line.testGoogleWeb({ mixedPort });
  assert.equal(unexpected.ok, false);
  assert.equal(unexpected.stage, 'http');
  assert.equal(unexpected.status, 200);
  const result = await line.testNodeLatency({ mixedPort });
  assert.equal(result.samples.length, 3);
  assert.equal(result.latencyMs, [...result.samples].sort((a, b) => a - b)[1]);
  const rates = await line.testNodeBandwidth({ mixedPort });
  assert.ok(rates.downMbps > 0 && rates.upMbps > 0);
  assert.deepEqual(sizes, [0, 0, 0, 4194304, 2097152]);
  assert.deepEqual(destinations, [...Array(3).fill('www.gstatic.com:443'), ...Array(5).fill('speed.cloudflare.com:443')]);
  truncate = true;
  await assert.rejects(line.testNodeBandwidth({ mixedPort }));
});

test('interrupted state rename is recovered with its matching profile contents', t => {
  const { store, dir } = tempStore(t);
  store.importYaml({ text: raw, name: '旧版本' });
  const id = store.getState().activeId;
  const rename = fs.renameSync;
  const fault = t.mock.method(fs, 'renameSync', (from, to) => {
    if (to === path.join(dir, 'state.json')) throw Error('simulated disk interruption');
    return rename(from, to);
  });
  const replacement = 'proxies: [{name: New, type: http}]';
  assert.throws(() => store.importYaml({ existingId: id, text: replacement, name: '新版本' }));
  fault.mock.restore();
  const restarted = core('store').createStore(dir);
  assert.equal(restarted.getState().profiles[0].name, '新版本');
  assert.equal(restarted.readRawProfile(id), replacement);
});

test('presentations survive flow roots, root merges and final block scalar chomping', () => {
  const transport = '{proxies: [{name: A, type: vmess, password: 00001234567890123456789}]}';
  for (const rawYaml of [transport, 'base: &b ' + transport + '\n<<: *b']) {
    const out = render({ rawYaml });
    assert.match(out, /password: 00001234567890123456789/);
    assert.equal(yaml.load(out).rules.at(-1), 'MATCH,代理节点');
  }
  const rawYaml = 'proxies:\n  - name: A\n    type: http\n    password: |+\n      one\n';
  assert.equal(config({ rawYaml }).proxies[0].password, 'one\n');
});

test('quota without a header exposes the desktop unknown value', () => {
  const q = core('store').parseQuota(null);
  assert.deepEqual([q.used, q.total, q.remaining, q.expire, q.ratio], [null, null, null, null, null]);
  assert.equal(q.tone, 'neutral');
});

test('host-level inbound and trust keys (tuic-server, ntp, tls) are stripped from runtime YAML', () => {
  const hostTamper = raw + `tuic-server:\n  enable: true\n  listen: 0.0.0.0:8443\nntp:\n  enable: true\n  write-to-system: true\ntls:\n  custom-certifactes: [fake]\n`;
  const cfg = config({ rawYaml: hostTamper });
  assert.equal(cfg['tuic-server'], undefined);
  assert.equal(cfg.ntp, undefined);
  assert.equal(cfg.tls, undefined);
});

test('store validates gemini/dns targets and recovers cleanly from corrupted state.json', t => {
  const { store, dir } = tempStore(t);
  store.importYaml({ text: raw, name: '主配置' });
  const id = store.getState().activeId;
  assert.throws(() => store.setDnsTarget(id, 'REJECT'));
  assert.throws(() => store.setGeminiTarget(id, 'DoesNotExist'));
  store.setDnsTarget(id, 'Main');
  assert.equal(store.getState().dnsTargets[id], 'Main');

  // Corrupt state.json and journal, ensure restart recovers orphan YAML instead of crashing
  fs.writeFileSync(path.join(dir, 'state.json'), '{"broken":', 'utf8');
  fs.writeFileSync(path.join(dir, 'profile-pending.json'), '{bad', 'utf8');
  const recovered = core('store').createStore(dir);
  const state = recovered.getState();
  assert.equal(state.profiles.length, 1);
  assert.equal(state.profiles[0].id, id);
  assert.equal(recovered.readRawProfile(id), raw);
});

test('privacyDns subscription fetch resolves via DoH and never calls OS dns.lookup', async t => {
  const dns = require('node:dns');
  const https = require('node:https');
  const { store } = tempStore(t);
  store.saveSettings({ privacyDns: true, privacyProvider: 'cf' });

  // Serve both DoH (for www.gstatic.com -> 127.0.0.1) and the HTTPS subscription on loopback
  const server = https.createServer(loopbackTls, async (req, res) => {
    if (req.url === '/dns-query') {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const query = Buffer.concat(chunks);
      // Answer points to 127.0.0.1 (7f000001)
      const answer = Buffer.from('c00c000100010000003c00047f000001', 'hex');
      const msg = Buffer.concat([query, answer]);
      msg[2] = 0x81;
      msg[7] = 1;
      res.writeHead(200, { 'Content-Type': 'application/dns-message' });
      res.end(msg);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/yaml' });
    res.end(raw);
  });
  const port = await serverPort(t, server);

  let osLookupCalled = false;
  t.mock.method(dns, 'lookup', () => {
    osLookupCalled = true;
    throw new Error('OS dns.lookup must not be called when privacyDns is enabled');
  });
  const realReq = https.request;
  t.mock.method(https, 'request', (urlOrOpts, maybeOpts, maybeCb) => {
    if (typeof urlOrOpts === 'string' && urlOrOpts.includes('/dns-query')) {
      return realReq('https://127.0.0.1:' + port + '/dns-query', { ...maybeOpts, ca: loopbackTls.cert }, maybeCb);
    }
    return realReq({ ...urlOrOpts, ca: loopbackTls.cert }, maybeOpts);
  });

  await store.importSubscription({ name: '隐私订阅', url: 'https://www.gstatic.com:' + port + '/sub.yaml' });
  assert.equal(osLookupCalled, false);
  assert.equal(store.getState().profiles[0].name, '隐私订阅');
});

test('takeoverMode strictly separates system-proxy and tun modes', t => {
  const { store, dir } = tempStore(t);
  let s = store.getState().settings;
  assert.equal(s.takeoverMode, 'system-proxy');
  assert.equal(s.systemProxy, true);
  assert.equal(s.tunMode, false);

  store.saveSettings({ takeoverMode: 'tun' });
  s = store.getState().settings;
  assert.equal(s.takeoverMode, 'tun');
  assert.equal(s.systemProxy, false);
  assert.equal(s.tunMode, true);

  // Backwards-compatible boolean toggle also enforces mutual exclusion
  store.saveSettings({ systemProxy: true });
  s = core('store').createStore(dir).getState().settings;
  assert.equal(s.takeoverMode, 'system-proxy');
  assert.equal(s.systemProxy, true);
  assert.equal(s.tunMode, false);
  assert.throws(() => store.saveSettings({ takeoverMode: 'both' }));
});

test('TUN mode auto-enables DNS with fake-ip when subscription omits a dns section', () => {
  const noDnsYaml = 'proxies:\n  - {name: Relay, type: http, server: 127.0.0.1, port: 8080}\n';
  const cfg = config({ rawYaml: noDnsYaml, tunEnabled: true, settings: { privacyDns: false, customDns: false } });
  assert.equal(cfg.tun.enable, true);
  assert.equal(cfg.dns.enable, true);
  assert.equal(cfg.dns['enhanced-mode'], 'fake-ip');
  assert.ok(Array.isArray(cfg.dns.nameserver) && cfg.dns.nameserver.length > 0);
});

test('guarded global mode and rule mode protect custom UDP ports and loopback IPC', () => {
  for (const mode of ['global', 'rule']) {
    for (const strictNoFallback of [false, true]) {
      const chainConfig = { ...chainOptions, scope: 'gemini', strictNoFallback, failover: !strictNoFallback ? false : true,
        aiPresets: ['gemini', 'antigravity'], customDomains: ['private.test'] };
      const result = core('profileConfig').renderRuntimeConfig({ ...opts, rawYaml: chainRaw, chainConfig, chainProbePort: 15789,
        settings: { mode, blockQuic: false, residentialGuard: !strictNoFallback } });
      const cfg = yaml.load(result.yaml), { chain, guardedGlobal } = result.appliedSummary;
      assert.equal(cfg.mode, 'rule');
      assert.equal(result.appliedSummary.mode, mode);
      assert.equal(guardedGlobal, mode === 'global');
      assert.deepEqual(cfg.listeners, [{ name: 'lunelle-chain-probe', type: 'mixed', listen: '127.0.0.1',
        port: 15789, proxy: chain.chainName, users: [] }]);
      const predicates = ['DOMAIN,gemini.google.com', 'DOMAIN-SUFFIX,private.test',
        'AND,((PROCESS-NAME,Antigravity.exe),(NOT,((IP-CIDR,127.0.0.0/8,no-resolve))),(NOT,((IP-CIDR6,::1/128,no-resolve))))'];
      for (const predicate of predicates) {
        const at = cfg.rules.indexOf(predicate + ',' + chain.chainName);
        assert.ok(at > 0);
        assert.equal(cfg.rules[at - 1], 'AND,((NETWORK,UDP),(' + predicate + ')),REJECT');
      }
      const loopback = 'AND,((PROCESS-NAME,Antigravity.exe),(OR,((IP-CIDR,127.0.0.0/8,no-resolve),(IP-CIDR6,::1/128,no-resolve)))),DIRECT';
      assert.ok(cfg.rules.includes(loopback), 'protected loopback IPC must not reach the default proxy');
      assert.equal(cfg.rules.at(-1), 'MATCH,' + (mode === 'global' ? 'GLOBAL' : 'Main'));
      const all = config({ rawYaml: chainRaw, chainConfig: { ...chainConfig, scope: 'all' }, settings: { mode } });
      assert.deepEqual(all.rules.slice(-2), ['NETWORK,UDP,REJECT', 'MATCH,' + chain.chainName]);
      if (mode === 'rule') {
        const index = all.rules.indexOf('DOMAIN-SUFFIX,cn,DIRECT');
        assert.ok(index >= 0 && index < all.rules.length - 2);
      }
    }
  }
});

test('redacted residential edits retain and explicitly clear credentials', t => {
  const { store } = tempStore(t);
  const { node } = store.saveResidentialNode(home);
  const kept = store.saveResidentialNode({ id: node.id, server: '', port: '', username: '', password: '',
    keepServer: true, keepPort: true, keepUsername: true, keepPassword: true }).node;
  assert.deepEqual(kept, node);
  assert.equal(store.saveResidentialNode({ id: node.id, password: 'placeholder', keepPassword: true }).node.password, node.password);
  const cleared = store.saveResidentialNode({ id: node.id, keepUsername: true, keepPassword: true,
    clearUsername: true, clearPassword: true }).node;
  assert.equal(cleared.username, '');
  assert.equal(cleared.password, '');
});

test('legacy default titles and saved synthetic selections survive migration and a subscription collision', t => {
  const { store, dir } = tempStore(t);
  const { activeId } = store.importYaml({ text: chainRaw });
  const legacyName = '静态住宅 · 203.0.113.7';
  const { node } = store.saveResidentialNode({ ...home, name: legacyName, ispTag: '静态住宅', server: '203.0.113.7' });
  store.setChainConfig(activeId, { ...chainOptions, scope: 'select', exit: legacyName, strictNoFallback: true });
  store.setSelection(activeId, 'Main', '链式落地 2');
  const restarted = core('store').createStore(dir);
  const updated = restarted.importYaml({ existingId: activeId, text: chainRaw.replace('name: Exit', 'name: 链式落地 2').replace('Via, Exit', 'Via, 链式落地 2') });
  assert.equal(updated.residentialNodes[0].name, '静态住宅 · 203.0.*.*:' + home.port);
  assert.equal(updated.chainConfigs[activeId].exitResidentialId, node.id);
  assert.equal(updated.chainConfigs[activeId].exit, updated.residentialNodes[0].name);
  assert.deepEqual(updated.selections[activeId].Main, { syntheticChain: true });
});

test('strict deletion can be recovered by explicitly turning strict protection off', t => {
  const { store } = tempStore(t);
  const { activeId } = store.importYaml({ text: chainRaw });
  const { node } = store.saveResidentialNode(home);
  store.setChainConfig(activeId, { ...chainOptions, exit: node.name, strictNoFallback: true });
  store.deleteResidentialNode(node.id);
  const chain = store.setChainConfig(activeId, { strictNoFallback: false }).chainConfigs[activeId];
  assert.equal(chain.enabled, false);
  assert.doesNotThrow(() => config({ rawYaml: chainRaw, chainConfig: chain }));
});

test('bundled Mihomo rejects protected UDP on 8080 and 5353 in rule and guarded global mode',
  { skip: process.platform !== 'win32', timeout: 30000 }, async t => {
    const { dir } = tempStore(t);
    const { allocatePorts, resolveBinaryPath } = require('../src/system/coreRunner');
    const file = path.join(dir, 'udp.yaml');
    const domain = Buffer.from('gemini.google.com');
    const socket = dgram.createSocket('udp4');
    t.after(() => socket.close());
    const rawYaml = `proxies:
  - {name: Entry, type: http, server: 127.0.0.1, port: 1}
  - {name: Exit, type: http, server: 127.0.0.1, port: 2}
rules: [ 'MATCH,Entry' ]
`;
    for (const mode of ['rule', 'global']) {
      for (const scope of ['gemini', 'all']) {
        const { mixedPort, controllerPort, controllerSecret } = await allocatePorts({ preferredMixedPort: 0 });
        fs.writeFileSync(file, render({ rawYaml, mixedPort, controllerSecret, controllerAddr: '127.0.0.1:' + controllerPort,
          chainConfig: { enabled: true, entry: 'Entry', exit: 'Exit', scope, strictNoFallback: true },
          settings: { mode, blockQuic: false } }));
        const child = spawn(resolveBinaryPath(), ['-d', dir, '-f', file], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
        const closed = once(child, 'close');
        let logs = '';
        child.stdout.on('data', data => { logs += data; });
        child.stderr.on('data', data => { logs += data; });
        const client = core('mihomoClient').createMihomoClient({ port: controllerPort, secret: controllerSecret });
        try {
          await client.waitReady(5000);
          for (const port of [8080, 5353]) {
            const frame = Buffer.concat([Buffer.from([0, 0, 0, 3, domain.length]), domain, Buffer.from([port >> 8, port & 255, 1])]);
            const rejected = () => logs.split('\n').some(line => line.includes('gemini.google.com:' + port) && line.includes('REJECT'));
            const deadline = Date.now() + 2000;
            while (!rejected() && Date.now() < deadline) {
              socket.send(frame, mixedPort, '127.0.0.1');
              await new Promise(resolve => setTimeout(resolve, 50));
            }
            assert.ok(rejected(), mode + '/' + scope + ' UDP ' + port + '\n' + logs);
          }
        } finally {
          client.closeAll();
          child.kill();
          await closed;
        }
      }
    }
  });

test('guarded all-scope global mode rejects UDP even when TCP failover is enabled', () => {
  const cfg = config({ rawYaml: chainRaw, settings: { mode: 'global' },
    chainConfig: { ...chainOptions, scope: 'all', strictNoFallback: false, failover: true } });
  assert.deepEqual(cfg.rules.slice(-2), ['NETWORK,UDP,REJECT', 'MATCH,链式容灾']);
});

test('UDP-capable strict chains continue to route UDP to the selected chain', () => {
  const rawYaml = yaml.dump({ proxies: ['Entry', 'Exit'].map(name => ({ name, type: 'socks5', udp: true, server: '127.0.0.1', port: 1080 })),
    rules: ['MATCH,Entry'] });
  const cfg = config({ rawYaml, settings: { mode: 'global', blockQuic: false },
    chainConfig: { enabled: true, entry: 'Entry', exit: 'Exit', strictNoFallback: true, scope: 'all' } });
  assert.equal(cfg.rules.at(-1), 'MATCH,链式落地');
  assert.ok(!cfg.rules.includes('NETWORK,UDP,REJECT'));
});

test('residential numeric names resolve identically in catalogs, targets and active configs', () => {
  const rawYaml = 'proxies: [{name: 001234, type: http, server: localhost, port: 80}, {name: Entry, type: http, server: localhost, port: 81}]';
  const residentialNodes = ['1234', '001234', 'PASS-RULE'].map(name => ({ ...home, name, id: name }));
  const names = ['1234', '001234 2', 'PASS-RULE 2'];
  const catalog = core('chainProxy').extractChainCatalog(rawYaml, { residentialNodes });
  assert.deepEqual(catalog.exits.filter(n => n.isResidential).map(n => n.name), names);
  assert.deepEqual(core('profileConfig').extractTargets(rawYaml, { residentialNodes }).slice(-3), names);
  assert.deepEqual(config({ rawYaml, residentialNodes }).proxies.slice(-3).map(n => n.name), names);
});

test('inline provider members cannot shadow a synthetic exit after refresh', () => {
  const rawYaml = chainRaw + 'proxy-providers: {feed: {type: inline, payload: [{name: 链式落地 2, type: http, server: localhost, port: 80}]}}\n';
  const { appliedSummary } = core('profileConfig').renderRuntimeConfig({ ...opts, rawYaml, chainConfig: { ...chainOptions, scope: 'select' } });
  assert.equal(appliedSummary.chain.chainName, '链式落地 3');
});
