import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import { createServer } from 'node:net';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';

const require = createRequire(import.meta.url);

async function backupFile(t) {
  const dir = await mkdtemp(join(tmpdir(), 'lunelle-proxy-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return join(dir, 'proxy-backup.json');
}

test('system proxy saves the original typed registry values before applying and recovers them once', async (t) => {
  const { applySystemProxy, recoverStaleProxy, buildBypassList } = require('../src/system/winProxy');
  const backupPath = await backupFile(t);
  const original = {
    ProxyEnable: { kind: 'DWord', value: 0 },
    ProxyServer: { kind: 'ExpandString', value: '%PROXY_HOST%:80' },
    ProxyOverride: null,
  };
  let registry = original;
  let reads = 0;
  const run = async (operation, values) => {
    if (operation === 'read') {
      reads++;
      return registry;
    }
    const snapshot = JSON.parse(await readFile(backupPath, 'utf8'));
    assert.deepEqual(snapshot.values, original);
    registry = values;
  };

  await applySystemProxy({ port: 7890, backupPath, run });
  await applySystemProxy({ port: 7891, backupPath, run });
  assert.equal(reads, 1);
  assert.deepEqual(registry, {
    ProxyEnable: { kind: 'DWord', value: 1 },
    ProxyServer: { kind: 'String', value: '127.0.0.1:7891' },
    ProxyOverride: { kind: 'String', value: buildBypassList() },
  });
  assert.match(registry.ProxyOverride.value, /(?:^|;)<local>(?:;|$)/);
  assert.equal(await recoverStaleProxy({ backupPath, run }), true);
  assert.deepEqual(registry, original);
  assert.equal(await recoverStaleProxy({ backupPath, run }), false);
  assert.throws(() => require('../src/system/winProxy').formatProxyServer(65536), RangeError);
});

test('an interrupted registry write is rolled back with its original missing values', async (t) => {
  const { applySystemProxy } = require('../src/system/winProxy');
  const backupPath = await backupFile(t);
  const original = { ProxyEnable: null, ProxyServer: null, ProxyOverride: null };
  let registry = original;
  const run = async (operation, values) => {
    if (operation === 'read') return registry;
    registry = values;
    if (values.ProxyEnable) throw new Error('registry write interrupted');
  };
  await assert.rejects(applySystemProxy({ port: 7890, backupPath, run }), /interrupted/);
  assert.deepEqual(registry, original);
  await assert.rejects(readFile(backupPath), { code: 'ENOENT' });
});

test('failed proxy recovery preserves the backup for another attempt', async (t) => {
  const { applySystemProxy, restoreSystemProxy } = require('../src/system/winProxy');
  const backupPath = await backupFile(t);
  const original = { ProxyEnable: null, ProxyServer: null, ProxyOverride: null };
  await applySystemProxy({ port: 7890, backupPath, run: async () => original });
  await assert.rejects(restoreSystemProxy({
    backupPath,
    run: async () => { throw new Error('refresh failed'); },
  }), /refresh failed/);
  assert.deepEqual(JSON.parse(await readFile(backupPath, 'utf8')).values, original);
  assert.equal(await restoreSystemProxy({ backupPath, run: async () => {} }), true);
});

test('port allocation avoids occupied loopback sockets and creates a fresh 32-byte secret', async (t) => {
  const { allocatePorts } = require('../src/system/coreRunner');
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const occupied = server.address().port;
  const { mixedPort, controllerPort, controllerSecret } = await allocatePorts({ preferredMixedPort: occupied });
  assert.notEqual(mixedPort, occupied);
  assert.notEqual(controllerPort, occupied);
  assert.notEqual(mixedPort, controllerPort);
  assert.match(controllerSecret, /^[0-9a-f]{64}$/);
  assert.notEqual((await allocatePorts()).controllerSecret, controllerSecret);
});

test('core runner serializes duplicate stops, kills the process tree after timeout and scrubs tail logs', async () => {
  const { createCoreRunner } = require('../src/system/coreRunner');
  const child = Object.assign(new EventEmitter(), {
    pid: 1234,
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    kill() {},
  });
  let forceStops = 0;
  const runner = createCoreRunner({
    spawn(binaryPath, args, options) {
      assert.equal(binaryPath, 'mihomo.exe');
      assert.deepEqual(args, ['-d', 'work', '-f', 'runtime.yaml']);
      assert.equal(options.windowsHide, true);
      queueMicrotask(() => child.emit('spawn'));
      return child;
    },
    async forceStop(pid) {
      assert.equal(pid, 1234);
      forceStops++;
      child.emit('close', 1, null);
    },
    graceMs: 5,
  });
  await runner.start({ configPath: 'runtime.yaml', coreDir: 'work', binaryPath: 'mihomo.exe' });
  child.stderr.write('level=error msg="dial https://private.example/path token=abc123"\n');
  assert.match(runner.getTail()[0], /error/);
  assert.doesNotMatch(runner.getTail().join('\n'), /private|abc123/);
  await Promise.all([runner.stop(), runner.stop()]);
  assert.equal(forceStops, 1);
  assert.equal(runner.running, false);
});

test('release gate rejects escaped legacy names and renderer security regressions', async () => {
  const { checkSource, checkWindowSecurity } = await import('../scripts/verify-pc.mjs');
  assert.throws(() => checkSource('sample.js', 'const name = "\\u9b54\\u6212";'), /legacy/i);
  assert.doesNotThrow(() => checkSource('sample.js', 'const name = "我的订阅";'));
  assert.throws(() => checkWindowSecurity('new BrowserWindow({webPreferences:{contextIsolation:true,nodeIntegration:true,sandbox:true}})'), /nodeIntegration/);
  assert.throws(() => checkWindowSecurity('new BrowserWindow({webPreferences:{contextIsolation:true,nodeIntegration:false,sandbox:false}})'), /sandbox/);
  assert.doesNotThrow(() => checkWindowSecurity('new BrowserWindow({webPreferences:{contextIsolation:true,nodeIntegration:false,sandbox:true}})'));
});

test('system proxy preserves external user modifications on restore and blocks PAC takeover conflict', async (t) => {
  const { applySystemProxy, restoreSystemProxy } = require('../src/system/winProxy');
  const backupPath = await backupFile(t);
  const original = {
    ProxyEnable: { kind: 'DWord', value: 0 },
    ProxyServer: { kind: 'String', value: '10.0.0.1:8080' },
    ProxyOverride: null,
  };
  let registry = { ...original };
  const run = async (op, values) => {
    if (op === 'read') return { ...registry };
    registry = { ...values };
  };
  await applySystemProxy({ port: 7890, backupPath, run });
  // Simulate user changing ProxyServer to another proxy while connected
  registry.ProxyServer = { kind: 'String', value: '192.168.1.9:3128' };
  await restoreSystemProxy({ backupPath, run });
  // Owned fields restored, externally modified ProxyServer preserved!
  assert.deepEqual(registry.ProxyEnable, original.ProxyEnable);
  assert.deepEqual(registry.ProxyOverride, original.ProxyOverride);
  assert.deepEqual(registry.ProxyServer, { kind: 'String', value: '192.168.1.9:3128' });

  // PAC active conflict check
  const pacBackup = await backupFile(t);
  await assert.rejects(
    applySystemProxy({
      port: 7890,
      backupPath: pacBackup,
      run: async () => ({
        ...original,
        AutoConfigURL: { kind: 'String', value: 'http://corp.invalid/proxy.pac' },
      }),
    }),
    /PAC/
  );
});

test('release gate accepts the actual packaged preload binding and requires the bridge API', async () => {
  const { checkPreloadBridge } = await import('../scripts/verify-pc.mjs');
  const main = await readFile(new URL('../electron/main.js', import.meta.url), 'utf8');
  const preload = await readFile(new URL('../electron/preload.js', import.meta.url), 'utf8');
  assert.doesNotThrow(() => checkPreloadBridge(main, preload));
  assert.throws(() => checkPreloadBridge(main, preload.replace('onTraffic:', 'badTraffic:')), /onTraffic/);
});
