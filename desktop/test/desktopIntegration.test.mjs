import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import desktopIntegration from '../src/system/desktopIntegration.js';

const { setAutoLaunch, createResumeMonitor } = desktopIntegration;

function setPortablePath(t, path) {
  const saved = process.env.PORTABLE_EXECUTABLE_FILE;
  t.after(() => {
    if (saved === undefined) delete process.env.PORTABLE_EXECUTABLE_FILE;
    else process.env.PORTABLE_EXECUTABLE_FILE = saved;
  });
  if (path === undefined) delete process.env.PORTABLE_EXECUTABLE_FILE;
  else process.env.PORTABLE_EXECUTABLE_FILE = path;
}

test('auto-launch uses the portable launcher with minimized arguments when enabling and disabling', (t) => {
  const portable = 'C:\\Apps\\Lunelle Route Portable.exe';
  setPortablePath(t, portable);
  const app = { setLoginItemSettings: t.mock.fn() };
  for (const enabled of [true, false]) {
    assert.deepEqual(setAutoLaunch({ enabled, app, execPath: 'C:\\Temp\\Lunelle Route.exe' }),
      { ok: true, enabled });
  }
  assert.deepEqual(app.setLoginItemSettings.mock.calls.map(({ arguments: [settings] }) => settings), [
    { openAtLogin: true, path: portable, args: ['--minimized'] },
    { openAtLogin: false, path: portable, args: ['--minimized'] },
  ]);
});

test('auto-launch uses the supplied executable and development app path', (t) => {
  setPortablePath(t);
  const app = { isPackaged: false, setLoginItemSettings: t.mock.fn() };
  const execPath = 'C:\\electron\\electron.exe';
  const appPath = 'C:\\Projects\\Lunelle Route';
  assert.deepEqual(setAutoLaunch({ enabled: true, app, execPath, appPath }), { ok: true, enabled: true });
  assert.deepEqual(app.setLoginItemSettings.mock.calls[0].arguments[0], {
    openAtLogin: true, path: execPath, args: [appPath, '--minimized'],
  });
});

test('auto-launch reports unavailable or failing login item settings without throwing', () => {
  const app = { setLoginItemSettings() { throw new Error('access denied'); } };
  assert.deepEqual(setAutoLaunch({ enabled: true, app }), { ok: false, enabled: false });
  assert.deepEqual(setAutoLaunch(null), { ok: false, enabled: false });
});

function monitor(t, options = {}) {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  const powerMonitor = new EventEmitter();
  const checkHealth = t.mock.fn(options.checkHealth ?? (() => true));
  const onReconnect = t.mock.fn(options.onReconnect ?? (() => {}));
  const handle = createResumeMonitor({ powerMonitor, isRunning: () => true, ...options,
    checkHealth, onReconnect });
  t.after(() => handle.dispose());
  const tick = async (ms) => {
    t.mock.timers.tick(ms);
    await Promise.resolve();
    await Promise.resolve();
  };
  return { powerMonitor, checkHealth, onReconnect, handle, tick };
}

test('resume waits for the network and a healthy probe leaves the tunnel running', async (t) => {
  const { powerMonitor, checkHealth, onReconnect, tick } = monitor(t);
  powerMonitor.emit('resume');
  await tick(1499);
  assert.equal(checkHealth.mock.callCount(), 0);
  await tick(1);
  assert.equal(checkHealth.mock.callCount(), 1);
  assert.equal(onReconnect.mock.callCount(), 0);
});

test('unlock reconnects after a rejected health probe', async (t) => {
  const { powerMonitor, onReconnect, tick } = monitor(t, {
    async checkHealth() { throw new Error('controller unreachable'); },
  });
  powerMonitor.emit('unlock-screen');
  await tick(1500);
  assert.equal(onReconnect.mock.callCount(), 1);
});

test('resume and unlock share a probe and reconnect only after the cooldown expires', async (t) => {
  const { powerMonitor, checkHealth, onReconnect, tick } = monitor(t, { checkHealth: () => false });
  powerMonitor.emit('resume');
  powerMonitor.emit('unlock-screen');
  await tick(1500);
  assert.equal(checkHealth.mock.callCount(), 1);
  assert.equal(onReconnect.mock.callCount(), 1);
  powerMonitor.emit('unlock-screen');
  await tick(1500);
  assert.equal(onReconnect.mock.callCount(), 1);
  await tick(5000);
  powerMonitor.emit('resume');
  await tick(1500);
  assert.equal(onReconnect.mock.callCount(), 2);
});

test('stopped tunnels are never probed or restarted after an in-flight check', async (t) => {
  let running = false;
  let finish;
  const { powerMonitor, checkHealth, onReconnect, tick } = monitor(t, {
    isRunning: () => running, checkHealth: () => new Promise(resolve => { finish = resolve; }),
  });
  powerMonitor.emit('resume');
  await tick(1500);
  assert.equal(checkHealth.mock.callCount(), 0);
  running = true;
  powerMonitor.emit('resume');
  await tick(1500);
  running = false;
  finish(false);
  await tick(0);
  assert.equal(onReconnect.mock.callCount(), 0);
});

test('dispose removes both listeners and cancels pending work', async (t) => {
  const { powerMonitor, checkHealth, handle, tick } = monitor(t);
  powerMonitor.emit('resume');
  handle.dispose();
  handle.dispose();
  assert.equal(powerMonitor.listenerCount('resume'), 0);
  assert.equal(powerMonitor.listenerCount('unlock-screen'), 0);
  await tick(1500);
  assert.equal(checkHealth.mock.callCount(), 0);
});

test('disposing during a health check prevents reconnection', async (t) => {
  let finish;
  const { powerMonitor, onReconnect, handle, tick } = monitor(t, {
    checkHealth: () => new Promise(resolve => { finish = resolve; }),
  });
  powerMonitor.emit('resume');
  await tick(1500);
  handle.dispose();
  finish(false);
  await tick(0);
  assert.equal(onReconnect.mock.callCount(), 0);
});
