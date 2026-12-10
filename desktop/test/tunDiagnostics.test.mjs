import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import diagnostics from '../src/system/tunDiagnostics.js';

const { checkPeDll, findConflictingAdapters, inspectTunEnvironment, inspectTunEnvironmentAsync } = diagnostics;
const bundledDll = fileURLToPath(new URL('../resources/core/wintun.dll', import.meta.url));
const bundledDir = dirname(bundledDll);

function inspect(binaryDir, overrides) {
  return inspectTunEnvironment({ binaryDir, elevated: true, platform: 'win32', ...overrides });
}

test('the bundled WinTun DLL passes all checks on elevated Windows', () => {
  assert.equal(checkPeDll(bundledDll).ok, true);
  const result = inspect(bundledDir);
  assert.equal(result.ready, true);
  assert.equal(result.checks.length, 3);
  assert.ok(result.checks.every((check) => check.ok));
});

test('WinTun diagnostics advise running as administrator when unelevated', () => {
  const result = inspect(bundledDir, { elevated: false });
  assert.equal(result.ready, false);
  assert.match(result.advice, /管理员权限/);
});

test('WinTun diagnostics report an unsupported platform without echoing its value', () => {
  const result = inspect(bundledDir, { platform: 'sensitive-platform-value' });
  assert.equal(result.ready, false);
  assert.match(result.advice, /Windows/);
  assert.ok(!JSON.stringify(result).includes('sensitive-platform-value'));
});

for (const fixture of ['missing', 'too small', 'non-PE', 'invalid PE offset', '32-bit PE', 'wrong optional header']) {
  test(`WinTun diagnostics report ${fixture} without disclosing the DLL path`, async (t) => {
    const binaryDir = await mkdtemp(join(tmpdir(), 'lunelle-tun-test-'));
    t.after(() => rm(binaryDir, { recursive: true, force: true }));
    const dll = join(binaryDir, 'wintun.dll');
    let explanation;
    switch (fixture) {
      case 'missing':
        explanation = /缺少/;
        break;
      case 'too small':
        await writeFile(dll, Buffer.alloc(64 * 1024 - 1));
        explanation = /64 KiB/;
        break;
      case 'non-PE':
        await writeFile(dll, Buffer.alloc(64 * 1024));
        explanation = /PE.*文件/;
        break;
      default: {
        const bytes = await readFile(bundledDll);
        const peOffset = bytes.readUInt32LE(0x3c);
        if (fixture === 'invalid PE offset') {
          bytes.writeUInt32LE(bytes.length - 1, 0x3c);
          explanation = /PE.*头/;
        } else {
          if (fixture === '32-bit PE') bytes.writeUInt16LE(0x014c, peOffset + 4);
          bytes.writeUInt16LE(0x010b, peOffset + 24);
          explanation = /x64/;
        }
        await writeFile(dll, bytes);
      }
    }

    const fileCheck = checkPeDll(dll);
    assert.equal(fileCheck.ok, false);
    assert.match(fileCheck.reason, explanation);
    const result = inspect(binaryDir);
    assert.equal(result.ready, false);
    const dllCheck = result.checks.find((check) => check.key === 'wintun');
    assert.equal(dllCheck.ok, false);
    assert.equal(dllCheck.detail, fileCheck.reason);
    assert.match(result.advice, /wintun\.dll/);
    assert.ok(!JSON.stringify({ fileCheck, result }).includes(basename(binaryDir)));
  });
}

test('WinTun conflict detection flags active third-party proxy TUN adapters and ignores LunelleTun or normal NICs', async () => {
  const conflicts = findConflictingAdapters([
    { Name: 'WLAN', InterfaceDescription: 'Intel(R) Wi-Fi 6E AX211', Status: 'Up' },
    { Name: 'LunelleTun', InterfaceDescription: 'Wintun Userspace Tunnel', Status: 'Up' },
    { Name: 'ClashOld', InterfaceDescription: 'Wintun Userspace Tunnel', Status: 'Disconnected' },
    { Name: 'Mihomo Meta Tunnel', InterfaceDescription: 'Meta Tunnel', Status: 'Up' },
  ]);
  assert.deepEqual(conflicts, ['Mihomo Meta Tunnel']);

  const blocked = await inspectTunEnvironmentAsync({
    binaryDir: bundledDir,
    elevated: true,
    platform: 'win32',
    listAdapters: async () => [
      { Name: 'Mihomo Meta Tunnel', InterfaceDescription: 'Wintun Userspace Tunnel', Status: 'Up' },
    ],
  });
  assert.equal(blocked.ready, false);
  assert.equal(blocked.hasConflict, true);
  assert.match(blocked.advice, /Mihomo Meta Tunnel/);
  assert.match(blocked.advice, /Clash Verge/);

  const clear = await inspectTunEnvironmentAsync({
    binaryDir: bundledDir,
    elevated: true,
    platform: 'win32',
    listAdapters: async () => [
      { Name: 'WLAN', InterfaceDescription: 'Intel Wi-Fi', Status: 'Up' },
      { Name: 'LunelleTun', InterfaceDescription: 'Wintun Userspace Tunnel', Status: 'Up' },
    ],
  });
  assert.equal(clear.ready, true);
  assert.equal(clear.hasConflict, false);
});
