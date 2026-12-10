'use strict';

const { execFile } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const names = ['ProxyEnable', 'ProxyServer', 'ProxyOverride'];
const kinds = new Set(['String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord', 'None']);
let pending = Promise.resolve();

const registryScript = String.raw`
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$keyPath = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$names = @('ProxyEnable', 'ProxyServer', 'ProxyOverride')
`;

const readScript = String.raw`
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($keyPath)
$result = @{}
try {
  foreach ($name in @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL')) {
    $result[$name] = $null
    if ($null -eq $key -or $key.GetValueNames() -notcontains $name) { continue }
    $kind = $key.GetValueKind($name).ToString()
    $value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($kind -in @('Binary', 'None')) { $value = [Convert]::ToBase64String($value) }
    if ($kind -eq 'QWord') { $value = $value.ToString([Globalization.CultureInfo]::InvariantCulture) }
    $result[$name] = @{ kind = $kind; value = $value }
  }
  ConvertTo-Json -InputObject $result -Compress -Depth 5
} finally {
  if ($null -ne $key) { $key.Dispose() }
}
`;

const writeScript = String.raw`
$values = ConvertFrom-Json ([Console]::In.ReadToEnd())
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class LunelleWinInet {
  [DllImport("wininet.dll", SetLastError=true, ExactSpelling=true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  public static extern bool InternetSetOptionW(IntPtr handle, int option, IntPtr buffer, int length);
}
"@
$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($keyPath)
try {
  foreach ($name in @('ProxyServer', 'ProxyOverride', 'ProxyEnable')) {
    $entry = $values.$name
    if ($null -eq $entry) { $key.DeleteValue($name, $false); continue }
    $value = $entry.value
    switch ($entry.kind) {
      'String'       { $value = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($value)) }
      'ExpandString' { $value = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($value)) }
      'Binary'       { $value = [Convert]::FromBase64String($value) }
      'None'        { $value = [Convert]::FromBase64String($value) }
      'DWord'       { $value = [int]$value }
      'QWord'       { $value = [long]$value }
      'MultiString' { $value = [string[]]@($value | ForEach-Object {
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_))
      }) }
    }
    $kind = [Microsoft.Win32.RegistryValueKind][Enum]::Parse([Microsoft.Win32.RegistryValueKind], $entry.kind)
    $key.SetValue($name, $value, $kind)
  }
  $key.Flush()
} finally {
  $key.Dispose()
}
$changed = [LunelleWinInet]::InternetSetOptionW([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
$refreshed = [LunelleWinInet]::InternetSetOptionW([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
if (-not ($changed -and $refreshed)) { throw 'WinINet proxy refresh failed' }
`;

function withRegistryLock(script) {
  // A PowerShell child can briefly outlive Electron. Serialize across instances
  // and reject a pending write from a previous owner after it has exited.
  const owner = String(process.pid);
  const commandTime = String(Date.now());
  return registryScript + String.raw`
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$mutex = [Threading.Mutex]::new($false, ('Global\LunelleRoute.Proxy.' + $sid))
$held = $false
try {
  try { $held = $mutex.WaitOne(10000) } catch [Threading.AbandonedMutexException] { $held = $true }
  if (-not $held) { throw 'The proxy registry is busy' }
  $ownerProcess = [Diagnostics.Process]::GetProcessById(${owner})
  try {
    $started = $ownerProcess.StartTime.ToUniversalTime()
    $requested = [DateTimeOffset]::FromUnixTimeMilliseconds(${commandTime}).UtcDateTime
    if ($ownerProcess.HasExited -or $started -gt $requested) { throw 'The proxy operation owner exited' }
  } finally {
    $ownerProcess.Dispose()
  }
` + script + String.raw`
} finally {
  if ($held) { $mutex.ReleaseMutex() }
  $mutex.Dispose()
}
`;
}


function powerShell(script, input) {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  const executable = path.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const execution = execFileAsync(executable, [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(script, 'utf16le').toString('base64'),
  ], { windowsHide: true, timeout: 12_000 });
  if (input !== undefined) {
    execution.child.stdin.on('error', () => {});
    execution.child.stdin.end(input);
  }
  return execution;
}

async function runRegistry(operation, values) {
  const encode = (value) => Buffer.from(value, 'utf8').toString('base64');
  const serialize = (entry) => {
    if (!entry) return null;
    const { kind, value } = entry;
    if (kind === 'String' || kind === 'ExpandString') return { kind, value: encode(value) };
    if (kind === 'MultiString') return { kind, value: value.map(encode) };
    return entry;
  };
  try {
    const reading = operation === 'read';
    const input = reading ? undefined : JSON.stringify(Object.fromEntries(
      names.map((name) => [name, serialize(values[name])])));
    const { stdout } = await powerShell(withRegistryLock(reading ? readScript : writeScript), input);
    if (operation === 'read') return JSON.parse(stdout);
  } catch {
    throw new Error(operation === 'read' ? '无法读取 Windows 系统代理。' : '无法写入或刷新 Windows 系统代理。');
  }
}

function buildBypassList() {
  return '<local>;localhost;127.*;[::1]';
}

function formatProxyServer(port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new RangeError('无效的代理端口。');
  return '127.0.0.1:' + port;
}

async function checkElevated() {
  if (process.platform !== 'win32') return false;
  try {
    const { stdout } = await powerShell(String.raw`
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator
)
`);
    return stdout.trim() === 'True';
  } catch {
    return false;
  }
}

function validValues(values) {
  return values && names.every((name) => {
    if (!Object.hasOwn(values, name)) return false;
    const entry = values[name];
    if (entry === null) return true;
    if (!entry || !kinds.has(entry.kind)) return false;
    const { kind, value } = entry;
    if (kind === 'DWord') return Number.isInteger(value) && value >= -2147483648 && value <= 2147483647;
    if (kind === 'MultiString') return Array.isArray(value) && value.every((item) => typeof item === 'string');
    if (typeof value !== 'string') return false;
    if (kind === 'QWord') return /^-?\d{1,19}$/.test(value)
      && BigInt(value) >= -(2n ** 63n) && BigInt(value) < 2n ** 63n;
    if (kind === 'Binary' || kind === 'None') return Buffer.from(value, 'base64').toString('base64') === value;
    return true;
  });
}

function sameRegistryEntry(a, b) {
  if (a === b) return true;
  if (!a || !b) return false;
  if (a.kind !== b.kind) return false;
  if (Array.isArray(a.value) && Array.isArray(b.value)) {
    return a.value.length === b.value.length && a.value.every((v, i) => v === b.value[i]);
  }
  return a.value === b.value;
}

async function readBackupRecord(backupPath) {
  let contents;
  try {
    contents = await fs.readFile(backupPath, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  const backup = JSON.parse(contents);
  if (backup?.version !== 1 || !validValues(backup.values)) throw new Error('Windows 代理恢复文件无效。');
  const applied = backup.applied && validValues(backup.applied) ? backup.applied : null;
  return { values: backup.values, applied };
}

async function persistBackup(backupPath, values, applied = null) {
  const cleanValues = Object.fromEntries(names.map((name) => [name, values[name] ?? null]));
  if (!validValues(cleanValues)) throw new Error('Windows 代理快照无效。');
  const payload = { version: 1, values: cleanValues };
  if (applied) payload.applied = applied;
  await fs.mkdir(path.dirname(backupPath), { recursive: true });
  const temporary = backupPath + '.' + randomUUID() + '.tmp';
  try {
    await fs.writeFile(temporary, JSON.stringify(payload), {
      flag: 'wx', mode: 0o600, flush: true,
    });
    await fs.rename(temporary, backupPath);
  } finally {
    await fs.rm(temporary, { force: true });
  }
}

function serialize(operation) {
  const result = pending.then(operation);
  pending = result.catch(() => {});
  return result;
}

async function restore(backupPath, run) {
  const record = await readBackupRecord(backupPath);
  if (!record) return false;
  let targetValues = record.values;
  if (record.applied) {
    const current = await run('read');
    if (current && typeof current === 'object' && validValues(current)) {
      const merged = {};
      let anyOwned = false;
      for (const name of names) {
        if (sameRegistryEntry(current[name], record.applied[name])) {
          merged[name] = record.values[name];
          anyOwned = true;
        } else {
          merged[name] = current[name];
        }
      }
      if (!anyOwned) {
        await fs.unlink(backupPath);
        return true;
      }
      targetValues = merged;
    }
  }
  await run('write', targetValues);
  await fs.unlink(backupPath);
  return true;
}

function applySystemProxy({ port, backupPath, run = runRegistry }) {
  const proxyServer = formatProxyServer(port);
  if (process.platform !== 'win32' && run === runRegistry) return Promise.resolve(false);
  return serialize(async () => {
    const desired = {
      ProxyEnable: { kind: 'DWord', value: 1 },
      ProxyServer: { kind: 'String', value: proxyServer },
      ProxyOverride: { kind: 'String', value: buildBypassList() },
    };
    const existing = await readBackupRecord(backupPath);
    if (!existing) {
      const current = await run('read');
      const pacUrl = current?.AutoConfigURL?.value;
      if (typeof pacUrl === 'string' && pacUrl.trim().length > 0) {
        throw new Error('检测到 Windows 已启用 PAC 自动代理脚本，手动系统代理可能被覆盖；请关闭自动配置脚本或改用 TUN 模式。');
      }
      await persistBackup(backupPath, current, desired);
    } else {
      await persistBackup(backupPath, existing.values, desired);
    }
    try {
      await run('write', desired);
    } catch (error) {
      try {
        await restore(backupPath, run);
      } catch (recoveryError) {
        throw new AggregateError([error, recoveryError], '系统代理修改失败，代理快照已保留供恢复。');
      }
      throw error;
    }
    return true;
  });
}

function restoreSystemProxy({ backupPath, run = runRegistry }) {
  if (process.platform !== 'win32' && run === runRegistry) return Promise.resolve(false);
  return serialize(() => restore(backupPath, run));
}

const recoverStaleProxy = restoreSystemProxy;

module.exports = { buildBypassList, formatProxyServer, checkElevated, applySystemProxy, restoreSystemProxy, recoverStaleProxy };
