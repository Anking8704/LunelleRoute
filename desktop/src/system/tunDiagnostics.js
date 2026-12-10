'use strict';

const { execFile } = require('node:child_process');
const { closeSync, fstatSync, openSync, readSync } = require('node:fs');
const { join } = require('node:path');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const MIN_DLL_SIZE = 64 * 1024;
const OWN_TUN_NAME = 'LunelleTun';
const CONFLICT_DESC_RE = /\b(wintun|mihomo|clash|meta\s+tunnel|sing-tun|flclash)\b/i;
const CONFLICT_NAME_RE = /\b(mihomo|clash|meta|flclash|sing-box|nyanpasu|hiddify|v2rayn|nekoray|nekobox)\b/i;

function checkPeDll(filePath) {
  try {
    const fd = openSync(filePath, 'r');
    try {
      const { size } = fstatSync(fd);
      if (size < MIN_DLL_SIZE) {
        return { ok: false, reason: 'wintun.dll 小于 64 KiB，文件可能不完整。' };
      }

      const dos = Buffer.alloc(64);
      if (readSync(fd, dos, 0, dos.length, 0) !== dos.length || dos.readUInt16LE() !== 0x5a4d) {
        return { ok: false, reason: 'wintun.dll 缺少 PE 文件所需的 MZ 签名。' };
      }

      const peOffset = dos.readUInt32LE(0x3c);
      const pe = Buffer.alloc(26);
      if (peOffset < dos.length || peOffset + pe.length > size
          || readSync(fd, pe, 0, pe.length, peOffset) !== pe.length
          || pe.readUInt32LE() !== 0x00004550) {
        return { ok: false, reason: 'wintun.dll 的 PE 头缺失或损坏。' };
      }
      if (pe.readUInt16LE(4) !== 0x8664) {
        return { ok: false, reason: 'wintun.dll 的架构不兼容，需要 Windows x64 版本。' };
      }
      if (pe.readUInt16LE(24) !== 0x20b) {
        return { ok: false, reason: 'wintun.dll 的 PE 头格式错误，需要 x64 的 PE32+ 格式。' };
      }

      return { ok: true, reason: 'wintun.dll 的 x64 PE 头有效。' };
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') {
      return { ok: false, reason: '缺少 wintun.dll。' };
    }
    return { ok: false, reason: '无法读取 wintun.dll。' };
  }
}

function findConflictingAdapters(adapters) {
  if (!Array.isArray(adapters)) return [];
  const results = [];
  for (const item of adapters) {
    const name = typeof item?.Name === 'string' ? item.Name.trim() : '';
    const desc = typeof item?.InterfaceDescription === 'string' ? item.InterfaceDescription.trim() : '';
    const status = typeof item?.Status === 'string' ? item.Status.trim().toLowerCase() : '';
    if (status !== 'up') continue;
    if (!name && !desc) continue;
    if (name.toLowerCase() === OWN_TUN_NAME.toLowerCase()) continue;
    if (CONFLICT_DESC_RE.test(desc) || CONFLICT_NAME_RE.test(name)) {
      const label = (name || desc).replace(/[\r\n\t]+/g, ' ').slice(0, 64);
      if (!results.includes(label)) results.push(label);
    }
  }
  return results;
}

async function queryWindowsAdapters() {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  const psExe = join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = '$ErrorActionPreference="SilentlyContinue"; $a = @(Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object Name, InterfaceDescription, Status); ConvertTo-Json -InputObject $a -Compress';
  try {
    const { stdout } = await execFileAsync(psExe, [
      '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
      Buffer.from(script, 'utf16le').toString('base64'),
    ], { windowsHide: true, timeout: 4000 });
    const parsed = JSON.parse((stdout || '').trim() || '[]');
    return Array.isArray(parsed) ? parsed : (parsed ? [parsed] : []);
  } catch {
    return [];
  }
}

async function detectConflictingTunAdapters({ platform = process.platform, listAdapters } = {}) {
  if (platform !== 'win32' && typeof listAdapters !== 'function') return [];
  const adapters = typeof listAdapters === 'function' ? await listAdapters() : await queryWindowsAdapters();
  return findConflictingAdapters(adapters);
}

function inspectTunEnvironment({ binaryDir, elevated, platform = process.platform, conflictingAdapters } = {}) {
  const isWindows = platform === 'win32';
  const isElevated = elevated === true;
  const dll = checkPeDll(join(binaryDir, 'wintun.dll'));
  const conflicts = Array.isArray(conflictingAdapters) ? conflictingAdapters.filter(Boolean) : [];
  const checks = [
    { key: 'platform', label: '系统平台', ok: isWindows, detail: isWindows ? '当前系统为 Windows。' : 'WinTun 仅支持 Windows。' },
    { key: 'elevated', label: '管理员权限', ok: isElevated, detail: isElevated ? '已具备管理员权限。' : '当前进程缺少管理员权限。' },
    { key: 'wintun', label: 'WinTun 驱动文件', ok: dll.ok, detail: dll.reason },
  ];
  if (Array.isArray(conflictingAdapters)) {
    checks.push({
      key: 'conflict',
      label: '虚拟网卡冲突检测',
      ok: conflicts.length === 0,
      detail: conflicts.length === 0
        ? '未检测到冲突的代理虚拟网卡。'
        : `检测到其他代理虚拟网卡正在运行：${conflicts.join('、')}。`,
    });
  }
  const actions = [];
  if (!isWindows) actions.push('请在 Windows 上运行应用。');
  if (!isElevated) actions.push('请以管理员权限重新启动应用。');
  if (!dll.ok) actions.push('请重新安装适用于 Windows x64 的应用以恢复 wintun.dll。');
  if (conflicts.length > 0) {
    actions.push(`检测到其他代理虚拟网卡正在运行（${conflicts.join('、')}），请先关闭 Clash Verge 或其他 VPN 的 TUN 模式再启用虚拟网卡，或改用系统代理模式。`);
  }

  return {
    ready: checks.every((check) => check.ok),
    hasConflict: conflicts.length > 0,
    conflictingAdapters: conflicts,
    checks,
    advice: actions.join(''),
  };
}

async function inspectTunEnvironmentAsync({ binaryDir, elevated, platform = process.platform, listAdapters } = {}) {
  const conflictingAdapters = await detectConflictingTunAdapters({ platform, listAdapters });
  return inspectTunEnvironment({ binaryDir, elevated, platform, conflictingAdapters });
}

module.exports = {
  checkPeDll,
  findConflictingAdapters,
  detectConflictingTunAdapters,
  inspectTunEnvironment,
  inspectTunEnvironmentAsync,
};
