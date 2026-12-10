import { execFile } from 'node:child_process';
import { mkdtemp, open, readFile, readdir, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { assertHash, coreHashes, projectDir } from './fetch-core.mjs';

const execFileAsync = promisify(execFile);
const banned = [
  '\u9b54\u6212',
];
const decoder = new TextDecoder('utf-8', { fatal: true });
const preloadMethods = [
  'getBootstrap', 'connect', 'disconnect', 'reconnect', 'updateSettings', 'importSubscription',
  'importLocalYaml', 'renameProfile', 'deleteProfile', 'setActiveProfile', 'setGeminiTarget',
  'setDnsTarget', 'getGroups', 'selectNode', 'testAllDelays', 'testNode', 'checkGoogleWeb',
  'getRecentGoogleLogs', 'exportDiagnostics', 'validateDnsYaml', 'windowControl', 'relaunchAsAdmin',
  'onStatus', 'onTraffic', 'onDelayUpdate', 'onTestProgress',
  'setChainConfig', 'testChain', 'optimizeChainEntry',
  'getConnections', 'closeConnection', 'closeAllConnections',
];

export function checkSource(file, contents) {
  const text = contents
    .replace(/\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|&#x([0-9a-f]{1,6});|&#(\d{1,7});/gi,
      (whole, ...groups) => {
        const index = groups.slice(0, 5).findIndex((group) => group !== undefined);
        const code = Number.parseInt(groups[index], index === 4 ? 10 : 16);
        return code <= 0x10ffff ? String.fromCodePoint(code) : whole;
      })
    .replace(/(?:%[0-9a-f]{2})+/gi, (sequence) => {
      try { return decodeURIComponent(sequence); } catch { return sequence; }
    })
    .normalize('NFKC').toLowerCase();
  // Cover adjacent string literals split with concatenation as well as ordinary text.
  const joined = text.replace(/['"]\s*\+\s*['"]/g, '');
  if (banned.some((name) => joined.includes(name))) throw new Error('Legacy provider keyword in ' + file);
}

export function checkWindowSecurity(source) {
  source = source.replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, '');
  const windows = [...source.matchAll(/\bnew\s+BrowserWindow\s*\(/g)];
  const settings = [...source.matchAll(/\bwebPreferences\s*:\s*\{([^{}]*)\}/g)];
  if (!windows.length || windows.length !== settings.length) throw new Error('Missing explicit BrowserWindow webPreferences');
  for (const [, webPreferences] of settings) {
    if (webPreferences.includes('...')) throw new Error('BrowserWindow security settings must be explicit');
    for (const [name, expected] of Object.entries({ contextIsolation: 'true', nodeIntegration: 'false', sandbox: 'true' })) {
      const matches = [...webPreferences.matchAll(new RegExp('\\b' + name + '\\s*:\\s*(\\w+)\\s*(?=,|$)', 'g'))];
      if (matches.length !== 1 || matches[0][1] !== expected) throw new Error('Unsafe BrowserWindow setting: ' + name);
    }
  }
}

export function checkPreloadBridge(main, preload) {
  checkWindowSecurity(main);
  if (!/contextBridge\.exposeInMainWorld\(\s*['"]lunelle['"]\s*,/.test(preload)
      || !/\bpreload\s*:\s*path\.join\(\s*__dirname\s*,\s*['"]preload\.js['"]\s*\)/.test(main)) {
    throw new Error('Missing isolated lunelle preload bridge');
  }
  for (const name of preloadMethods) {
    if (!new RegExp('\\b' + name + '\\s*:').test(preload)) throw new Error('Missing preload API: ' + name);
  }
}

async function scanTree(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const file = join(directory, entry.name);
    if (entry.isDirectory()) {
      await scanTree(file);
    } else if (entry.isFile()) {
      const bytes = await readFile(file);
      let source;
      try {
        source = decoder.decode(bytes);
      } catch {
        continue;
      }
      if (!source.includes('\0')) checkSource(relative(projectDir, file), source);
    }
  }
}

async function verifyCore(directory) {
  for (const [name, hash] of Object.entries(coreHashes)) await assertHash(join(directory, name), hash);
}

async function checkExe(file, x64 = false) {
  const handle = await open(file, 'r');
  const invalid = () => new Error('Invalid Windows executable: ' + file);
  try {
    const { size } = await handle.stat();
    const dos = Buffer.alloc(64);
    await handle.read(dos, 0, dos.length, 0);
    if (size < 1024 || dos.readUInt16LE() !== 0x5a4d) throw invalid();
    const offset = dos.readUInt32LE(0x3c);
    const header = Buffer.alloc(26);
    if (offset < dos.length || offset + header.length > size) throw invalid();
    await handle.read(header, 0, header.length, offset);
    const machine = header.readUInt16LE(4);
    const magic = header.readUInt16LE(24);
    const is64Bit = machine === 0x8664 && magic === 0x20b;
    const is32Bit = machine === 0x14c && magic === 0x10b;
    if (header.readUInt32LE() !== 0x00004550 || header.readUInt16LE(6) === 0
        || (!is64Bit && (x64 || !is32Bit))) throw invalid();
  } finally {
    await handle.close();
  }
}

async function checkAsar(asarPath, expectedVersion) {
  const handle = await open(asarPath, 'r');
  try {
    const { size } = await handle.stat();
    if (size < 32) throw new Error('Invalid app.asar (too small): ' + asarPath);
    const prefix = Buffer.alloc(16);
    await handle.read(prefix, 0, 16, 0);
    const jsonSize = prefix.readUInt32LE(12);
    if (jsonSize < 2 || 16 + jsonSize > size) throw new Error('Invalid app.asar header: ' + asarPath);
    const headerBuf = Buffer.alloc(jsonSize);
    await handle.read(headerBuf, 0, jsonSize, 16);
    const header = JSON.parse(headerBuf.toString('utf8'));
    const hasFile = (parts) => {
      let cur = header;
      for (const p of parts) {
        if (!cur?.files || !Object.hasOwn(cur.files, p)) return false;
        cur = cur.files[p];
      }
      return typeof cur?.size === 'number' && cur.size > 0;
    };
    const requiredEntries = [
      ['package.json'],
      ['electron', 'main.js'],
      ['electron', 'preload.js'],
      ['src', 'renderer', 'index.html'],
      ['src', 'renderer', 'app.js'],
      ['src', 'renderer', 'styles.css'],
      ['src', 'core', 'profileConfig.js'],
      ['node_modules', 'js-yaml', 'package.json'],
    ];
    for (const parts of requiredEntries) {
      if (!hasFile(parts)) throw new Error('app.asar missing required entry: ' + parts.join('/'));
    }
    if (expectedVersion) {
      const pkgEntry = header.files['package.json'];
      const payloadOffset = 8 + prefix.readUInt32LE(4) + Number(pkgEntry.offset);
      const pkgBuf = Buffer.alloc(pkgEntry.size);
      await handle.read(pkgBuf, 0, pkgEntry.size, payloadOffset);
      const pkg = JSON.parse(pkgBuf.toString('utf8'));
      if (pkg.version !== expectedVersion) {
        throw new Error(`app.asar version mismatch: expected ${expectedVersion}, got ${pkg.version}`);
      }
    }
  } finally {
    await handle.close();
  }
}

async function checkNonEmptyFile(file) {
  const handle = await open(file, 'r');
  try {
    const { size } = await handle.stat();
    if (size <= 0) throw new Error('Empty runtime file: ' + file);
  } finally {
    await handle.close();
  }
}

const electronRuntimeFiles = ['icudtl.dat', 'resources.pak', 'v8_context_snapshot.bin'];

async function verifyUnpacked(directory, productName, expectedVersion) {
  await checkExe(join(directory, productName + '.exe'), true);
  await checkAsar(join(directory, 'resources', 'app.asar'), expectedVersion);
  for (const name of electronRuntimeFiles) {
    await checkNonEmptyFile(join(directory, name));
  }
  await verifyCore(join(directory, 'resources', 'core'));
  await checkExe(join(directory, 'resources', 'core', 'wintun.dll'), true);
}

async function find7zaInDir(root, depth = 0) {
  if (depth > 4) return null;
  let entries;
  try {
    entries = await readdir(root, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const entry of entries) {
    const full = join(root, entry.name);
    if (entry.isFile() && /^7za?\.exe$/i.test(entry.name)) return full;
    if (entry.isDirectory()) {
      const found = await find7zaInDir(full, depth + 1);
      if (found) return found;
    }
  }
  return null;
}

async function resolve7za() {
  const require = createRequire(import.meta.url);
  try {
    const mod = require('7zip-bin');
    if (mod?.path7za) return mod.path7za;
  } catch { /* electron-builder 26 downloads 7za into its cache instead of depending on 7zip-bin */ }
  const cacheBase = process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, 'electron-builder', 'Cache') : '';
  if (cacheBase) {
    const cached = await find7zaInDir(cacheBase);
    if (cached) return cached;
  }
  for (const candidate of ['C:\\Program Files\\7-Zip\\7z.exe', 'C:\\Program Files (x86)\\7-Zip\\7z.exe']) {
    try {
      await checkNonEmptyFile(candidate);
      return candidate;
    } catch { /* try next */ }
  }
  return '7za';
}

async function verifyPortable(file, productName, expectedVersion) {
  await checkExe(file);
  const path7za = await resolve7za();
  const staging = await mkdtemp(join(tmpdir(), 'lunelle-verify-portable-'));
  try {
    // electron-builder's portable stub carries a 7-Zip payload that 7za detects directly.
    const entries = [
      productName + '.exe',
      'resources/app.asar',
      ...electronRuntimeFiles,
      ...Object.keys(coreHashes).map((name) => 'resources/core/' + name),
    ];
    await execFileAsync(path7za, ['x', '-y', '-o' + staging, file, ...entries], {
      windowsHide: true, timeout: 120_000,
    });
    await verifyUnpacked(staging, productName, expectedVersion);
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}

async function verifyDist(manifest, { requireRelease = false, distDir = join(projectDir, 'dist') } = {}) {
  const directory = distDir;
  let entries;
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch (error) {
    if (error.code === 'ENOENT' && !requireRelease) return false;
    throw error;
  }
  const unpacked = entries.some((entry) => entry.name === 'win-unpacked' && entry.isDirectory());
  const expected = 'LunelleRoute-PC-' + manifest.version + '-x64-portable.exe';
  const portable = entries.some((entry) => entry.name === expected && entry.isFile());
  if (requireRelease && !portable) throw new Error('Release gate requires ' + expected);
  if (!unpacked && !portable) throw new Error('dist has no Windows x64 release output');
  if (unpacked) await verifyUnpacked(join(directory, 'win-unpacked'), manifest.productName, manifest.version);
  if (portable) await verifyPortable(join(directory, expected), manifest.productName, manifest.version);
  return true;
}

export async function verifyPC({ requireRelease = false, distDir = join(projectDir, 'dist') } = {}) {
  await verifyCore(join(projectDir, 'resources', 'core'));
  await Promise.all(['src', 'electron'].map((folder) => scanTree(join(projectDir, folder))));
  const main = await readFile(join(projectDir, 'electron', 'main.js'), 'utf8');
  const preload = await readFile(join(projectDir, 'electron', 'preload.js'), 'utf8');
  checkPreloadBridge(main, preload);
  const manifest = JSON.parse(await readFile(join(projectDir, 'package.json'), 'utf8'));
  const packaged = await verifyDist(manifest, { requireRelease, distDir });
  console.log('PC verification passed. Core hashes, source scan and preload verified.');
  console.log(packaged ? 'Windows build output verified.' : 'No dist directory. Packaged output check skipped.');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const requireRelease = process.argv.includes('--release');
    const distArg = process.argv.find((a) => a.startsWith('--dist='));
    const distDir = distArg ? join(projectDir, distArg.slice('--dist='.length)) : join(projectDir, 'dist');
    await verifyPC({ requireRelease, distDir });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

