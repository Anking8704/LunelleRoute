import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, mkdtemp, rename, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
export const projectDir = fileURLToPath(new URL('..', import.meta.url));
export const coreVersion = 'v1.19.34';
export const coreHashes = Object.freeze({
  'mihomo.exe': '3252ed9449c0e904fd07452b18366b90da77e14a5696e567de11d7839d6cf4b6',
  'geoip.metadb': '1772d37f4f541f86de198ba9e51131dcb223cf4dec7a2a967d636f827ff150d6',
  'geosite.dat': 'da712b401ea6f4fdb45983e7a3458332decb85c244307b443df3e11feb4af366',
  'ASN.mmdb': '3f729dfdbca46d6bc83fe084e15e335cef702b46f9d9afb8feaede36180959f4',
  'wintun.dll': 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
});

const binaryArchive = {
  name: 'mihomo-windows-amd64-' + coreVersion + '.zip',
  sha256: 'f6b855de8722781caea62686f0301f89625fc558d48c1103ffdd98dad7f7f488',
  release: 'https://github.com/MetaCubeX/mihomo/releases/download/' + coreVersion,
};
const rulesArchive = {
  name: 'cmfa-2.11.37-meta-arm64-v8a-release.apk',
  sha256: '84be4f17a166a966828f1674a5e9a063211e855c6d066d660c72fc7489b053a4',
  release: 'https://github.com/MetaCubeX/ClashMetaForAndroid/releases/download/v2.11.37',
  local: join(projectDir, '..', 'LunelleRoute', '.cache', 'cmfa-arm64-v8a.apk'),
};
const wintunArchive = {
  name: 'wintun-0.14.1.zip',
  release: 'https://www.wintun.net/builds',
  entry: 'wintun/bin/amd64/wintun.dll',
};
const binaryEntry = 'mihomo-windows-amd64.exe';

export async function sha256(file) {
  const digest = createHash('sha256');
  for await (const chunk of createReadStream(file)) digest.update(chunk);
  return digest.digest('hex');
}

export async function assertHash(file, expected) {
  const actual = await sha256(file);
  if (actual !== expected) throw new Error('SHA-256 mismatch for ' + file + ' (expected ' + expected + ', got ' + actual + ')');
}

async function exists(file) {
  try {
    return (await stat(file)).isFile();
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
}

async function getArchive(artifact, staging) {
  if (artifact.local && await exists(artifact.local)) {
    await assertHash(artifact.local, artifact.sha256);
    console.log('Verified local CMFA APK (no network for rule databases).');
    return artifact.local;
  }
  const file = join(staging, artifact.name);
  const response = await fetch(artifact.release + '/' + artifact.name, {
    signal: AbortSignal.timeout(180_000),
  });
  if (!response.ok || !response.body) throw new Error('HTTP ' + response.status + ' downloading ' + artifact.name);
  let received = 0;
  const maxSize = 100 * 1024 * 1024;
  async function* boundedBody() {
    for await (const chunk of response.body) {
      received += chunk.length;
      if (received > maxSize) throw new Error('Archive exceeds the download size limit: ' + artifact.name);
      yield chunk;
    }
  }
  await writeFile(file, boundedBody(), { flag: 'wx' });
  if (artifact.sha256) await assertHash(file, artifact.sha256);
  console.log('Downloaded and verified ' + artifact.name);
  return file;
}

async function extract(archive, entry, output) {
  // Windows ships bsdtar, which can read individual ZIP/APK entries without unpacking other paths.
  const tar = process.platform === 'win32'
    ? join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe') : 'unzip';
  const args = process.platform === 'win32' ? ['-xOf', archive, entry] : ['-p', archive, entry];
  const { stdout } = await execFileAsync(tar, args, {
    windowsHide: true, encoding: 'buffer', maxBuffer: 80 * 1024 * 1024, timeout: 60_000,
  });
  await writeFile(output, stdout, { flag: 'wx' });
}

export async function fetchCore() {
  const output = join(projectDir, 'resources', 'core');
  const missing = [];
  for (const [file, expected] of Object.entries(coreHashes)) {
    const target = join(output, file);
    if (await exists(target) && await sha256(target) === expected) console.log('Verified existing ' + file);
    else missing.push(file);
  }
  if (!missing.length) return;

  const downloads = await mkdtemp(join(tmpdir(), 'lunelle-core-download-'));
  let staging;
  try {
    // Stage on the same volume as the destination so verified files replace old copies atomically.
    await mkdir(dirname(output), { recursive: true });
    staging = await mkdtemp(join(dirname(output), 'core-stage-'));
    if (missing.includes('mihomo.exe')) {
      const archive = await getArchive(binaryArchive, downloads);
      await extract(archive, binaryEntry, join(staging, 'mihomo.exe'));
    }
    if (missing.includes('wintun.dll')) {
      const archive = await getArchive(wintunArchive, downloads);
      await extract(archive, wintunArchive.entry, join(staging, 'wintun.dll'));
    }
    const rules = missing.filter((file) => file !== 'mihomo.exe' && file !== 'wintun.dll');
    if (rules.length) {
      const apk = await getArchive(rulesArchive, downloads);
      for (const file of rules) await extract(apk, 'assets/' + file, join(staging, file));
    }
    for (const file of missing) await assertHash(join(staging, file), coreHashes[file]);
    await mkdir(output, { recursive: true });
    for (const file of missing) {
      await rename(join(staging, file), join(output, file));
      console.log('Installed and verified ' + file);
    }
  } finally {
    if (staging) await rm(staging, { recursive: true, force: true });
    await rm(downloads, { recursive: true, force: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    await fetchCore();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

