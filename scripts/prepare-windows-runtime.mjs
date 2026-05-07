#!/usr/bin/env node
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { access, copyFile, cp, mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const runtimeRoot = path.join(rootDir, 'runtime-tools', 'win32-x64')
const binRoot = path.join(runtimeRoot, 'bin')
const downloadsRoot = path.join(runtimeRoot, 'downloads')

const assets = {
  python: {
    url: 'https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip',
    fileName: 'python-3.11.9-embed-amd64.zip',
  },
  nuclei: {
    url: 'https://github.com/projectdiscovery/nuclei/releases/download/v3.8.0/nuclei_3.8.0_windows_amd64.zip',
    fileName: 'nuclei_3.8.0_windows_amd64.zip',
  },
  nmap: {
    url: 'https://nmap.org/dist/nmap-7.99-setup.exe',
    fileName: 'nmap-7.99-setup.exe',
  },
  tor: {
    url: 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.12/tor-expert-bundle-windows-x86_64-15.0.12.tar.gz',
    fileName: 'tor-expert-bundle-windows-x86_64-15.0.12.tar.gz',
  },
}

function run(command, args, workdir = rootDir) {
  const result = spawnSync(command, args, {
    cwd: workdir,
    stdio: 'inherit',
  })
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} failed with status ${result.status}`)
  }
}

async function download(url, destination) {
  run('curl', ['-L', '--fail', '-o', destination, url])
}

async function ensureDownloads() {
  await mkdir(downloadsRoot, { recursive: true })
  for (const asset of Object.values(assets)) {
    const targetPath = path.join(downloadsRoot, asset.fileName)
    try {
      await access(targetPath)
      continue
    } catch {
      await download(asset.url, targetPath)
    }
  }
}

async function resetWindowsBundle() {
  await rm(runtimeRoot, { recursive: true, force: true })
  await mkdir(binRoot, { recursive: true })
  await mkdir(downloadsRoot, { recursive: true })
}

async function extractPython() {
  const targetDir = path.join(binRoot, 'python')
  await mkdir(targetDir, { recursive: true })
  run('7z', ['x', '-y', path.join(downloadsRoot, assets.python.fileName), `-o${targetDir}`])
}

async function extractNuclei() {
  const targetDir = path.join(binRoot, 'nuclei')
  await mkdir(targetDir, { recursive: true })
  run('7z', ['x', '-y', path.join(downloadsRoot, assets.nuclei.fileName), `-o${targetDir}`])
}

async function extractTor() {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'nis2-guardian-tor-win-'))
  run('tar', ['-xzf', path.join(downloadsRoot, assets.tor.fileName), '-C', tempDir])
  const targetDir = path.join(binRoot, 'tor')
  await mkdir(targetDir, { recursive: true })
  await cp(path.join(tempDir, 'tor'), targetDir, { recursive: true, force: true })
  await copyFile(path.join(tempDir, 'data', 'geoip'), path.join(targetDir, 'geoip'))
  await copyFile(path.join(tempDir, 'data', 'geoip6'), path.join(targetDir, 'geoip6'))
  await rm(tempDir, { recursive: true, force: true })
}

async function extractNmap() {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'nis2-guardian-nmap-win-'))
  run('7z', ['x', '-y', path.join(downloadsRoot, assets.nmap.fileName), `-o${tempDir}`])
  const targetDir = path.join(binRoot, 'nmap')
  await mkdir(targetDir, { recursive: true })

  for (const entry of await readdir(tempDir)) {
    if (entry.startsWith('$PLUGINSDIR')) {
      continue
    }
    if (entry === 'Uninstall.exe' || entry.startsWith('npcap-') || entry.startsWith('vc_redist.') || entry === 'Zenmap.lnk' || entry === 'Nmap.url') {
      continue
    }
    await cp(path.join(tempDir, entry), path.join(targetDir, entry), { recursive: true, force: true })
  }

  await rm(tempDir, { recursive: true, force: true })
}

async function writeManifest() {
  const manifest = {
    generatedAt: new Date().toISOString(),
    platform: 'win32-x64',
    assets: Object.fromEntries(Object.entries(assets).map(([key, value]) => [key, value.url])),
  }
  await writeFile(path.join(runtimeRoot, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
}

async function main() {
  await ensureDownloads()
  await resetWindowsBundle()
  await ensureDownloads()
  await Promise.all([
    extractPython(),
    extractNuclei(),
    extractTor(),
    extractNmap(),
  ])
  await writeManifest()
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error))
  process.exit(1)
})
