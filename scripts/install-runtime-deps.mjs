#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { access, chmod, copyFile, mkdir, mkdtemp, readdir, rename, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { bumpPatch, readVersionState, writeVersionState } from './versioning.mjs'
import {
  commandExists,
  projectRootDir,
  runtimeHomeDir,
  runtimePathValue,
  runtimeToolsDirCandidates,
} from './runtime-paths.mjs'

const checkOnly = process.argv.includes('--check-only')
const updateMode = process.argv.includes('--update')
const jsonMode = process.argv.includes('--json')

const requiredTools = process.platform === 'win32'
  ? ['nmap', 'nuclei']
  : ['nmap', 'curl', 'openssl', 'nuclei', 'nikto']

const packageManagers = {
  linux: [
    {
      command: 'apt-get',
      refresh: ['update'],
      install: ['install', '-y'],
      upgrade: ['install', '--only-upgrade', '-y'],
      packages: {
        nmap: 'nmap',
        curl: 'curl',
        openssl: 'openssl',
        nuclei: 'nuclei',
        nikto: 'nikto',
      },
    },
    {
      command: 'dnf',
      install: ['install', '-y'],
      upgrade: ['upgrade', '-y'],
      packages: {
        nmap: 'nmap',
        curl: 'curl',
        openssl: 'openssl',
        nuclei: 'nuclei',
        nikto: 'nikto',
      },
    },
    {
      command: 'yum',
      install: ['install', '-y'],
      upgrade: ['update', '-y'],
      packages: {
        nmap: 'nmap',
        curl: 'curl',
        openssl: 'openssl',
        nuclei: 'nuclei',
        nikto: 'nikto',
      },
    },
    {
      command: 'pacman',
      install: ['-S', '--noconfirm'],
      upgrade: ['-S', '--noconfirm'],
      packages: {
        nmap: 'nmap',
        curl: 'curl',
        openssl: 'openssl',
        nuclei: 'nuclei',
        nikto: 'nikto',
      },
    },
    {
      command: 'zypper',
      refresh: ['refresh'],
      install: ['install', '-y'],
      upgrade: ['update', '-y'],
      packages: {
        nmap: 'nmap',
        curl: 'curl',
        openssl: 'openssl',
        nuclei: 'nuclei',
        nikto: 'nikto',
      },
    },
    {
      command: 'apk',
      install: ['add'],
      upgrade: ['add', '--upgrade'],
      packages: {
        nmap: 'nmap',
        curl: 'curl',
        openssl: 'openssl',
        nuclei: 'nuclei',
        nikto: 'nikto',
      },
    },
  ],
  darwin: [
    {
      command: 'brew',
      refresh: ['update'],
      install: ['install'],
      upgrade: ['upgrade'],
      packages: {
        nmap: 'nmap',
        curl: 'curl',
        openssl: 'openssl',
        nuclei: 'nuclei',
        nikto: 'nikto',
      },
    },
  ],
  win32: [
    {
      command: 'winget',
      install: ['install', '--accept-package-agreements', '--accept-source-agreements', '--silent'],
      upgrade: ['upgrade', '--accept-package-agreements', '--accept-source-agreements', '--silent'],
      packages: {
        nmap: 'Insecure.Nmap',
        curl: 'cURL.cURL',
        openssl: 'ShiningLight.OpenSSL.Light',
        nuclei: 'ProjectDiscovery.Nuclei',
      },
    },
    {
      command: 'choco',
      install: ['install', '-y'],
      upgrade: ['upgrade', '-y'],
      packages: {
        nmap: 'nmap',
        curl: 'curl',
        openssl: 'openssl',
        nuclei: 'nuclei',
        nikto: 'nikto',
      },
    },
  ],
}

const versionCommands = {
  nmap: ['--version'],
  curl: ['--version'],
  openssl: ['version'],
  nuclei: ['-version'],
  nikto: ['-Version'],
}

function projectBinDir() {
  return path.join(runtimeHomeDir(), 'runtime-tools', 'bin')
}

function output(payload, isError = false) {
  const message = jsonMode ? JSON.stringify(payload) : payload.message
  if (isError) {
    console.error(message)
  } else {
    console.log(message)
  }
}

function run(command, args, { elevated = false } = {}) {
  if (elevated && process.platform !== 'win32') {
    const isRoot = typeof process.getuid === 'function' && process.getuid() === 0
    if (!isRoot && commandExists('sudo')) {
      return spawnSync('sudo', [command, ...args], {
        stdio: 'inherit',
        env: { ...process.env, PATH: runtimePathValue() },
      })
    }
  }

  return spawnSync(command, args, {
    stdio: 'inherit',
    env: { ...process.env, PATH: runtimePathValue() },
  })
}

function findMissingTools() {
  return requiredTools.filter((tool) => !commandExists(tool))
}

function detectManagers() {
  return packageManagers[process.platform]?.filter((manager) => commandExists(manager.command)) ?? []
}

function readToolVersions() {
  const versions = {}
  for (const tool of requiredTools) {
    if (!commandExists(tool)) {
      continue
    }
    const args = versionCommands[tool]
    const result = spawnSync(tool, args, {
      encoding: 'utf8',
      env: { ...process.env, PATH: runtimePathValue() },
    })
    const combined = `${result.stdout ?? ''}\n${result.stderr ?? ''}`.trim()
    versions[tool] = combined.split(/\r?\n/)[0]?.trim() ?? 'unknown'
  }
  return versions
}

function installOrUpgradeWithManager(manager, tools, mode) {
  const packages = [...new Set(tools.map((tool) => manager.packages[tool]).filter(Boolean))]
  if (!packages.length) {
    return { attempted: false, ok: true }
  }

  if (manager.refresh?.length) {
    const refreshResult = run(manager.command, manager.refresh, { elevated: process.platform === 'linux' })
    if (refreshResult.status !== 0) {
      return { attempted: true, ok: false }
    }
  }

  const commandArgs = mode === 'update' ? manager.upgrade ?? manager.install : manager.install
  const installResult = run(manager.command, [...commandArgs, ...packages], { elevated: process.platform === 'linux' })
  return { attempted: true, ok: installResult.status === 0 }
}

function nucleiAssetName(versionTag) {
  const platform = process.platform === 'darwin' ? 'macOS' : process.platform
  const arch = process.arch === 'x64' ? 'amd64' : process.arch === 'arm64' ? 'arm64' : process.arch
  if (platform !== 'linux' && platform !== 'macOS') {
    return null
  }
  return `nuclei_${versionTag.replace(/^v/, '')}_${platform}_${arch}.zip`
}

function bundledNucleiArchiveCandidates(assetName) {
  const assetsDirs = runtimeToolsDirCandidates().map((dir) => path.join(dir, 'assets'))
  return [
    ...assetsDirs.map((dir) => path.join(dir, assetName)),
    ...assetsDirs.map((dir) => path.join(dir, 'nuclei.zip')),
  ]
}

async function firstExistingPath(paths) {
  for (const candidate of paths) {
    try {
      await access(candidate)
      return candidate
    } catch {
      // try next candidate
    }
  }
  return null
}

async function findBundledNucleiArchive() {
  for (const dir of runtimeToolsDirCandidates().map((candidate) => path.join(candidate, 'assets'))) {
    try {
      const entries = await readdir(dir)
      const match = entries
        .filter((entry) => /^nuclei_.*\.(zip)$/i.test(entry) || entry === 'nuclei.zip')
        .sort()
        .at(-1)
      if (match) {
        return path.join(dir, match)
      }
    } catch {
      // ignore missing assets directories
    }
  }
  return null
}

async function extractNucleiArchive(zipPath) {
  await mkdir(projectBinDir(), { recursive: true })
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'nis2-guardian-nuclei-'))
  const unzipResult = spawnSync('unzip', ['-o', zipPath, '-d', tempDir], {
    stdio: 'inherit',
    env: { ...process.env, PATH: runtimePathValue() },
  })
  if (unzipResult.status !== 0) {
    await rm(tempDir, { recursive: true, force: true })
    return false
  }

  const extractedFiles = await readdir(tempDir)
  if (!extractedFiles.includes('nuclei')) {
    await rm(tempDir, { recursive: true, force: true })
    return false
  }

  const targetPath = path.join(projectBinDir(), 'nuclei')
  try {
    await rename(path.join(tempDir, 'nuclei'), targetPath)
  } catch (error) {
    if (!error || error.code !== 'EXDEV') {
      await rm(tempDir, { recursive: true, force: true })
      throw error
    }
    await copyFile(path.join(tempDir, 'nuclei'), targetPath)
  }
  await chmod(targetPath, 0o755)
  await rm(tempDir, { recursive: true, force: true })
  return true
}

async function installLocalNuclei() {
  if (process.platform !== 'linux' && process.platform !== 'darwin') {
    return false
  }

  const genericBundledArchive = await findBundledNucleiArchive()
  if (genericBundledArchive) {
    return extractNucleiArchive(genericBundledArchive)
  }

  const releaseResponse = await fetch('https://api.github.com/repos/projectdiscovery/nuclei/releases/latest', {
    headers: { 'user-agent': 'nis2-guardian-runtime' },
  })
  if (!releaseResponse.ok) {
    return false
  }

  const release = await releaseResponse.json()
  const assetName = nucleiAssetName(String(release.tag_name || ''))
  if (!assetName) {
    return false
  }

  const asset = Array.isArray(release.assets) ? release.assets.find((item) => item.name === assetName) : null
  if (!asset?.browser_download_url) {
    return false
  }

  const bundledArchive = await firstExistingPath(bundledNucleiArchiveCandidates(asset.name))
  if (bundledArchive) {
    return extractNucleiArchive(bundledArchive)
  }

  await mkdir(projectBinDir(), { recursive: true })
  await mkdir(path.join(runtimeToolsDirCandidates()[0] || path.join(projectRootDir(), 'runtime-tools'), 'assets'), { recursive: true })
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'nis2-guardian-nuclei-'))
  const zipPath = path.join(tempDir, asset.name)
  const zipResponse = await fetch(asset.browser_download_url, {
    headers: { 'user-agent': 'nis2-guardian-runtime' },
  })
  if (!zipResponse.ok) {
    await rm(tempDir, { recursive: true, force: true })
    return false
  }

  const buffer = Buffer.from(await zipResponse.arrayBuffer())
  await writeFile(zipPath, buffer)
  const bundledAssetPath = path.join(runtimeToolsDirCandidates()[0] || path.join(projectRootDir(), 'runtime-tools'), 'assets', asset.name)
  await copyFile(zipPath, bundledAssetPath)
  const extracted = await extractNucleiArchive(zipPath)
  await rm(tempDir, { recursive: true, force: true })
  return extracted
}

export async function ensureRuntimeDependencies(options = {}) {
  const effectiveCheckOnly = options.checkOnly ?? checkOnly
  const effectiveUpdateMode = options.updateMode ?? updateMode
  const effectiveJsonMode = options.jsonMode ?? jsonMode
  const versionState = await readVersionState()
  const beforeVersions = readToolVersions()
  let missingBefore = findMissingTools()
  const isRoot = typeof process.getuid === 'function' && process.getuid() === 0

  if (effectiveCheckOnly) {
    const missing = findMissingTools()
    if (!missing.length) {
      const nextState = { ...versionState, lastToolCheckAt: new Date().toISOString(), toolVersions: beforeVersions }
      await writeVersionState(nextState)
      if (!effectiveJsonMode) {
        output({ ok: true, message: 'NIS2 Guardian runtime tools already available.', version: nextState.currentVersion, toolVersions: beforeVersions })
      }
      return { ok: true, version: nextState.currentVersion, toolVersions: beforeVersions }
    }

    if (!effectiveJsonMode) {
      output({ ok: false, message: `Missing runtime tools: ${missing.join(', ')}`, missing }, true)
    }
    return { ok: false, missing, version: versionState.currentVersion }
  }

  if (missingBefore.includes('nuclei')) {
    await installLocalNuclei().catch(() => false)
    missingBefore = findMissingTools()
  }

  const managers = detectManagers()
  if (!managers.length) {
    const result = {
      ok: false,
      message: `No supported package manager was detected. Missing tools: ${missingBefore.join(', ') || 'none'}`,
      missing: missingBefore,
    }
    if (!effectiveJsonMode) {
      output(result, true)
    }
    return result
  }

  const targets = effectiveUpdateMode ? requiredTools : missingBefore
  let success = !targets.length

  if (targets.length && !(effectiveUpdateMode && process.platform === 'linux' && !isRoot)) {
    for (const manager of managers) {
      const result = installOrUpgradeWithManager(manager, targets, effectiveUpdateMode ? 'update' : 'install')
      if (result.attempted && result.ok) {
        success = true
        break
      }
    }
  }

  if ((missingBefore.includes('nuclei') || effectiveUpdateMode) && !commandExists('nuclei')) {
    const localNucleiInstalled = await installLocalNuclei()
    if (localNucleiInstalled) {
      success = true
    }
  }

  const missingAfter = findMissingTools()
  const afterVersions = readToolVersions()
  if (!missingAfter.length) {
    success = true
  }
  const versionsChanged = requiredTools.some((tool) => (beforeVersions[tool] ?? null) !== (afterVersions[tool] ?? null))
  const installRecoveredMissing = missingBefore.length > missingAfter.length

  const nextState = {
    ...versionState,
    lastToolCheckAt: new Date().toISOString(),
    toolVersions: afterVersions,
    currentVersion: versionState.currentVersion,
    lastToolUpdateAt: versionState.lastToolUpdateAt,
  }

  if ((versionsChanged || installRecoveredMissing) && success && !missingAfter.length) {
    nextState.currentVersion = bumpPatch(versionState.currentVersion)
    nextState.lastToolUpdateAt = new Date().toISOString()
  }

  await writeVersionState(nextState)

  if (!success || missingAfter.length) {
    const result = {
      ok: false,
      message: `Missing runtime tools after ${effectiveUpdateMode ? 'update' : 'install'} attempt: ${missingAfter.join(', ')}`,
      missing: missingAfter,
      version: nextState.currentVersion,
      toolVersions: afterVersions,
    }
    if (!effectiveJsonMode) {
      output(result, true)
    }
    return result
  }

  const result = {
    ok: true,
    message: versionsChanged || installRecoveredMissing
      ? `Runtime tools ${effectiveUpdateMode ? 'updated' : 'installed'} successfully. Version is now ${nextState.currentVersion}.`
      : `Runtime tools already up to date. Current version is ${nextState.currentVersion}.`,
    version: nextState.currentVersion,
    toolVersions: afterVersions,
    updated: versionsChanged || installRecoveredMissing,
  }
  if (!effectiveJsonMode) {
    output(result)
  }
  return result
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  ensureRuntimeDependencies().then((result) => {
    process.exit(result.ok ? 0 : 1)
  }).catch(async (error) => {
    const versionState = await readVersionState()
    output({
      ok: false,
      message: error instanceof Error ? error.message : String(error),
      version: versionState.currentVersion,
    }, true)
    process.exit(1)
  })
}
