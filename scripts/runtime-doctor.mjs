#!/usr/bin/env node
import path from 'node:path'
import { access, readdir } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import {
  commandExists,
  resolveBundledCommand,
  resolveOnionClawDirCandidates,
  runtimePathValue,
  runtimeToolsDirCandidates,
} from './runtime-paths.mjs'

const jsonMode = process.argv.includes('--json')
const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

const checks = [
  { key: 'tor', required: true, description: 'Tor daemon for dark-web and .onion routing' },
  { key: 'python3', required: true, description: 'Python runtime used by OnionClaw helpers' },
  { key: 'nmap', required: true, description: 'Network discovery and port scanning' },
  { key: 'curl', required: process.platform !== 'win32', description: 'HTTP probing and fetch operations' },
  { key: 'openssl', required: process.platform !== 'win32', description: 'TLS and certificate inspection' },
  { key: 'nuclei', required: true, description: 'Template-based vulnerability detection' },
  { key: 'nikto', required: process.platform !== 'win32', description: 'Web server misconfiguration checks' },
  { key: 'unzip', required: false, description: 'Only needed when downloading portable nuclei bundles' },
]

async function resolveOnionClawDir() {
  for (const candidate of resolveOnionClawDirCandidates()) {
    try {
      await access(path.join(candidate, 'check_tor.py'))
      return candidate
    } catch {
      // try next location
    }
  }
  return null
}

async function fileExists(filePath) {
  try {
    await access(filePath)
    return true
  } catch {
    return false
  }
}

async function findBundledNucleiArchive() {
  for (const dir of runtimeToolsDirCandidates().map((candidate) => path.join(candidate, 'assets'))) {
    try {
      const files = await readdir(dir)
      const match = files.find((file) => /^nuclei_.*\.zip$/i.test(file) || file === 'nuclei.zip')
      if (match) {
        return path.join(dir, match)
      }
    } catch {
      // try next candidate
    }
  }
  return null
}

async function main() {
  const bundledNucleiArchive = await findBundledNucleiArchive()
  const toolResults = checks.map((check) => {
    const bundledPath = resolveBundledCommand(check.key)
    const available = bundledPath
      ? true
      : check.key === 'nuclei' && bundledNucleiArchive
        ? true
        : commandExists(check.key)
    return {
      tool: check.key,
      required: check.required,
      available,
      bundled: Boolean(bundledPath) || (check.key === 'nuclei' && Boolean(bundledNucleiArchive)),
      resolvedPath: bundledPath || (check.key === 'nuclei' ? bundledNucleiArchive : null),
      description: check.description,
    }
  })

  const onionClawDir = await resolveOnionClawDir()
  const onionClawVendorReady = onionClawDir
    ? await fileExists(path.join(onionClawDir, 'vendor', 'requests', '__init__.py'))
    : false
  const torGeoIpReady = (await Promise.all(
    runtimeToolsDirCandidates().map(async (dir) => (
      await fileExists(path.join(dir, 'share', 'tor', 'geoip'))
        && await fileExists(path.join(dir, 'share', 'tor', 'geoip6'))
    )),
  )).some(Boolean)
  const missingRequired = toolResults.filter((item) => item.required && !item.available).map((item) => item.tool)

  const payload = {
    ok: missingRequired.length === 0 && Boolean(onionClawDir),
    appRoot: rootDir,
    runtimeToolsDirs: runtimeToolsDirCandidates(),
    runtimePath: runtimePathValue(),
    onionClawDir,
    onionClawVendorReady,
    torGeoIpReady,
    checks: toolResults,
    missingRequired: [
      ...(onionClawDir ? [] : ['onionclaw']),
      ...(onionClawVendorReady ? [] : ['onionclaw-python-deps']),
      ...missingRequired,
    ],
    notes: [
      process.platform === 'win32'
        ? 'Windows builds use bundled or native fallbacks for HTTP/TLS/web checks; nmap and nuclei remain the primary external scan engines.'
        : 'Core scans require nmap, curl, openssl, nuclei, and nikto.',
      'Credential surveillance requires Tor, python3, and the OnionClaw helper scripts.',
      'Bundled runtime tools are preferred over system-wide binaries when present.',
    ],
  }

  if (jsonMode) {
    console.log(JSON.stringify(payload, null, 2))
    return
  }

  console.log(`NIS2 Guardian runtime doctor: ${payload.ok ? 'ready' : 'missing dependencies'}`)
  console.log(`App root: ${payload.appRoot}`)
  console.log(`Bundled runtime dirs: ${payload.runtimeToolsDirs.join(', ') || 'none'}`)
  console.log(`OnionClaw: ${payload.onionClawDir || 'missing'}`)
  for (const result of toolResults) {
    const mode = result.available ? (result.bundled ? 'bundled' : 'system') : 'missing'
    console.log(`- ${result.tool}: ${mode}`)
  }
  if (payload.missingRequired.length) {
    console.log(`Missing required items: ${payload.missingRequired.join(', ')}`)
  }
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error)
  if (jsonMode) {
    console.log(JSON.stringify({ ok: false, error: message }))
  } else {
    console.error(message)
  }
  process.exit(1)
})
