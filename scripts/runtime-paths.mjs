import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { accessSync, constants } from 'node:fs'
import { fileURLToPath } from 'node:url'

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const userBinDirs = [path.join(os.homedir(), '.local', 'bin'), path.join(os.homedir(), 'bin')]

export function runtimePlatformSlug() {
  return `${process.platform}-${process.arch}`
}

function unique(values) {
  return [...new Set(values.filter(Boolean).map((value) => path.normalize(String(value))))]
}

export function projectRootDir() {
  return rootDir
}

export function runtimeHomeDir() {
  return process.env.NIS2_GUARDIAN_HOME || rootDir
}

export function runtimeToolsDirCandidates() {
  const envDir = process.env.NIS2_GUARDIAN_RUNTIME_TOOLS_DIR
  const resourcesDir = typeof process.resourcesPath === 'string' ? process.resourcesPath : null
  const platformSlug = runtimePlatformSlug()
  return unique([
    envDir ? path.join(envDir, platformSlug) : null,
    envDir,
    resourcesDir ? path.join(resourcesDir, 'runtime-tools', platformSlug) : null,
    resourcesDir ? path.join(resourcesDir, 'runtime-tools') : null,
    path.join(rootDir, 'runtime-tools', platformSlug),
    path.join(rootDir, 'runtime-tools'),
    path.join(runtimeHomeDir(), 'runtime-tools', platformSlug),
    path.join(runtimeHomeDir(), 'runtime-tools'),
  ])
}

export function runtimeToolsBinDirCandidates() {
  return unique([
    ...runtimeToolsDirCandidates().map((dir) => path.join(dir, 'bin')),
    ...userBinDirs,
  ])
}

export function runtimePathValue() {
  return [...runtimeToolsBinDirCandidates(), process.env.PATH ?? ''].filter(Boolean).join(path.delimiter)
}

function executableCandidates(command) {
  if (process.platform === 'win32' && command === 'python3') {
    return ['python3.exe', 'python.exe', path.join('python', 'python.exe'), 'python3.cmd', 'python.cmd', command]
  }
  if (process.platform === 'win32' && command === 'nmap') {
    return ['nmap.exe', path.join('nmap', 'nmap.exe'), command]
  }
  if (process.platform === 'win32' && command === 'tor') {
    return ['tor.exe', path.join('tor', 'tor.exe'), command]
  }
  if (process.platform === 'win32' && command === 'nuclei') {
    return ['nuclei.exe', path.join('nuclei', 'nuclei.exe'), command]
  }
  if (process.platform === 'win32' && !command.endsWith('.exe')) {
    return [`${command}.exe`, `${command}.cmd`, `${command}.bat`, command]
  }
  return [command]
}

function isExecutable(filePath) {
  try {
    accessSync(filePath, constants.X_OK)
    return true
  } catch {
    return false
  }
}

export function resolveBundledCommand(command) {
  for (const dir of runtimeToolsBinDirCandidates()) {
    for (const candidate of executableCandidates(command)) {
      const absolutePath = path.join(dir, candidate)
      if (isExecutable(absolutePath)) {
        return absolutePath
      }
    }
  }
  return null
}

export function commandExists(command) {
  if (resolveBundledCommand(command)) {
    return true
  }
  const probe = process.platform === 'win32' ? 'where' : 'which'
  const result = spawnSync(probe, [command], {
    stdio: 'ignore',
    env: { ...process.env, PATH: runtimePathValue() },
  })
  return result.status === 0
}

export function resolveOnionClawDirCandidates() {
  const envDir = process.env.NIS2_GUARDIAN_ONIONCLAW_DIR
  return unique([
    envDir,
    ...runtimeToolsDirCandidates().map((dir) => path.join(dir, 'onionclaw')),
  ])
}
