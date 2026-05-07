#!/usr/bin/env node
import { mkdir, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const action = process.argv[2] === 'remove' ? 'remove' : 'install'
const serviceName = 'nis2-guardian'
const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const nodeExec = process.execPath
const serverPath = path.join(rootDir, 'runtime', 'server.mjs')
const isPackagedElectron = Boolean(process.versions.electron) && !process.argv.includes(fileURLToPath(import.meta.url))
const serviceWorkingDir = isPackagedElectron ? path.dirname(process.execPath) : rootDir
const serviceExecArgs = isPackagedElectron
  ? [process.execPath, '--guardian-background-service']
  : [nodeExec, serverPath]
const packagedRuntimeHome = process.platform === 'linux'
  ? path.join(os.homedir(), '.config', 'nis2-guardian', 'guardian-runtime')
  : rootDir
const preferredDistDir = path.join(rootDir, 'dist-build-codex')
const fallbackDistDir = path.join(rootDir, 'dist-build-local')
const serviceDistDir = process.env.NIS2_GUARDIAN_DIST_DIR || preferredDistDir || fallbackDistDir

function runtimeHomeDir() {
  if (process.env.NIS2_GUARDIAN_HOME) {
    return process.env.NIS2_GUARDIAN_HOME
  }
  if (isPackagedElectron) {
    return packagedRuntimeHome
  }
  return rootDir
}

function runtimePath() {
  return [
    path.join(runtimeHomeDir(), 'runtime-tools', 'bin'),
    path.join(os.homedir(), '.local', 'bin'),
    path.join(os.homedir(), 'bin'),
    process.env.PATH ?? '',
  ].join(path.delimiter)
}

function run(command, args, elevated = false) {
  if (elevated && process.platform !== 'win32') {
    const isRoot = typeof process.getuid === 'function' && process.getuid() === 0
    if (!isRoot) {
      return spawnSync('sudo', [command, ...args], { stdio: 'inherit' })
    }
  }
  return spawnSync(command, args, { stdio: 'inherit' })
}

async function installLinux() {
  const isRoot = typeof process.getuid === 'function' && process.getuid() === 0
  const userMode = !isRoot
  const unitPath = userMode
    ? path.join(os.homedir(), '.config', 'systemd', 'user', `${serviceName}.service`)
    : `/etc/systemd/system/${serviceName}.service`
  const unit = `[Unit]
Description=NIS2 Guardian Local Runtime
After=network.target

[Service]
Type=simple
WorkingDirectory=${serviceWorkingDir}
ExecStart=${serviceExecArgs.join(' ')}
Restart=always
RestartSec=5
Environment=NIS2_GUARDIAN_PORT=8787
Environment=NIS2_GUARDIAN_DIST_DIR=${serviceDistDir}
Environment=NIS2_GUARDIAN_HOME=${runtimeHomeDir()}
Environment=PATH=${runtimePath()}
EnvironmentFile=-${path.join(os.homedir(), '.config', 'nis2-guardian', 'auth.env')}

[Install]
WantedBy=multi-user.target
`
  if (userMode) {
    await mkdir(path.dirname(unitPath), { recursive: true })
    await writeFile(unitPath, unit.replace('WantedBy=multi-user.target', 'WantedBy=default.target'))
    run('systemctl', ['--user', 'daemon-reload'])
    run('systemctl', ['--user', 'enable', '--now', serviceName])
    return
  }
  await writeFile('/tmp/nis2-guardian.service', unit)
  run('cp', ['/tmp/nis2-guardian.service', unitPath], true)
  run('systemctl', ['daemon-reload'], true)
  run('systemctl', ['enable', '--now', serviceName], true)
}

async function removeLinux() {
  const userUnitPath = path.join(os.homedir(), '.config', 'systemd', 'user', `${serviceName}.service`)
  const isRoot = typeof process.getuid === 'function' && process.getuid() === 0
  if (!isRoot) {
    run('systemctl', ['--user', 'disable', '--now', serviceName])
    await rm(userUnitPath, { force: true })
    run('systemctl', ['--user', 'daemon-reload'])
    return
  }
  run('systemctl', ['disable', '--now', serviceName], true)
  await rm(`/etc/systemd/system/${serviceName}.service`, { force: true })
  run('systemctl', ['daemon-reload'], true)
}

async function installMac() {
  const launchAgentsDir = path.join(os.homedir(), 'Library', 'LaunchAgents')
  const plistPath = path.join(launchAgentsDir, `com.local.${serviceName}.plist`)
  const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>com.local.${serviceName}</string>
    <key>ProgramArguments</key>
    <array>
      <string>${nodeExec}</string>
      <string>${serverPath}</string>
    </array>
    <key>WorkingDirectory</key>
    <string>${rootDir}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>EnvironmentVariables</key>
    <dict>
      <key>NIS2_GUARDIAN_PORT</key>
      <string>8787</string>
    </dict>
  </dict>
</plist>
`
  await mkdir(launchAgentsDir, { recursive: true })
  await writeFile(plistPath, plist)
  run('launchctl', ['unload', plistPath])
  run('launchctl', ['load', plistPath])
}

async function removeMac() {
  const plistPath = path.join(os.homedir(), 'Library', 'LaunchAgents', `com.local.${serviceName}.plist`)
  run('launchctl', ['unload', plistPath])
  await rm(plistPath, { force: true })
}

async function installWindows() {
  const taskName = 'NIS2 Guardian Runtime'
  const command = `"${nodeExec}" "${serverPath}"`
  run('schtasks', ['/Create', '/SC', 'ONLOGON', '/TN', taskName, '/TR', command, '/F'])
  run('schtasks', ['/Run', '/TN', taskName])
}

async function removeWindows() {
  run('schtasks', ['/Delete', '/TN', 'NIS2 Guardian Runtime', '/F'])
}

export async function installAutostartService() {
  const previousArg = process.argv[2]
  process.argv[2] = 'install'
  if (process.platform === 'linux') {
    await installLinux()
    process.argv[2] = previousArg
    return
  }
  if (process.platform === 'darwin') {
    await installMac()
    process.argv[2] = previousArg
    return
  }
  if (process.platform === 'win32') {
    await installWindows()
    process.argv[2] = previousArg
    return
  }
  process.argv[2] = previousArg
  throw new Error(`Unsupported platform: ${process.platform}`)
}

export async function removeAutostartService() {
  const previousArg = process.argv[2]
  process.argv[2] = 'remove'
  if (process.platform === 'linux') {
    await removeLinux()
    process.argv[2] = previousArg
    return
  }
  if (process.platform === 'darwin') {
    await removeMac()
    process.argv[2] = previousArg
    return
  }
  if (process.platform === 'win32') {
    await removeWindows()
    process.argv[2] = previousArg
    return
  }
  process.argv[2] = previousArg
  throw new Error(`Unsupported platform: ${process.platform}`)
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const runner = action === 'remove' ? removeAutostartService : installAutostartService
  runner().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error))
    process.exit(1)
  })
}
