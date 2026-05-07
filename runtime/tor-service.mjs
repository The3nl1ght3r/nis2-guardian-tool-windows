import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { access, mkdir, writeFile } from 'node:fs/promises'
import { runtimeToolsDirCandidates, resolveBundledCommand, runtimePathValue } from '../scripts/runtime-paths.mjs'

const torHost = process.env.TOR_SOCKS_HOST || '127.0.0.1'
const torSocksPort = Number(process.env.TOR_SOCKS_PORT || 9050)
const torControlHost = process.env.TOR_CONTROL_HOST || '127.0.0.1'
const torControlPort = Number(process.env.TOR_CONTROL_PORT || 9051)

let torProcess = null
let torStartupPromise = null

function runtimeHome(homeDir) {
  return homeDir || process.env.NIS2_GUARDIAN_HOME || path.join(os.homedir(), '.nis2-guardian')
}

function probePort(host, port, timeoutMs = 1200) {
  return new Promise((resolve) => {
    const socket = new net.Socket()
    let settled = false

    const finalize = (value) => {
      if (settled) {
        return
      }
      settled = true
      socket.destroy()
      resolve(value)
    }

    socket.setTimeout(timeoutMs)
    socket.once('connect', () => finalize(true))
    socket.once('timeout', () => finalize(false))
    socket.once('error', () => finalize(false))
    socket.connect(port, host)
  })
}

async function torIsReady() {
  const [socksReady, controlReady] = await Promise.all([
    probePort(torHost, torSocksPort),
    probePort(torControlHost, torControlPort),
  ])
  return socksReady && controlReady
}

async function waitForTorReady(timeoutMs = 25_000) {
  const startedAt = Date.now()
  while (Date.now() - startedAt < timeoutMs) {
    if (await torIsReady()) {
      return true
    }
    await new Promise((resolve) => setTimeout(resolve, 500))
  }
  return false
}

async function ensureTorBinary() {
  const bundled = resolveBundledCommand('tor')
  if (bundled) {
    return bundled
  }

  for (const candidate of ['/usr/sbin/tor', '/usr/bin/tor']) {
    try {
      await access(candidate)
      return candidate
    } catch {
      // try next location
    }
  }

  return 'tor'
}

async function resolveBundledGeoIpFiles() {
  for (const dir of runtimeToolsDirCandidates()) {
    for (const candidate of [
      { geoip: path.join(dir, 'share', 'tor', 'geoip'), geoip6: path.join(dir, 'share', 'tor', 'geoip6') },
      { geoip: path.join(dir, 'bin', 'geoip'), geoip6: path.join(dir, 'bin', 'geoip6') },
      { geoip: path.join(dir, 'bin', 'tor', 'geoip'), geoip6: path.join(dir, 'bin', 'tor', 'geoip6') },
      { geoip: path.join(dir, 'bin', 'tor', 'data', 'geoip'), geoip6: path.join(dir, 'bin', 'tor', 'data', 'geoip6') },
      { geoip: path.join(dir, 'geoip'), geoip6: path.join(dir, 'geoip6') },
    ]) {
      try {
        await access(candidate.geoip)
        await access(candidate.geoip6)
        return candidate
      } catch {
        // try next candidate
      }
    }
  }
  return null
}

async function spawnManagedTor(homeDir) {
  const baseDir = path.join(runtimeHome(homeDir), 'tor')
  const dataDir = path.join(baseDir, 'data')
  const logFile = path.join(baseDir, 'tor.log')
  const torrcPath = path.join(baseDir, 'torrc')
  const bundledGeoIp = await resolveBundledGeoIpFiles()

  await mkdir(dataDir, { recursive: true })
  await writeFile(
    torrcPath,
    [
      `SocksPort ${torHost}:${torSocksPort}`,
      `ControlPort ${torControlHost}:${torControlPort}`,
      'CookieAuthentication 1',
      `DataDirectory ${dataDir}`,
      `Log notice file ${logFile}`,
      'AvoidDiskWrites 1',
      'ClientOnly 1',
    ].concat(
      bundledGeoIp
        ? [
            `GeoIPFile ${bundledGeoIp.geoip}`,
            `GeoIPv6File ${bundledGeoIp.geoip6}`,
          ]
        : [],
    ).join('\n') + '\n',
    'utf8',
  )

  process.env.TOR_SOCKS_HOST = torHost
  process.env.TOR_SOCKS_PORT = String(torSocksPort)
  process.env.TOR_CONTROL_HOST = torControlHost
  process.env.TOR_CONTROL_PORT = String(torControlPort)
  process.env.TOR_DATA_DIR = dataDir

  const torCommand = await ensureTorBinary()
  torProcess = spawn(torCommand, ['-f', torrcPath], {
    stdio: 'ignore',
    detached: false,
    env: {
      ...process.env,
      PATH: runtimePathValue(),
    },
  })

  torProcess.once('exit', () => {
    torProcess = null
    torStartupPromise = null
  })

  const ready = await waitForTorReady()
  if (!ready) {
    torProcess.kill('SIGTERM')
    torProcess = null
    throw new Error('Managed Tor did not become ready on 127.0.0.1:9050/9051.')
  }

  return {
    mode: 'managed',
    socksHost: torHost,
    socksPort: torSocksPort,
    controlHost: torControlHost,
    controlPort: torControlPort,
    dataDir,
  }
}

export async function ensureTorService(options = {}) {
  const homeDir = options.homeDir

  process.env.TOR_SOCKS_HOST = torHost
  process.env.TOR_SOCKS_PORT = String(torSocksPort)
  process.env.TOR_CONTROL_HOST = torControlHost
  process.env.TOR_CONTROL_PORT = String(torControlPort)

  if (await torIsReady()) {
    return {
      mode: 'external',
      socksHost: torHost,
      socksPort: torSocksPort,
      controlHost: torControlHost,
      controlPort: torControlPort,
    }
  }

  if (!torStartupPromise) {
    torStartupPromise = spawnManagedTor(homeDir).finally(() => {
      torStartupPromise = null
    })
  }

  return torStartupPromise
}
