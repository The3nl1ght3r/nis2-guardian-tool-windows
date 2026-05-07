import { spawn } from 'node:child_process'
import http from 'node:http'
import https from 'node:https'
import tls from 'node:tls'
import { commandExists, resolveBundledCommand, runtimePathValue } from '../scripts/runtime-paths.mjs'

const COMMON_HTTP_PORTS = new Set([80, 81, 3000, 5000, 8000, 8080, 8081, 8888, 443, 8443, 9443])
const TLS_PORTS = new Set([443, 8443, 9443])

function runProcess(command, args, { timeoutMs = 60_000, signal } = {}) {
  return new Promise((resolve) => {
    const resolvedCommand = resolveBundledCommand(command) || command
    const child = spawn(resolvedCommand, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      signal,
      env: {
        ...process.env,
        PATH: runtimePathValue(),
      },
    })
    let stdout = ''
    let stderr = ''
    let settled = false

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true
        child.kill('SIGKILL')
        resolve({ ok: false, code: null, timedOut: true, stdout, stderr, command: resolvedCommand, args })
      }
    }, timeoutMs)

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString()
    })

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString()
    })

    child.on('error', (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({
        ok: false,
        code: null,
        error,
        aborted: error?.name === 'AbortError',
        stdout,
        stderr,
        command: resolvedCommand,
        args,
      })
    })

    child.on('close', (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ ok: code === 0, code, stdout, stderr, command: resolvedCommand, args })
    })
  })
}

function rawHeadersFromObject(headers) {
  return Object.entries(headers)
    .flatMap(([key, value]) => Array.isArray(value) ? value.map((item) => [key, item]) : [[key, value]])
    .map(([key, value]) => `${key}: ${String(value)}`)
    .join('\n')
}

function nativeHttpRequest(url, { method = 'HEAD', timeoutMs = 20_000, signal } = {}) {
  return new Promise((resolve) => {
    const parsed = new URL(url)
    const transport = parsed.protocol === 'https:' ? https : http
    const request = transport.request({
      method,
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port || undefined,
      path: `${parsed.pathname}${parsed.search}`,
      rejectUnauthorized: false,
      timeout: timeoutMs,
      headers: {
        'user-agent': 'nis2-guardian-runtime',
      },
    }, (response) => {
      let body = ''
      response.setEncoding('utf8')
      response.on('data', (chunk) => {
        body += chunk
      })
      response.on('end', () => {
        resolve({
          ok: Number(response.statusCode || 0) < 500,
          statusCode: Number(response.statusCode || 0),
          headers: response.headers,
          body,
          stdout: rawHeadersFromObject(response.headers),
          stderr: '',
        })
      })
    })

    const abort = () => {
      request.destroy(new Error('Aborted'))
      resolve({ ok: false, aborted: true, stdout: '', stderr: 'Request aborted.' })
    }

    request.on('timeout', () => {
      request.destroy(new Error('Timed out'))
      resolve({ ok: false, timedOut: true, stdout: '', stderr: 'Request timed out.' })
    })
    request.on('error', (error) => {
      resolve({ ok: false, stdout: '', stderr: error.message, error })
    })
    if (signal) {
      if (signal.aborted) {
        abort()
        return
      }
      signal.addEventListener('abort', abort, { once: true })
    }
    request.end()
  })
}

function inspectTlsNative(host, port, { timeoutMs = 20_000, signal } = {}) {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host,
      port,
      servername: host,
      rejectUnauthorized: false,
    })

    let settled = false
    const finish = (payload) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(payload)
    }

    const timer = setTimeout(() => {
      finish({ ok: false, timedOut: true, authorizationError: 'TLS handshake timed out.' })
    }, timeoutMs)

    const abort = () => {
      clearTimeout(timer)
      finish({ ok: false, aborted: true, authorizationError: 'TLS handshake aborted.' })
    }

    socket.once('secureConnect', () => {
      clearTimeout(timer)
      const certificate = socket.getPeerCertificate(true)
      finish({
        ok: true,
        authorized: socket.authorized,
        authorizationError: socket.authorizationError || null,
        certificate,
      })
    })
    socket.once('error', (error) => {
      clearTimeout(timer)
      finish({ ok: false, authorizationError: error.message, error })
    })

    if (signal) {
      if (signal.aborted) {
        abort()
        return
      }
      signal.addEventListener('abort', abort, { once: true })
    }
  })
}

function summarizeTlsNative(result, host, port) {
  if (!result || result.authorized) {
    return []
  }

  return [
    makeFinding({
      title: 'TLS certificate validation issue',
      asset: host,
      port: `${port}/tcp`,
      severity: 'High',
      summary: result.authorizationError
        ? `TLS validation on ${host}:${port} reported: ${result.authorizationError}.`
        : `TLS validation on ${host}:${port} reported a certificate problem.`,
      remediation: 'Replace the certificate with a trusted chain and validate expiry during deployment.',
    }),
  ]
}

async function runNiktoFallback(url, host, port, signal) {
  const findings = []
  const probePaths = [
    '/robots.txt',
    '/server-status',
    '/.git/HEAD',
    '/.env',
    '/phpinfo.php',
  ]

  for (const candidatePath of probePaths) {
    if (signal?.aborted) {
      return findings
    }
    const probe = await nativeHttpRequest(new URL(candidatePath, url).toString(), {
      method: 'GET',
      timeoutMs: 10_000,
      signal,
    })
    if (!probe.ok || !probe.statusCode || [401, 403, 404].includes(probe.statusCode)) {
      continue
    }

    findings.push(
      makeFinding({
        title: 'Web server exposure',
        asset: host,
        port: `${port}/tcp`,
        severity: candidatePath === '/.env' || candidatePath === '/.git/HEAD' ? 'High' : 'Medium',
        summary: `${candidatePath} returned HTTP ${probe.statusCode} on ${url}.`,
        remediation: 'Review the exposed resource and restrict access or remove it from the public surface.',
      }),
    )
  }

  return findings
}

function parsePortList(rawPorts) {
  return rawPorts
    .split(',')
    .map((chunk) => chunk.trim())
    .filter(Boolean)
    .map((chunk) => {
      const [port, state, proto, owner, service] = chunk.split('/')
      return {
        port: Number(port),
        state,
        proto,
        owner,
        service: service || 'unknown',
      }
    })
    .filter((entry) => Number.isFinite(entry.port) && entry.state === 'open')
}

function parseNmapGrepable(output) {
  const hosts = []

  for (const line of output.split('\n')) {
    if (!line.startsWith('Host: ')) continue
    const hostMatch = line.match(/^Host:\s+([^\s]+)\s+\((.*?)\)\s+Ports:\s+(.*)$/)
    if (!hostMatch) continue

    const address = hostMatch[1]
    const hostName = hostMatch[2]
    const ports = parsePortList(hostMatch[3])
    if (ports.length > 0) {
      hosts.push({ address, hostName, ports })
    }
  }

  return hosts
}

function scopeTargets(scope) {
  return scope
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => {
      const hasPortSuffix = /^[^/]+:\d+$/.test(item)
      if (!hasPortSuffix) {
        return { host: item, ports: [] }
      }

      const lastColon = item.lastIndexOf(':')
      const host = item.slice(0, lastColon).trim()
      const port = Number(item.slice(lastColon + 1))
      if (!host || !Number.isFinite(port)) {
        return { host: item, ports: [] }
      }

      return { host, ports: [port] }
    })
}

function isHttpLike(port, service = '') {
  return COMMON_HTTP_PORTS.has(port) || /http|https|ssl|ssl\/http/i.test(service)
}

function isTlsLike(port, service = '') {
  return TLS_PORTS.has(port) || /https|ssl/i.test(service)
}

function protocolFor(port, service = '') {
  return isTlsLike(port, service) ? 'https' : 'http'
}

function headerMap(rawHeaders = '') {
  const map = new Map()
  for (const line of rawHeaders.split(/\r?\n/)) {
    const idx = line.indexOf(':')
    if (idx === -1) continue
    map.set(line.slice(0, idx).trim().toLowerCase(), line.slice(idx + 1).trim())
  }
  return map
}

function severityForHeader(name) {
  if (name === 'strict-transport-security') return 'High'
  if (name === 'content-security-policy') return 'Medium'
  if (name === 'x-frame-options') return 'Medium'
  return 'Low'
}

function makeFinding({ title, asset, port, severity, status = 'Open', summary, remediation }) {
  return {
    id: `${title}|${asset}|${port}`,
    title,
    asset,
    port,
    severity,
    status,
    firstSeen: new Date().toISOString().slice(0, 10),
    lastSeen: new Date().toISOString().slice(0, 10),
    summary,
    remediation,
  }
}

function summarizeHeaders(url, headersText, host, port) {
  const headers = headerMap(headersText)
  const findings = []

  if (headers.has('server')) {
    findings.push(
      makeFinding({
        title: 'Server header exposed',
        asset: host,
        port: `${port}/tcp`,
        severity: 'Low',
        summary: `The HTTP service at ${url} reveals a server header.`,
        remediation: 'Suppress or normalize server banners at the reverse proxy or application layer.',
      }),
    )
  }

  for (const header of ['strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options']) {
    if (!headers.has(header)) {
      findings.push(
        makeFinding({
          title: `${header.toUpperCase()} missing`,
          asset: host,
          port: `${port}/tcp`,
          severity: severityForHeader(header),
          summary: `Security header ${header} was not returned by ${url}.`,
          remediation: 'Add the missing security header at the application or reverse proxy layer.',
        }),
      )
    }
  }

  return findings
}

function summarizeTls(output, host, port) {
  const findings = []
  const text = output.toLowerCase()

  if (text.includes('verification error') || text.includes('verify return code: 20') || text.includes('self signed')) {
    findings.push(
      makeFinding({
        title: 'TLS certificate validation issue',
        asset: host,
        port: `${port}/tcp`,
        severity: 'High',
        summary: `TLS validation on ${host}:${port} reported a certificate problem.`,
        remediation: 'Replace the certificate with a trusted chain and validate expiry during deployment.',
      }),
    )
  }

  return findings
}

function summarizeNikto(output, host, port) {
  const findings = []
  const lines = output.split(/\r?\n/).filter((line) => line.trim().startsWith('+'))
  for (const line of lines.slice(0, 12)) {
    const lower = line.toLowerCase()
    let severity = 'Low'
    if (lower.includes('x-frame-options') || lower.includes('csp') || lower.includes('cookie') || lower.includes('tls')) {
      severity = 'Medium'
    }
    findings.push(
      makeFinding({
        title: 'Web server exposure',
        asset: host,
        port: `${port}/tcp`,
        severity,
        summary: line.replace(/^\+\s*/, '').slice(0, 180),
        remediation: 'Review the exposed condition and reduce banner, header, or path exposure.',
      }),
    )
  }
  return findings
}

function parseNuclei(output, host, port, protocol) {
  const findings = []
  for (const line of output.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || !trimmed.startsWith('{')) continue
    try {
      const item = JSON.parse(trimmed)
      const info = item.info ?? {}
      const severity = String(info.severity || 'medium').replace(/^./, (c) => c.toUpperCase())
      findings.push(
        makeFinding({
          title: info.name || item['template-id'] || 'Template match',
          asset: host,
          port: `${port}/tcp`,
          severity: ['Critical', 'High', 'Medium', 'Low'].includes(severity) ? severity : 'Medium',
          summary: item['matched-at'] ? `Template matched at ${item['matched-at']}.` : `Template matched on ${protocol}://${host}:${port}.`,
          remediation: info.remediation || info.description || 'Review the matched template and apply the recommended fix.',
        }),
      )
    } catch {
      continue
    }
  }
  return findings
}

function weightedScore(findings) {
  const weights = { Critical: 18, High: 10, Medium: 5, Low: 2 }
  const penalty = findings.reduce((sum, finding) => sum + (weights[finding.severity] || 3), 0)
  return Math.max(1, 100 - penalty)
}

export async function runScan(scope, profile, targetName, options = {}) {
  const { signal } = options
  const hasCurl = commandExists('curl')
  const hasNuclei = commandExists('nuclei')
  const hasNikto = commandExists('nikto')
  const hasOpenSsl = commandExists('openssl')
  const targets = scopeTargets(scope)
  const explicitPortsFromScope = [...new Set(targets.flatMap((entry) => entry.ports || []))]
  const explicitPortsFromOptions = String(options.ports || '')
    .split(',')
    .map((item) => Number(item.trim()))
    .filter((port) => Number.isFinite(port) && port > 0)
  const explicitPorts = [...new Set([...explicitPortsFromScope, ...explicitPortsFromOptions])]
  const nmapArgs = ['-Pn', '-n', '--open', '-sT', '-sV', '-oG', '-']

  if (explicitPorts.length > 0) {
    nmapArgs.push('-p', explicitPorts.join(','))
  } else if (profile === 'Quick') {
    nmapArgs.push('--top-ports', '50')
  } else if (profile === 'Balanced') {
    nmapArgs.push('--top-ports', '200')
  } else {
    nmapArgs.push('-p-', '--max-retries', '1', '--host-timeout', '8m')
  }

  const nmap = await runProcess(
    'nmap',
    [...nmapArgs, ...targets.map((entry) => entry.host)],
    {
    timeoutMs: profile === 'Deep' ? 900_000 : 360_000,
    signal,
    },
  )

  if (nmap.aborted) {
    throw new Error('Scan stopped')
  }

  if (!nmap.ok && !nmap.stdout) {
    throw new Error(nmap.stderr || 'nmap failed')
  }

  const discovered = parseNmapGrepable(nmap.stdout)
  const findings = []
  const scannedHosts = discovered.length || targets.length
  let openPorts = 0

  for (const host of discovered) {
    for (const portEntry of host.ports) {
      openPorts += 1
      const protocol = protocolFor(portEntry.port, portEntry.service)
      const url = `${protocol}://${host.address}:${portEntry.port}`

      if (isHttpLike(portEntry.port, portEntry.service)) {
        const curl = hasCurl
          ? await runProcess('curl', ['-skI', '--max-time', '12', url], { timeoutMs: 20_000, signal })
          : await nativeHttpRequest(url, { method: 'HEAD', timeoutMs: 20_000, signal })
        if (curl.aborted) {
          throw new Error('Scan stopped')
        }
        if (curl.ok && curl.stdout) {
          findings.push(...summarizeHeaders(url, curl.stdout, host.address, portEntry.port))
        }

        if (profile !== 'Quick' && hasNuclei) {
          const nuclei = await runProcess('nuclei', ['-u', url, '-silent', '-jsonl', '-severity', 'low,medium,high,critical'], {
            timeoutMs: profile === 'Deep' ? 300_000 : 120_000,
            signal,
          })
          if (nuclei.aborted) {
            throw new Error('Scan stopped')
          }
          if (nuclei.stdout) {
            findings.push(...parseNuclei(nuclei.stdout, host.address, portEntry.port, protocol))
          }
        }

        if (profile === 'Deep') {
          if (hasNikto) {
            const nikto = await runProcess('nikto', ['-h', url, '-nointeractive'], { timeoutMs: 180_000, signal })
            if (nikto.aborted) {
              throw new Error('Scan stopped')
            }
            if (nikto.stdout) {
              findings.push(...summarizeNikto(nikto.stdout, host.address, portEntry.port))
            }
          } else {
            findings.push(...await runNiktoFallback(url, host.address, portEntry.port, signal))
          }
        }
      }

      if (isTlsLike(portEntry.port, portEntry.service)) {
        if (hasOpenSsl) {
          const openssl = await runProcess(
            'openssl',
            ['s_client', '-connect', `${host.address}:${portEntry.port}`, '-servername', host.address, '-brief', '-ign_eof'],
            { timeoutMs: 20_000, signal },
          )
          if (openssl.aborted) {
            throw new Error('Scan stopped')
          }
          if (openssl.stdout || openssl.stderr) {
            findings.push(...summarizeTls(`${openssl.stdout}\n${openssl.stderr}`, host.address, portEntry.port))
          }
        } else {
          const tlsResult = await inspectTlsNative(host.address, portEntry.port, { timeoutMs: 20_000, signal })
          if (tlsResult.aborted) {
            throw new Error('Scan stopped')
          }
          findings.push(...summarizeTlsNative(tlsResult, host.address, portEntry.port))
        }
      }
    }
  }

  const score = weightedScore(findings)
  const duration = profile === 'Deep' ? '31m' : profile === 'Balanced' ? '18m' : '9m'

  return {
    target: targetName,
    scope,
    profile,
    scannedHosts,
    openPorts,
    score,
    duration,
    findings,
  }
}
