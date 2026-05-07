import { createServer } from 'node:http'
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'
import { runScan } from './scanner.mjs'
import { normalizeThreatIntelState, normalizeWatchlistEntries, refreshThreatIntel, shouldRefreshThreatIntel } from './threat-intel.mjs'
import { normalizeCredentialSurveillanceState, normalizeWatchTerms, refreshCredentialSurveillance, shouldRefreshCredentialSurveillance } from './credential-surveillance.mjs'
import { ensureTorService } from './tor-service.mjs'
import { readVersionState } from '../scripts/versioning.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const rootDir = path.resolve(__dirname, '..')
function resolvePreferredDistDir(candidate) {
  const preferred = path.join(rootDir, 'dist-build-codex')
  const local = path.join(rootDir, 'dist-build-local')
  if (existsSync(path.join(preferred, 'index.html'))) {
    return preferred
  }
  if (candidate && existsSync(path.join(candidate, 'index.html'))) {
    return candidate
  }
  if (existsSync(path.join(local, 'index.html'))) {
    return local
  }
  return path.join(rootDir, 'dist-build')
}

let distDir = resolvePreferredDistDir(process.env.NIS2_GUARDIAN_DIST_DIR)
let dataDir = path.join(process.env.NIS2_GUARDIAN_HOME || rootDir, 'runtime-data')
let stateFile = path.join(dataDir, 'state.json')
let port = Number(process.env.NIS2_GUARDIAN_PORT || 8787)

const targetsSeed = [
  { id: 1, name: 'www.pno.systems', scope: 'www.pno.systems', ports: '', profile: 'Balanced', schedule: 'Monthly', lastRun: '2026-04-27 16:10', risk: 76, findings: 5 },
  { id: 2, name: 'Payment APIs', scope: '172.16.44.18, 172.16.44.19', ports: '443, 8443', profile: 'Deep', schedule: 'Monthly', lastRun: '2026-04-10 01:42', risk: 58, findings: 9 },
  { id: 3, name: 'Branch West', scope: '192.168.40.0/24', ports: '', profile: 'Quick', schedule: 'On-demand', lastRun: '2026-04-14 05:11', risk: 84, findings: 5 },
]

const findingsSeed = [
  {
    id: 901,
    title: 'Remote management surface exposed',
    asset: '10.24.0.12',
    port: '8443/tcp',
    severity: 'Critical',
    status: 'New',
    firstSeen: '2026-03-18',
    lastSeen: '2026-04-15',
    summary: 'Administrative access remains reachable from the scoped perimeter.',
    remediation: 'Restrict management access through segmentation and source allowlists.',
  },
  {
    id: 902,
    title: 'TLS configuration drift',
    asset: '172.16.44.19',
    port: '443/tcp',
    severity: 'High',
    status: 'Open',
    firstSeen: '2026-02-20',
    lastSeen: '2026-04-10',
    summary: 'A previously remediated service returned with weaker cryptographic configuration.',
    remediation: 'Reapply hardened cipher policy and add deployment validation before release.',
  },
  {
    id: 903,
    title: 'Legacy service fingerprint detected',
    asset: '192.168.40.44',
    port: '8080/tcp',
    severity: 'Medium',
    status: 'Fixed',
    firstSeen: '2026-01-12',
    lastSeen: '2026-03-29',
    summary: 'Outdated service version was present before the April maintenance cycle.',
    remediation: 'Keep retirement evidence attached for audit review.',
  },
  {
    id: 904,
    title: 'Unnecessary public-facing endpoint',
    asset: '10.24.0.88',
    port: '9443/tcp',
    severity: 'High',
    status: 'New',
    firstSeen: '2026-04-15',
    lastSeen: '2026-04-15',
    summary: 'A new endpoint appeared outside the approved baseline after infrastructure changes.',
    remediation: 'Review the change request and remove the endpoint or place it behind approved controls.',
  },
]

const runsSeed = [
  { id: 301, target: 'Public Perimeter', profile: 'Balanced', startedAt: '2026-04-15 03:08', duration: '18m', status: 'Completed', score: 71, newCount: 3, fixedCount: 8, reopenedCount: 1, findings: findingsSeed },
  { id: 302, target: 'Payment APIs', profile: 'Deep', startedAt: '2026-04-10 01:42', duration: '31m', status: 'Completed', score: 58, newCount: 4, fixedCount: 2, reopenedCount: 0, findings: findingsSeed },
  { id: 303, target: 'Branch West', profile: 'Quick', startedAt: '2026-04-16 06:00', duration: 'Pending', status: 'Queued', score: 84, newCount: 1, fixedCount: 5, reopenedCount: 0, findings: [] },
  { id: 304, target: 'DMZ Extensions', profile: 'Balanced', startedAt: '2026-04-16 10:12', duration: '12m', status: 'Running', score: 76, newCount: 0, fixedCount: 3, reopenedCount: 0, findings: [] },
]

let state = {
  targets: targetsSeed,
  runs: runsSeed,
  schedules: [],
  threatIntel: normalizeThreatIntelState(),
  credentialSurveillance: normalizeCredentialSurveillanceState(),
}
const anonymousAuthSession = {
  status: 'anonymous',
  email: '',
  ip: '',
  plan: null,
  startedAt: null,
  expiresAt: null,
}
let authSession = { ...anonymousAuthSession }
let runtimeVersion = await readVersionState()
let toolUpdateInProgress = false
let serverInstance = null
let schedulerInterval = null
let threatIntelInterval = null
let credentialSurveillanceInterval = null

const jobs = new Map()
const jobControllers = new Map()
const latestByTarget = new Map()
const fixedArchive = new Map()
let persistQueue = Promise.resolve()
const demoCredentialTerms = new Set(['www.example.com', 'www.google.com'])

function json(res, status, payload) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' })
  res.end(JSON.stringify(payload))
}

function text(res, status, payload, contentType = 'text/plain; charset=utf-8') {
  res.writeHead(status, { 'content-type': contentType })
  res.end(payload)
}

async function readBody(req) {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  const raw = Buffer.concat(chunks).toString('utf8')
  if (!raw) return {}
  return JSON.parse(raw)
}

function responseState() {
  return {
    targets: state.targets,
    jobs: [...jobs.values()].sort((left, right) => right.id - left.id),
    schedules: state.schedules.sort((left, right) => right.id - left.id),
    threatIntel: state.threatIntel,
    credentialSurveillance: state.credentialSurveillance,
    version: runtimeVersion,
    auth: publicAuthSession(),
  }
}

function nowIso() {
  return new Date().toISOString()
}

function tokenizeTargetValues(target) {
  return [
    target?.name,
    target?.projectTitle,
    target?.payment,
    target?.ip,
    target?.scope,
  ]
    .flatMap((value) => String(value || '').split(/[,\s/]+/))
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean)
}

const GENERIC_TARGET_TOKENS = new Set([
  'www',
  'api',
  'app',
  'dev',
  'prod',
  'stage',
  'staging',
  'mail',
  'web',
  'auth',
  'admin',
  'portal',
  'secure',
  'cloud',
  'corp',
  'internal',
  'external',
  'public',
  'private',
  'payment',
  'payments',
  'test',
  'demo',
  'no',
  'yes',
])

function expandHostTerms(term) {
  const normalized = String(term || '').trim().toLowerCase()
  if (!normalized) {
    return []
  }

  const variants = new Set([normalized])
  const withoutProtocol = normalized.replace(/^https?:\/\//, '')
  const withoutWww = withoutProtocol.replace(/^www\./, '')
  variants.add(withoutProtocol)
  variants.add(withoutWww)

  if (withoutWww.includes('@')) {
    const [localPart, domain] = withoutWww.split('@')
    if (localPart) {
      variants.add(localPart)
    }
    if (domain) {
      variants.add(domain)
      variants.add(domain.replace(/^www\./, ''))
      if (domain.includes('.')) {
        const rootToken = domain.split('.')[0]
        if (rootToken && rootToken.length >= 4 && !GENERIC_TARGET_TOKENS.has(rootToken)) {
          variants.add(rootToken)
        }
      }
    }
    return [...variants]
  }

  if (withoutWww.includes('.')) {
    const hostParts = withoutWww.split('.')
    if (hostParts[0] && hostParts[0].length >= 4 && !GENERIC_TARGET_TOKENS.has(hostParts[0])) {
      variants.add(hostParts[0])
    }
  }

  return [...variants]
}

function tokenizeThreatTargetValues(target) {
  return [target?.ip, target?.scope]
    .flatMap((value) => String(value || '').split(/[,\s/]+/))
    .map((value) => value.trim().toLowerCase())
    .filter((value) => value && !GENERIC_TARGET_TOKENS.has(value))
}

function deriveThreatIntelWatchlist(targets) {
  return normalizeWatchlistEntries(
    targets.flatMap((target) => tokenizeThreatTargetValues(target).flatMap((term) => expandHostTerms(term))),
  )
}

function deriveCredentialWatchlist(existingWatchlist = []) {
  return normalizeWatchTerms(existingWatchlist).filter((term) => {
    const lower = term.toLowerCase()
    if (demoCredentialTerms.has(lower)) {
      return false
    }
    if (lower.includes('@')) {
      const [, domain] = lower.split('@')
      return Boolean(domain && domain.includes('.'))
    }
    return true
  })
}

async function syncIntelWatchlists({
  refreshThreat = false,
  refreshCredential = false,
  forceThreatRefresh = false,
  forceCredentialRefresh = false,
} = {}) {
  const threatWatchlist = deriveThreatIntelWatchlist(state.targets)
  const credentialWatchlist = deriveCredentialWatchlist(state.credentialSurveillance.watchlist)
  const threatChanged = JSON.stringify(threatWatchlist) !== JSON.stringify(state.threatIntel.watchlist)
  const credentialChanged = JSON.stringify(credentialWatchlist) !== JSON.stringify(state.credentialSurveillance.watchlist)

  if (threatChanged) {
    state.threatIntel = {
      ...state.threatIntel,
      watchlist: threatWatchlist,
    }
  }

  if (credentialChanged) {
    state.credentialSurveillance = {
      ...state.credentialSurveillance,
      watchlist: credentialWatchlist,
    }
  }

  if (refreshThreat && (forceThreatRefresh || threatChanged || shouldRefreshThreatIntel(state.threatIntel))) {
    state.threatIntel = await refreshThreatIntel(state.threatIntel)
  }

  if (refreshCredential && (forceCredentialRefresh || credentialChanged || shouldRefreshCredentialSurveillance(state.credentialSurveillance))) {
    state.credentialSurveillance = await refreshCredentialSurveillance(state.credentialSurveillance)
  }
}

function formatShortDate(value) {
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) {
    return value
  }
  const year = parsed.getFullYear()
  const month = `${parsed.getMonth() + 1}`.padStart(2, '0')
  const day = `${parsed.getDate()}`.padStart(2, '0')
  const hours = `${parsed.getHours()}`.padStart(2, '0')
  const minutes = `${parsed.getMinutes()}`.padStart(2, '0')
  return `${year}-${month}-${day} ${hours}:${minutes}`
}

function estimatedDuration(profile) {
  return profile === 'Deep' ? '31m' : profile === 'Balanced' ? '18m' : '9m'
}

function signatureForFinding(finding) {
  return [finding.title, finding.asset, finding.port, finding.severity].join('|')
}

function classifyRunFindings(jobFindings, targetKey) {
  const previous = latestByTarget.get(targetKey) ?? new Set()
  const current = new Set(jobFindings.map(signatureForFinding))
  const fixedArchiveForTarget = fixedArchive.get(targetKey) ?? new Set()

  const newCount = [...current].filter((sig) => !previous.has(sig)).length
  const fixedCount = [...previous].filter((sig) => !current.has(sig)).length
  const reopenedCount = [...current].filter((sig) => fixedArchiveForTarget.has(sig)).length

  for (const sig of [...previous]) {
    if (!current.has(sig)) {
      fixedArchiveForTarget.add(sig)
    }
  }

  latestByTarget.set(targetKey, current)
  fixedArchive.set(targetKey, fixedArchiveForTarget)

  return { newCount, fixedCount, reopenedCount }
}

function reconstructLifecycleMaps() {
  latestByTarget.clear()
  fixedArchive.clear()
  const completedRuns = [...jobs.values()]
    .filter((job) => job.status === 'Completed')
    .sort((left, right) => new Date(left.startedAt).getTime() - new Date(right.startedAt).getTime())

  for (const run of completedRuns) {
    classifyRunFindings(run.findings ?? [], `${run.target}|${run.scope}`)
  }
}

async function persistState() {
  persistQueue = persistQueue.then(async () => {
    await mkdir(dataDir, { recursive: true })
    await writeFile(stateFile, JSON.stringify({
      targets: state.targets,
      runs: [...jobs.values()],
      schedules: state.schedules,
      threatIntel: state.threatIntel,
      credentialSurveillance: state.credentialSurveillance,
      auth: authSession,
    }, null, 2))
  })
  return persistQueue
}

function normalizeStoredAuthSession(value) {
  if (!value || typeof value !== 'object') {
    return { ...anonymousAuthSession }
  }

  const planValue = String(value.plan || '').toLowerCase()
  const statusValue = String(value.status || '').toLowerCase()
  const plan = planValue === 'premium' ? 'Premium' : planValue === 'free' ? 'Free' : null
  const status =
    statusValue === 'premium' || plan === 'Premium'
      ? 'premium'
      : statusValue === 'free' || plan === 'Free'
        ? 'free'
        : 'anonymous'

  return {
    status,
    email: typeof value.email === 'string' ? value.email : '',
    ip: typeof value.ip === 'string' ? value.ip : '',
    plan,
    startedAt: typeof value.startedAt === 'string' ? value.startedAt : null,
    expiresAt: typeof value.expiresAt === 'string' ? value.expiresAt : null,
  }
}

function publicAuthSession() {
  return normalizeStoredAuthSession(authSession)
}

function configuredAuthLoginUrl() {
  const explicit = process.env.NIS2_GUARDIAN_AUTH_LOGIN_URL || ''
  if (explicit.trim()) {
    return explicit.trim()
  }

  const base = process.env.NIS2_GUARDIAN_AUTH_API_BASE_URL || ''
  if (!base.trim()) {
    return null
  }

  return `${base.replace(/\/+$/, '')}/api/auth/login`
}

function configuredAuthApiBaseUrl() {
  const base = process.env.NIS2_GUARDIAN_AUTH_API_BASE_URL || ''
  if (base.trim()) {
    return base.replace(/\/+$/, '')
  }

  const explicit = process.env.NIS2_GUARDIAN_AUTH_LOGIN_URL || ''
  if (!explicit.trim()) {
    return null
  }

  try {
    const parsed = new URL(explicit.trim())
    parsed.pathname = parsed.pathname.replace(/\/api\/auth\/login\/?$/, '')
    return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '')
  } catch {
    return null
  }
}

function normalizeRemoteAuthPayload(payload, fallbackEmail = '') {
  const source = payload && typeof payload === 'object' ? payload : {}
  const nestedSession = source.session && typeof source.session === 'object' ? source.session : {}
  const nestedUser = source.user && typeof source.user === 'object' ? source.user : {}
  const nestedEntitlement = source.entitlement && typeof source.entitlement === 'object' ? source.entitlement : {}
  const email = String(source.email || nestedSession.email || nestedUser.email || fallbackEmail || '').trim().toLowerCase()
  const ip = String(source.ip || nestedSession.ip || nestedUser.ip || nestedEntitlement.ip || 'server').trim() || 'server'
  const rawPlan = String(
    source.plan || nestedSession.plan || nestedUser.plan || nestedEntitlement.plan || source.tier || nestedSession.tier || nestedEntitlement.tier || '',
  ).toLowerCase()
  const rawStatus = String(source.status || nestedSession.status || nestedUser.status || nestedEntitlement.status || '').toLowerCase()
  const plan = rawPlan === 'premium' || rawPlan === 'paid' || rawPlan === 'pro' || rawPlan === 'monthly' || rawPlan === 'yearly' || rawPlan === 'weekly'
    ? 'Premium'
    : rawPlan === 'free' || rawPlan === 'trial' || rawPlan === 'basic'
      ? 'Free'
      : rawStatus === 'premium'
        ? 'Premium'
        : rawStatus === 'free'
          ? 'Free'
          : null
  const status = plan === 'Premium' ? 'premium' : plan === 'Free' ? 'free' : 'anonymous'
  const startedAt = String(
    source.startedAt ||
    source.activatedAt ||
    nestedSession.startedAt ||
    nestedSession.activatedAt ||
    nestedUser.startedAt ||
    nestedUser.activatedAt ||
    nestedEntitlement.startedAt ||
    nestedEntitlement.activatedAt ||
    '',
  ).trim() || null
  const expiresAt = String(
    source.expiresAt ||
    source.validUntil ||
    nestedSession.expiresAt ||
    nestedSession.validUntil ||
    nestedUser.expiresAt ||
    nestedEntitlement.expiresAt ||
    nestedEntitlement.validUntil ||
    '',
  ).trim() || null

  if (!email || !plan || status === 'anonymous') {
    throw new Error('Authentication response did not include a valid account entitlement.')
  }

  return {
    status,
    email,
    ip,
    plan,
    startedAt,
    expiresAt,
  }
}

async function loginAgainstRemoteAuth(body) {
  const loginUrl = configuredAuthLoginUrl()
  if (!loginUrl) {
    throw new Error('Authentication server is not configured. Set NIS2_GUARDIAN_AUTH_LOGIN_URL or NIS2_GUARDIAN_AUTH_API_BASE_URL.')
  }

  const response = await fetch(loginUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'accept': 'application/json',
    },
    body: JSON.stringify({
      email: String(body.email || '').trim().toLowerCase(),
      password: String(body.password || ''),
      product: 'nis2-guardian',
      channel: 'desktop-runtime',
      version: runtimeVersion.currentVersion,
    }),
  })

  let payload = {}
  try {
    payload = await response.json()
  } catch {
    payload = {}
  }

  if (!response.ok) {
    const message =
      typeof payload.message === 'string' && payload.message
        ? payload.message
        : typeof payload.error === 'string' && payload.error
          ? payload.error
          : 'Authentication failed.'
    throw new Error(message)
  }

  authSession = normalizeRemoteAuthPayload(payload, String(body.email || ''))
  await persistState()
  return publicAuthSession()
}

async function postToRemoteAuth(pathname, body) {
  const baseUrl = configuredAuthApiBaseUrl()
  if (!baseUrl) {
    throw new Error('Authentication server is not configured. Set NIS2_GUARDIAN_AUTH_LOGIN_URL or NIS2_GUARDIAN_AUTH_API_BASE_URL.')
  }

  const response = await fetch(`${baseUrl}${pathname}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
    },
    body: JSON.stringify(body),
  })

  let payload = {}
  try {
    payload = await response.json()
  } catch {
    payload = {}
  }

  if (!response.ok) {
    const message =
      typeof payload.message === 'string' && payload.message
        ? payload.message
        : typeof payload.error === 'string' && payload.error
          ? payload.error
          : 'Authentication request failed.'
    throw new Error(message)
  }

  return payload
}

async function loadState() {
  try {
    const raw = await readFile(stateFile, 'utf8')
    const parsed = JSON.parse(raw)
    state.targets = Array.isArray(parsed.targets) ? parsed.targets : targetsSeed
    state.schedules = Array.isArray(parsed.schedules) ? parsed.schedules : []
    state.threatIntel = normalizeThreatIntelState(parsed.threatIntel)
    state.credentialSurveillance = normalizeCredentialSurveillanceState(parsed.credentialSurveillance)
    authSession = normalizeStoredAuthSession(parsed.auth)
    const storedRuns = Array.isArray(parsed.runs) ? parsed.runs : runsSeed
    jobs.clear()
    for (const run of storedRuns) {
      const normalized =
        run.status === 'Running' || run.status === 'Queued'
          ? { ...run, status: 'Failed', finishedAt: nowIso(), error: 'Runtime restarted before this scan finished.' }
          : run
      jobs.set(Number(normalized.id), normalized)
    }
  } catch {
    state = {
      targets: targetsSeed,
      runs: runsSeed,
      schedules: [],
      threatIntel: normalizeThreatIntelState(),
      credentialSurveillance: normalizeCredentialSurveillanceState(),
    }
    authSession = { ...anonymousAuthSession }
    jobs.clear()
    for (const run of runsSeed) {
      const normalized =
        run.status === 'Running' || run.status === 'Queued'
          ? { ...run, status: 'Failed', finishedAt: nowIso(), error: 'Runtime restarted before this scan finished.' }
          : run
      jobs.set(Number(normalized.id), normalized)
    }
    await persistState()
  }
  reconstructLifecycleMaps()
  runtimeVersion = await readVersionState()
  await syncIntelWatchlists({ refreshThreat: true, refreshCredential: true })
  await persistState()
}

function triggerToolAutoUpdate() {
  if (toolUpdateInProgress) {
    return
  }

  toolUpdateInProgress = true
  const spawnCwd = process.env.NIS2_GUARDIAN_HOME || path.dirname(rootDir)
  let child
  try {
    child = spawn(process.execPath, [path.join(rootDir, 'scripts', 'install-runtime-deps.mjs'), '--update', '--json'], {
      cwd: spawnCwd,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...process.env,
        ...(process.versions.electron ? { ELECTRON_RUN_AS_NODE: '1' } : {}),
      },
    })
  } catch (error) {
    toolUpdateInProgress = false
    process.stderr.write(`tool-update: ${error instanceof Error ? error.message : String(error)}\n`)
    return
  }

  let stdout = ''
  let stderr = ''
  child.stdout.on('data', (chunk) => {
    stdout += chunk.toString()
  })
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString()
  })
  child.on('error', (error) => {
    toolUpdateInProgress = false
    process.stderr.write(`tool-update: ${error instanceof Error ? error.message : String(error)}\n`)
  })
  child.on('close', async () => {
    runtimeVersion = await readVersionState()
    toolUpdateInProgress = false
    if (stdout.trim()) {
      process.stdout.write(`tool-update: ${stdout.trim()}\n`)
    }
    if (stderr.trim()) {
      process.stderr.write(`tool-update: ${stderr.trim()}\n`)
    }
  })
}

function calculateNextScheduledFor(schedule, referenceIso) {
  if (schedule.frequency === 'Once') {
    return null
  }
  const next = new Date(referenceIso)
  if (Number.isNaN(next.getTime())) {
    return null
  }
  const incrementDays = schedule.frequency === 'Daily' ? 1 : 7
  do {
    next.setDate(next.getDate() + incrementDays)
  } while (next.getTime() <= Date.now())
  return next.toISOString()
}

function isActiveJob(job) {
  return job && (job.status === 'Queued' || job.status === 'Running')
}

function currentActiveJob() {
  return [...jobs.values()].find(isActiveJob) ?? null
}

function syncTargetAfterRun(target, profile, job) {
  return {
    ...target,
    lastRun: formatShortDate(nowIso()),
    profile,
    findings: job.findings?.length ?? target.findings,
    risk: typeof job.score === 'number' ? job.score : target.risk,
  }
}

function updateScheduledRunState(scheduleId, status) {
  if (scheduleId == null) {
    return
  }
  state.schedules = state.schedules.map((schedule) => {
    if (schedule.id !== scheduleId) {
      return schedule
    }
    const lastRunAt = nowIso()
    const nextScheduledFor = status === 'Completed' ? calculateNextScheduledFor(schedule, schedule.scheduledFor) : schedule.scheduledFor
    return {
      ...schedule,
      lastRunAt,
      lastStatus: status,
      enabled: status === 'Completed' ? (schedule.frequency === 'Once' ? false : schedule.enabled) : schedule.enabled,
      scheduledFor: status === 'Completed' ? (nextScheduledFor ?? schedule.scheduledFor) : schedule.scheduledFor,
    }
  })
}

async function runJob(job, signal) {
  try {
    job.status = 'Running'
    await persistState()
    const result = await runScan(job.scope, job.profile, job.target, { signal, ports: job.ports })
    const lifecycle = classifyRunFindings(result.findings, `${job.target}|${job.scope}`)
    job.status = 'Completed'
    job.finishedAt = nowIso()
    job.duration = result.duration
    job.score = result.score
    job.scannedHosts = result.scannedHosts
    job.openPorts = result.openPorts
    job.findings = result.findings
    job.newCount = lifecycle.newCount
    job.fixedCount = lifecycle.fixedCount
    job.reopenedCount = lifecycle.reopenedCount
    state.targets = state.targets.map((target) => target.id === job.targetId ? syncTargetAfterRun(target, job.profile, job) : target)
    updateScheduledRunState(job.scheduleId ?? null, 'Completed')
  } catch (error) {
    if (signal?.aborted || job.status === 'Stopped') {
      updateScheduledRunState(job.scheduleId ?? null, 'Stopped')
      await persistState()
      return
    }

    job.status = 'Failed'
    job.finishedAt = nowIso()
    job.error = error instanceof Error ? error.message : String(error)
    updateScheduledRunState(job.scheduleId ?? null, 'Failed')
  } finally {
    jobControllers.delete(job.id)
    await persistState()
  }
}

async function queueScan({ target, scope, ports = '', profile = 'Quick', scheduleId = null, source = 'manual', targetId = null }) {
  if (!scope.trim()) {
    throw new Error('Scope is required.')
  }
  if (currentActiveJob()) {
    throw new Error('Another scan is already running.')
  }

  const id = Date.now()
  const startedAt = nowIso()
  const job = {
    id,
    target,
    targetId,
    scheduleId,
    source,
    scope,
    ports: String(ports || ''),
    profile: profile === 'Deep' || profile === 'Balanced' ? profile : 'Quick',
    startedAt,
    status: 'Queued',
    duration: 'Running',
    score: 0,
    newCount: 0,
    fixedCount: 0,
    reopenedCount: 0,
    scannedHosts: 0,
    openPorts: 0,
    findings: [],
  }
  jobs.set(id, job)
  if (scheduleId != null) {
    updateScheduledRunState(scheduleId, 'Queued')
  }
  await persistState()
  const controller = new AbortController()
  jobControllers.set(id, controller)
  void runJob(job, controller.signal)
  return job
}

async function runSchedulerPass() {
  if (currentActiveJob()) {
    return
  }

  const dueSchedule = [...state.schedules]
    .filter((schedule) => schedule.enabled && new Date(schedule.scheduledFor).getTime() <= Date.now())
    .sort((left, right) => new Date(left.scheduledFor).getTime() - new Date(right.scheduledFor).getTime())[0]

  if (!dueSchedule) {
    return
  }

  const target = state.targets.find((item) => item.id === dueSchedule.targetId)
  if (!target) {
    updateScheduledRunState(dueSchedule.id, 'Target removed')
    state.schedules = state.schedules.map((schedule) =>
      schedule.id === dueSchedule.id ? { ...schedule, enabled: false, lastStatus: 'Target removed' } : schedule,
    )
    await persistState()
    return
  }

  try {
    await queueScan({
      target: target.name,
      targetId: target.id,
      scope: target.scope,
      ports: target.ports,
      profile: dueSchedule.profile,
      scheduleId: dueSchedule.id,
      source: 'schedule',
    })
  } catch {
    // Another run may have started between checks; no action needed.
  }
}

async function serveStatic(req, res) {
  const requestPath = req.url === '/' ? '/index.html' : new URL(req.url, `http://${req.headers.host}`).pathname
  const filePath = path.join(distDir, requestPath)

  try {
    const fileStat = await stat(filePath)
    if (fileStat.isDirectory()) {
      return serveStatic({ ...req, url: path.join(requestPath, 'index.html') }, res)
    }
    const content = await readFile(filePath)
    const ext = path.extname(filePath)
    const contentType =
      ext === '.html'
        ? 'text/html; charset=utf-8'
        : ext === '.js'
          ? 'application/javascript; charset=utf-8'
          : ext === '.css'
            ? 'text/css; charset=utf-8'
            : ext === '.svg'
              ? 'image/svg+xml'
              : ext === '.json'
                ? 'application/json; charset=utf-8'
                : 'application/octet-stream'
    res.writeHead(200, {
      'content-type': contentType,
      'cache-control': 'no-cache',
    })
    res.end(content)
  } catch {
    const indexPath = path.join(distDir, 'index.html')
    const content = await readFile(indexPath)
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' })
    res.end(content)
  }
}

async function requestHandler(req, res) {
  if (!req.url) {
    return text(res, 400, 'Bad request')
  }

  const url = new URL(req.url, `http://${req.headers.host}`)

  if (url.pathname === '/api/health') {
    return json(res, 200, {
      ok: true,
      runtime: 'local',
      scans: jobs.size,
      active: Boolean(currentActiveJob()),
      schedules: state.schedules.length,
      version: runtimeVersion.currentVersion,
      toolUpdateInProgress,
    })
  }

  if (url.pathname === '/api/version' && req.method === 'GET') {
    runtimeVersion = await readVersionState()
    return json(res, 200, {
      ...runtimeVersion,
      toolUpdateInProgress,
    })
  }

  if (url.pathname === '/api/state' && req.method === 'GET') {
    return json(res, 200, responseState())
  }

  if (url.pathname === '/api/auth/session' && req.method === 'GET') {
    return json(res, 200, { session: publicAuthSession() })
  }

  if (url.pathname === '/api/auth/login' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const email = String(body.email || '').trim().toLowerCase()
      const password = String(body.password || '')
      if (!email) {
        return json(res, 400, { error: 'Email is required.' })
      }
      if (!password) {
        return json(res, 400, { error: 'Password is required.' })
      }

      const session = await loginAgainstRemoteAuth(body)
      return json(res, 200, { session })
    } catch (error) {
      return json(res, 401, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/auth/logout' && req.method === 'POST') {
    authSession = { ...anonymousAuthSession }
    await persistState()
    return json(res, 200, { session: publicAuthSession() })
  }

  if (url.pathname === '/api/auth/request-reset' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const email = String(body.email || '').trim().toLowerCase()
      if (!email) {
        return json(res, 400, { error: 'Email is required.' })
      }

      const payload = await postToRemoteAuth('/api/auth/request-reset', { email })
      return json(res, 200, payload)
    } catch (error) {
      return json(res, 400, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/auth/reset-password' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const email = String(body.email || '').trim().toLowerCase()
      const code = String(body.code || '').trim().toUpperCase()
      const newPassword = String(body.newPassword || '')
      if (!email || !code || !newPassword) {
        return json(res, 400, { error: 'Email, code, and new password are required.' })
      }

      const payload = await postToRemoteAuth('/api/auth/reset-password', {
        email,
        code,
        newPassword,
      })
      return json(res, 200, payload)
    } catch (error) {
      return json(res, 400, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/bootstrap-state' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const incomingTargets = Array.isArray(body.targets) ? body.targets : []
      const incomingRuns = Array.isArray(body.runs) ? body.runs : []
      const incomingSchedules = Array.isArray(body.schedules) ? body.schedules : []
      const incomingThreatIntel = normalizeThreatIntelState(body.threatIntel)
      const incomingCredentialSurveillance = normalizeCredentialSurveillanceState(body.credentialSurveillance)

      for (const target of incomingTargets) {
        if (!state.targets.some((existing) => existing.id === target.id)) {
          state.targets.push(target)
        }
      }

      for (const run of incomingRuns) {
        if (!jobs.has(run.id)) {
          jobs.set(run.id, run)
        }
      }

      for (const schedule of incomingSchedules) {
        if (!state.schedules.some((existing) => existing.id === schedule.id)) {
          state.schedules.push(schedule)
        }
      }

      if (incomingThreatIntel.items.length || incomingThreatIntel.watchlist.length || incomingThreatIntel.lastUpdatedAt) {
        state.threatIntel = incomingThreatIntel
      }
      if (
        incomingCredentialSurveillance.items.length
        || incomingCredentialSurveillance.watchlist.length
        || incomingCredentialSurveillance.lastUpdatedAt
      ) {
        state.credentialSurveillance = incomingCredentialSurveillance
      }

      await syncIntelWatchlists()
      await persistState()
      reconstructLifecycleMaps()
      return json(res, 200, responseState())
    } catch (error) {
      return json(res, 400, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/targets' && req.method === 'GET') {
    return json(res, 200, { targets: state.targets })
  }

  if (url.pathname === '/api/threat-intel' && req.method === 'GET') {
    return json(res, 200, state.threatIntel)
  }

  if (url.pathname === '/api/credential-surveillance' && req.method === 'GET') {
    return json(res, 200, state.credentialSurveillance)
  }

  if (url.pathname === '/api/threat-intel/refresh' && req.method === 'POST') {
    try {
      await syncIntelWatchlists({ refreshThreat: true })
      await persistState()
      return json(res, 200, state.threatIntel)
    } catch (error) {
      return json(res, 500, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/threat-intel/watchlist' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const watchlist = normalizeWatchlistEntries(body.watchlist)
      state.threatIntel = {
        ...state.threatIntel,
        watchlist,
      }
      await syncIntelWatchlists({ refreshThreat: true })
      await persistState()
      return json(res, 200, state.threatIntel)
    } catch (error) {
      return json(res, 400, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/credential-surveillance/refresh' && req.method === 'POST') {
    try {
      await syncIntelWatchlists({ refreshCredential: true, forceCredentialRefresh: true })
      await persistState()
      return json(res, 200, state.credentialSurveillance)
    } catch (error) {
      return json(res, 500, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/credential-surveillance/watchlist' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const watchlist = normalizeWatchTerms(body.watchlist)
      state.credentialSurveillance = {
        ...state.credentialSurveillance,
        watchlist,
      }
      await syncIntelWatchlists({ refreshCredential: true, forceCredentialRefresh: true })
      await persistState()
      return json(res, 200, state.credentialSurveillance)
    } catch (error) {
      return json(res, 400, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/targets' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const target = {
        id: Date.now(),
        name: String(body.name || '').trim(),
        scope: String(body.scope || '').trim(),
        ports: String(body.ports || '').trim(),
        profile: body.profile === 'Deep' || body.profile === 'Balanced' ? body.profile : 'Quick',
        schedule: 'Monthly',
        lastRun: 'Queued',
        risk: body.profile === 'Deep' ? 78 : body.profile === 'Balanced' ? 64 : 52,
        findings: 0,
        isCustom: true,
      }
      if (!target.name || !target.scope) {
        return json(res, 400, { error: 'Name and scope are required.' })
      }
      state.targets = [target, ...state.targets]
      await syncIntelWatchlists({ refreshThreat: true, refreshCredential: true })
      await persistState()
      return json(res, 201, { target, targets: state.targets })
    } catch (error) {
      return json(res, 400, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname === '/api/targets' && req.method === 'DELETE') {
    state.targets = []
    state.schedules = []
    await syncIntelWatchlists()
    await persistState()
    return json(res, 200, { ok: true })
  }

  if (url.pathname.startsWith('/api/targets/') && req.method === 'DELETE') {
    const id = Number(url.pathname.split('/').pop())
    state.targets = state.targets.filter((target) => target.id !== id)
    state.schedules = state.schedules.filter((schedule) => schedule.targetId !== id)
    await syncIntelWatchlists()
    await persistState()
    return json(res, 200, { ok: true })
  }

  if (url.pathname === '/api/schedules' && req.method === 'GET') {
    return json(res, 200, { schedules: state.schedules })
  }

  if (url.pathname === '/api/schedules' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const schedule = {
        id: Date.now(),
        targetId: Number(body.targetId),
        profile: body.profile === 'Deep' || body.profile === 'Balanced' ? body.profile : 'Quick',
        frequency: body.frequency === 'Daily' || body.frequency === 'Weekly' || body.frequency === 'Monthly' ? body.frequency : 'Once',
        scheduledFor: String(body.scheduledFor || ''),
        enabled: true,
        lastRunAt: null,
        lastStatus: 'Scheduled',
      }
      if (!Number.isFinite(schedule.targetId) || !schedule.scheduledFor) {
        return json(res, 400, { error: 'Target and scheduled time are required.' })
      }
      state.schedules = [schedule, ...state.schedules]
      await persistState()
      return json(res, 201, { schedule, schedules: state.schedules })
    } catch (error) {
      return json(res, 400, { error: error instanceof Error ? error.message : String(error) })
    }
  }

  if (url.pathname.startsWith('/api/schedules/') && req.method === 'PATCH') {
    const id = Number(url.pathname.split('/').pop())
    const schedule = state.schedules.find((item) => item.id === id)
    if (!schedule) {
      return json(res, 404, { error: 'Schedule not found.' })
    }
    schedule.enabled = !schedule.enabled
    await persistState()
    return json(res, 200, { schedule, schedules: state.schedules })
  }

  if (url.pathname.startsWith('/api/schedules/') && req.method === 'DELETE') {
    const id = Number(url.pathname.split('/').pop())
    state.schedules = state.schedules.filter((schedule) => schedule.id !== id)
    await persistState()
    return json(res, 200, { ok: true })
  }

  if (url.pathname === '/api/scans' && req.method === 'GET') {
    return json(res, 200, { jobs: [...jobs.values()].sort((left, right) => right.id - left.id) })
  }

  if (url.pathname === '/api/scans' && req.method === 'DELETE') {
    jobs.clear()
    reconstructLifecycleMaps()
    await persistState()
    return json(res, 200, { ok: true })
  }

  if (url.pathname === '/api/scans/start' && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const target = String(body.target || body.name || 'Unnamed target')
      const scope = String(body.scope || '')
      const profile = body.profile === 'Deep' || body.profile === 'Balanced' ? body.profile : 'Quick'
      const job = await queueScan({
        target,
        targetId: Number(body.targetId) || null,
        scope,
        ports: String(body.ports || ''),
        profile,
        scheduleId: body.scheduleId != null ? Number(body.scheduleId) : null,
        source: body.source === 'schedule' ? 'schedule' : 'manual',
      })
      return json(res, 202, { jobId: job.id, startedAt: job.startedAt, status: 'Queued' })
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      return json(res, message === 'Another scan is already running.' ? 409 : 400, { error: message })
    }
  }

  if (url.pathname.startsWith('/api/scans/') && url.pathname.includes('/findings/') && req.method === 'DELETE') {
    const parts = url.pathname.split('/')
    const jobId = Number(parts[3])
    const findingId = decodeURIComponent(parts[5] || '')
    const job = jobs.get(jobId)
    if (!job) {
      return json(res, 404, { error: 'Scan not found.' })
    }
    job.findings = (job.findings ?? []).filter((finding) => String(finding.id) !== findingId)
    await persistState()
    return json(res, 200, { ok: true, job })
  }

  if (url.pathname.startsWith('/api/scans/') && url.pathname.endsWith('/stop') && req.method === 'POST') {
    const id = Number(url.pathname.split('/').slice(-2, -1)[0])
    const job = jobs.get(id)
    if (!job) {
      return json(res, 404, { error: 'Scan not found.' })
    }
    if (job.status === 'Completed' || job.status === 'Failed' || job.status === 'Stopped') {
      return json(res, 409, { error: 'Scan already finished.' })
    }

    job.status = 'Stopped'
    job.finishedAt = nowIso()
    job.error = 'Stopped by operator.'
    const controller = jobControllers.get(id)
    controller?.abort()
    await persistState()
    return json(res, 200, { jobId: id, status: 'Stopped' })
  }

  if (url.pathname.startsWith('/api/scans/') && req.method === 'DELETE') {
    const id = Number(url.pathname.split('/').pop())
    jobs.delete(id)
    jobControllers.delete(id)
    reconstructLifecycleMaps()
    await persistState()
    return json(res, 200, { ok: true })
  }

  if (url.pathname.startsWith('/api/scans/') && req.method === 'GET') {
    const id = Number(url.pathname.split('/').pop())
    const job = jobs.get(id)
    if (!job) {
      return json(res, 404, { error: 'Scan not found.' })
    }
    return json(res, 200, job)
  }

  return serveStatic(req, res)
}

export async function startRuntimeServer(options = {}) {
  if (serverInstance) {
    return serverInstance
  }

  distDir = resolvePreferredDistDir(options.distDir || process.env.NIS2_GUARDIAN_DIST_DIR)
  dataDir = path.join(options.homeDir || process.env.NIS2_GUARDIAN_HOME || rootDir, 'runtime-data')
  stateFile = path.join(dataDir, 'state.json')
  port = Number(options.port || process.env.NIS2_GUARDIAN_PORT || 8787)

  await loadState()
  await ensureTorService({ homeDir: options.homeDir || process.env.NIS2_GUARDIAN_HOME || rootDir }).catch(() => null)
  schedulerInterval = setInterval(() => {
    void runSchedulerPass()
  }, 30_000)
  void runSchedulerPass()
  threatIntelInterval = setInterval(() => {
    if (!shouldRefreshThreatIntel(state.threatIntel)) {
      return
    }
    void (async () => {
      await syncIntelWatchlists({ refreshThreat: true })
      await persistState()
    })()
  }, 60 * 60 * 1000)
  credentialSurveillanceInterval = setInterval(() => {
    if (!shouldRefreshCredentialSurveillance(state.credentialSurveillance)) {
      return
    }
    void (async () => {
      await syncIntelWatchlists({ refreshCredential: true })
      await persistState()
    })()
  }, 60 * 60 * 1000)
  triggerToolAutoUpdate()
  setInterval(() => {
    triggerToolAutoUpdate()
  }, 24 * 60 * 60 * 1000)

  serverInstance = createServer(requestHandler)
  await new Promise((resolve) => {
    serverInstance.listen(port, '127.0.0.1', () => {
      process.stdout.write(`NIS2 Guardian local runtime listening on http://127.0.0.1:${port}\n`)
      resolve()
    })
  })
  return serverInstance
}

export async function stopRuntimeServer() {
  if (!serverInstance) {
    return
  }

  const currentServer = serverInstance
  serverInstance = null
  if (schedulerInterval) {
    clearInterval(schedulerInterval)
    schedulerInterval = null
  }
  if (threatIntelInterval) {
    clearInterval(threatIntelInterval)
    threatIntelInterval = null
  }
  if (credentialSurveillanceInterval) {
    clearInterval(credentialSurveillanceInterval)
    credentialSurveillanceInterval = null
  }
  await new Promise((resolve, reject) => {
    currentServer.close((error) => {
      if (error) {
        reject(error)
        return
      }
      resolve()
    })
  })
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  void startRuntimeServer()
}
