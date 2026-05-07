import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { KineticTitle, SignalTicker, TelemetryRail } from './BrutalistMotion'
import './App.css'

type Severity = 'Critical' | 'High' | 'Medium' | 'Low'
type FindingStatus = 'New' | 'Open' | 'Fixed'
type Profile = 'Quick' | 'Balanced' | 'Stealth'
type RunStatus = 'Completed' | 'Running' | 'Queued' | 'Stopped' | 'Failed'
type PlanTier = 'Free' | 'Premium'
type SessionStatus = 'anonymous' | 'free' | 'premium'
type AuthTab = 'login'
type ModalKind = 'auth' | 'target' | 'start-scan' | 'lifecycle-analytics' | null
type AuthStep = 'login' | 'request-reset' | 'reset-password'
type ExportFormat = 'csv' | 'nis2-template'
type ScheduleFrequency = 'Once' | 'Daily' | 'Monthly'
type ThreatSourceStatus = 'idle' | 'ready' | 'error'

declare global {
  interface Window {
    guardianDesktop?: {
      platform: string
      exportPdf?: (payload: { filename: string; html: string }) => Promise<{ canceled?: boolean; filePath?: string }>
    }
  }
}

type ThreatIntelItem = {
  id: string
  cveId: string
  title: string
  vendor: string
  product: string
  source: string
  sources?: string[]
  severity: Severity
  knownExploited: boolean
  summary: string
  publishedAt: string | null
  addedAt: string | null
  ransomwareUse?: string
  remediation?: string
  link: string
  tags?: string[]
  matchedWatchlist?: string[]
  epss?: number | null
  epssPercentile?: number | null
  epssDate?: string | null
}

type ThreatIntelSource = {
  key: string
  label: string
  status: ThreatSourceStatus
  detail: string
  lastUpdatedAt: string | null
}

type ThreatIntelState = {
  watchlist: string[]
  items: ThreatIntelItem[]
  sources: ThreatIntelSource[]
  summary: {
    total: number
    knownExploited: number
    critical: number
    high: number
    watchlistMatches: number
  }
  lastUpdatedAt: string | null
  lastAttemptedAt: string | null
  lastError: string | null
}

type CredentialSignal = {
  id: string
  title: string
  summary: string
  link: string
  source: string
  sources?: string[]
  engine?: string
  severity: Severity
  exposureType: string
  matchedTerms: string[]
  signalType?: string
  confidence?: 'confirmed' | 'possible' | 'noise'
  matchedKeywords?: string[]
  score?: number
  collectedAt?: string | null
}

type CredentialSurveillanceState = {
  watchlist: string[]
  items: CredentialSignal[]
  sources: ThreatIntelSource[]
  summary: {
    total: number
    trackedTerms: number
    matchedTerms: number
    highSeverity: number
  }
  lastUpdatedAt: string | null
  lastAttemptedAt: string | null
  lastError: string | null
}

type Session = {
  status: SessionStatus
  email: string
  ip: string
  plan: PlanTier | null
  startedAt: string | null
  expiresAt: string | null
}

type Target = {
  id: number
  name: string
  projectTitle: string
  payment: string
  ip: string
  scope: string
  ports: string
  profile: Profile
  schedule: string
  lastRun: string
  risk: number
  findings: number
  runCount?: number
  isCustom?: boolean
}

type ScanRun = {
  id: number
  target: string
  targetId?: number | null
  targetLabel?: string
  scope?: string
  ports?: string
  profile: Profile
  startedAt: string
  duration: string
  status: RunStatus
  score: number
  newCount: number
  fixedCount: number
  reopenedCount: number
  runCount?: number
  findings?: Finding[]
}

type ScheduledScan = {
  id: number
  targetId: number
  profile: Profile
  frequency: ScheduleFrequency
  scheduledFor: string
  enabled: boolean
  lastRunAt: string | null
  lastStatus: 'Scheduled' | 'Queued' | 'Completed' | 'Failed' | 'Stopped' | 'Target removed'
}

type ScheduleQueueEntry = {
  kind: 'explicit' | 'derived'
  schedule: ScheduledScan
  target: Target | null
  targetName: string
}

type Finding = {
  id: number
  targetId?: number | null
  title: string
  asset: string
  port: string
  severity: Severity
  status: FindingStatus
  firstSeen: string
  lastSeen: string
  summary: string
  remediation: string
}

const targetsSeed: Target[] = [
  { id: 1, name: 'Public Perimeter', projectTitle: 'Public Perimeter', payment: 'No', ip: 'www.pno.systems', scope: 'www.pno.systems', ports: '', profile: 'Balanced', schedule: 'Monthly', lastRun: '2026-04-27 16:10', risk: 76, findings: 5, runCount: 6 },
  { id: 2, name: 'Payment APIs', projectTitle: 'Payment APIs', payment: 'Yes', ip: '172.16.44.18, 172.16.44.19', scope: '172.16.44.18, 172.16.44.19', ports: '443, 8443', profile: 'Stealth', schedule: 'Monthly', lastRun: '2026-04-10 01:42', risk: 58, findings: 9, runCount: 4 },
  { id: 3, name: 'Branch West', projectTitle: 'Branch West', payment: 'No', ip: '192.168.40.0/24', scope: '192.168.40.0/24', ports: '', profile: 'Quick', schedule: 'Daily', lastRun: '2026-04-14 05:11', risk: 84, findings: 5, runCount: 3 },
]

const runsSeed: ScanRun[] = [
  { id: 301, target: 'Public Perimeter', targetId: 1, targetLabel: 'Public Perimeter', profile: 'Balanced', startedAt: '2026-04-15 03:08', duration: '18m', status: 'Completed', score: 71, newCount: 3, fixedCount: 8, reopenedCount: 1, runCount: 6 },
  { id: 302, target: 'Payment APIs', targetId: 2, targetLabel: 'Payment APIs', profile: 'Stealth', startedAt: '2026-04-10 01:42', duration: '31m', status: 'Completed', score: 58, newCount: 4, fixedCount: 2, reopenedCount: 0, runCount: 4 },
  { id: 303, target: 'Branch West', targetId: 3, targetLabel: 'Branch West', profile: 'Quick', startedAt: '2026-04-16 06:00', duration: 'Pending', status: 'Queued', score: 84, newCount: 1, fixedCount: 5, reopenedCount: 0, runCount: 3 },
  { id: 304, target: 'DMZ Extensions', targetLabel: 'DMZ Extensions', profile: 'Balanced', startedAt: '2026-04-16 10:12', duration: '12m', status: 'Running', score: 76, newCount: 0, fixedCount: 3, reopenedCount: 0, runCount: 2 },
]

const findingsSeed: Finding[] = [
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

const navItems = ['Overview', 'Targets', 'Scans', 'Vulnerabilities', 'Threat Intel', 'Leak Watch', 'Schedule', 'Reports', 'Settings'] as const

const navCodes: Record<(typeof navItems)[number], string> = {
  Overview: 'OVR',
  Targets: 'TGT',
  Scans: 'SCN',
  Vulnerabilities: 'VUL',
  'Threat Intel': 'THR',
  'Leak Watch': 'LEK',
  Schedule: 'SCH',
  Reports: 'RPT',
  Settings: 'SET',
}

const threatIntelSeed: ThreatIntelState = {
  watchlist: [],
  items: [],
  sources: [
    { key: 'cisa-kev', label: 'CISA KEV', status: 'idle', detail: 'Not refreshed yet.', lastUpdatedAt: null },
    { key: 'nvd-critical', label: 'NVD Critical CVEs', status: 'idle', detail: 'Not refreshed yet.', lastUpdatedAt: null },
    { key: 'first-epss', label: 'FIRST EPSS', status: 'idle', detail: 'Waiting for CVE enrichment.', lastUpdatedAt: null },
  ],
  summary: {
    total: 0,
    knownExploited: 0,
    critical: 0,
    high: 0,
    watchlistMatches: 0,
  },
  lastUpdatedAt: null,
  lastAttemptedAt: null,
  lastError: null,
}

const credentialSurveillanceSeed: CredentialSurveillanceState = {
  watchlist: [],
  items: [],
  sources: [
    { key: 'dark-web-credential-watch', label: 'Credential Surveillance', status: 'idle', detail: 'Add monitored terms to begin.', lastUpdatedAt: null },
  ],
  summary: {
    total: 0,
    trackedTerms: 0,
    matchedTerms: 0,
    highSeverity: 0,
  },
  lastUpdatedAt: null,
  lastAttemptedAt: null,
  lastError: null,
}

const storageKeys = {
  session: 'nis2-guardian-session',
  targets: 'nis2-guardian-targets',
  runs: 'nis2-guardian-runs',
  schedules: 'nis2-guardian-schedules',
  selectedRun: 'nis2-guardian-selected-run',
  selectedTarget: 'nis2-guardian-selected-target',
  selectedFinding: 'nis2-guardian-selected-finding',
  runtimeMigrated: 'nis2-guardian-runtime-migrated',
} as const

function readStoredJson<T>(key: string, fallback: T) {
  if (typeof window === 'undefined') {
    return fallback
  }

  const raw = window.localStorage.getItem(key)
  if (!raw) {
    return fallback
  }

  try {
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
}

function writeStoredJson<T>(key: string, value: T) {
  if (typeof window === 'undefined') {
    return
  }

  window.localStorage.setItem(key, JSON.stringify(value))
}

async function parseJsonResponse(response: Response) {
  const contentType = response.headers.get('content-type') || ''
  const raw = await response.text()

  if (!contentType.includes('application/json')) {
    throw new Error('The runtime returned a non-JSON response.')
  }

  try {
    return JSON.parse(raw) as unknown
  } catch {
    throw new Error('The runtime returned invalid JSON.')
  }
}

function normalizePlan(value: unknown): PlanTier | null {
  if (value === 'Premium' || value === 'Monthly' || value === 'Weekly' || value === 'Yearly') {
    return 'Premium'
  }
  if (value === 'Free') {
    return 'Free'
  }
  return null
}

function normalizeSessionStatus(value: unknown): SessionStatus {
  if (value === 'premium' || value === 'paid') {
    return 'premium'
  }
  if (value === 'free' || value === 'trial') {
    return 'free'
  }
  return 'anonymous'
}

function initialSession(): Session {
  const raw = readStoredJson<Session>(storageKeys.session, {
    status: 'anonymous',
    email: '',
    ip: '',
    plan: null,
    startedAt: null,
    expiresAt: null,
  })

  return {
    ...raw,
    status: normalizeSessionStatus(raw.status),
    plan: normalizePlan(raw.plan),
    expiresAt: typeof raw.expiresAt === 'string' ? raw.expiresAt : null,
  }
}

function tagClass(value: string) {
  return value.toLowerCase().replace(/\s+/g, '-')
}

function activateOnKeyDown(event: KeyboardEvent<HTMLElement>, onActivate: () => void) {
  if (event.key !== 'Enter' && event.key !== ' ') {
    return
  }

  event.preventDefault()
  onActivate()
}

function formatShortDate(value: string) {
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) {
    return value.replace('T', ' ').slice(0, 16)
  }

  const year = parsed.getFullYear()
  const month = `${parsed.getMonth() + 1}`.padStart(2, '0')
  const day = `${parsed.getDate()}`.padStart(2, '0')
  const hours = `${parsed.getHours()}`.padStart(2, '0')
  const minutes = `${parsed.getMinutes()}`.padStart(2, '0')
  return `${year}-${month}-${day} ${hours}:${minutes}`
}

function formatDateTimeLocalInput(value: string | null) {
  if (!value) {
    return ''
  }

  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return ''
  }

  const year = date.getFullYear()
  const month = `${date.getMonth() + 1}`.padStart(2, '0')
  const day = `${date.getDate()}`.padStart(2, '0')
  const hours = `${date.getHours()}`.padStart(2, '0')
  const minutes = `${date.getMinutes()}`.padStart(2, '0')
  return `${year}-${month}-${day}T${hours}:${minutes}`
}

function normalizeProfile(value: unknown): Profile {
  if (value === 'Quick' || value === 'Balanced' || value === 'Stealth') {
    return value
  }
  if (value === 'Deep') {
    return 'Stealth'
  }
  return 'Balanced'
}

function normalizeFrequency(value: unknown): ScheduleFrequency {
  if (value === 'Once' || value === 'Daily' || value === 'Monthly') {
    return value
  }
  if (value === 'Weekly') {
    return 'Monthly'
  }
  return 'Once'
}

function countRunsForTarget(runs: ScanRun[], targetId: number) {
  return runs.filter((run) => run.targetId === targetId).length
}

function hydrateTargets(incoming: Target[], existing: Target[] = [], runs: ScanRun[] = []) {
  return incoming.map((target) => {
    const current = existing.find((item) => item.id === target.id)
    const runCount = countRunsForTarget(runs, target.id)
    const projectTitle = current?.projectTitle ?? target.projectTitle ?? target.name
    const payment = current?.payment ?? target.payment ?? (/payment|billing|checkout/i.test(target.name) ? 'Yes' : 'No')
    const ip = current?.ip ?? target.ip ?? target.scope
    return {
      ...target,
      projectTitle,
      payment,
      ip,
      name: target.name || projectTitle,
      scope: target.scope || ip,
      profile: normalizeProfile(target.profile),
      schedule: current?.schedule ?? target.schedule ?? 'Once',
      runCount: runCount || current?.runCount || target.runCount || 0,
    }
  })
}

function hydrateRuns(incoming: ScanRun[], existing: ScanRun[] = [], targets: Target[] = []) {
  return incoming.map((run) => {
    const current = existing.find((item) => item.id === run.id)
    const target = (typeof run.targetId === 'number' ? targets.find((item) => item.id === run.targetId) : undefined)
      ?? targets.find((item) => item.name === run.target)
    return {
      ...run,
      profile: normalizeProfile(run.profile),
      targetId: typeof run.targetId === 'number' ? run.targetId : target?.id ?? current?.targetId ?? null,
      targetLabel: target?.projectTitle ?? current?.targetLabel ?? run.target,
      runCount: current?.runCount ?? target?.runCount ?? run.runCount ?? 0,
    }
  })
}

function hydrateSchedules(incoming: ScheduledScan[], existing: ScheduledScan[] = []) {
  return incoming.map((schedule) => {
    const current = existing.find((item) => item.id === schedule.id)
    return {
      ...schedule,
      profile: normalizeProfile(schedule.profile),
      frequency: normalizeFrequency(schedule.frequency),
      lastStatus: schedule.lastStatus ?? current?.lastStatus ?? 'Scheduled',
    }
  })
}

function targetMatchesThreat(target: Target, item: ThreatIntelItem) {
  const targetTerms = [...new Set(
    [target.ip, target.scope]
      .flatMap((value) => String(value || '').toLowerCase().split(/[,\s/]+/))
      .map((value) => value.trim())
      .filter(Boolean)
      .flatMap((value) => {
        const variants = new Set([value, value.replace(/^www\./, '')])
        if (value.includes('.')) {
          const rootToken = value.split('.')[0]
          if (rootToken.length >= 4) {
            variants.add(rootToken)
          }
        }
        return [...variants]
      }),
  )]
  const matchedWatchlist = item.matchedWatchlist ?? []

  return matchedWatchlist.some((term) => targetTerms.includes(term.toLowerCase()))
}

function completedRunsForTarget(runs: ScanRun[], target: Target | null) {
  if (!target) {
    return []
  }

  return [...runs]
    .filter((run) => run.status === 'Completed' && (
      (typeof run.targetId === 'number' && run.targetId === target.id)
      || run.target === target.name
      || run.target === target.projectTitle
    ))
    .sort((left, right) => new Date(left.startedAt).getTime() - new Date(right.startedAt).getTime())
}

function findingStatusCount(findings: Finding[], status: FindingStatus) {
  return findings.filter((finding) => finding.status === status).length
}

function findingSeverityCount(findings: Finding[], severity: Severity) {
  return findings.filter((finding) => finding.severity === severity).length
}

function buildLinePoints(values: number[], width = 520, height = 170, padding = 18) {
  if (!values.length) {
    return ''
  }

  if (values.length === 1) {
    const y = height - padding
    return `${padding},${y} ${width - padding},${y}`
  }

  const maxValue = Math.max(1, ...values)
  const usableWidth = width - padding * 2
  const usableHeight = height - padding * 2

  return values.map((value, index) => {
    const x = padding + (usableWidth * index) / (values.length - 1)
    const y = height - padding - (value / maxValue) * usableHeight
    return `${x},${y}`
  }).join(' ')
}

function parseDateTimeLocalInput(value: string) {
  if (!value) {
    return null
  }

  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) {
    return null
  }

  return parsed.toISOString()
}

function scheduleStatusLabel(schedule: ScheduledScan, targetName: string) {
  return `${targetName} · ${schedule.profile} · ${schedule.frequency}`
}

function calculateExpiry(startedAt: string | null, status: SessionStatus, plan: PlanTier | null) {
  if (!startedAt || status !== 'premium' || plan !== 'Premium') {
    return null
  }

  const base = new Date(startedAt)
  if (Number.isNaN(base.getTime())) {
    return null
  }

  base.setDate(base.getDate() + 30)
  return base.toISOString().slice(0, 10)
}

function csvEscape(value: unknown) {
  const text = String(value ?? '')
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`
  }
  return text
}

function downloadCsv(filename: string, rows: Record<string, unknown>[]) {
  const headers = rows.length ? Object.keys(rows[0]) : []
  const lines = [
    headers.map(csvEscape).join(','),
    ...rows.map((row) => headers.map((header) => csvEscape(row[header])).join(',')),
  ]
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}

function downloadHtml(filename: string, content: string) {
  const blob = new Blob([content], { type: 'text/html;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}

function escapeHtml(value: unknown) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function severityWeight(severity: Severity) {
  if (severity === 'Critical') return 4
  if (severity === 'High') return 3
  if (severity === 'Medium') return 2
  return 1
}

function reportDate(value: string) {
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) {
    return value
  }
  return parsed.toISOString().slice(0, 10)
}

function buildNis2ReportHtml(params: {
  selectedRun: ScanRun
  exportTarget: Target
  findings: Finding[]
  session: Session
  metrics: { critical: number; high: number; medium: number; low: number; open: number; fixed: number }
}) {
  const { selectedRun, exportTarget, findings, session, metrics } = params
  const sortedFindings = [...findings].sort((left, right) => severityWeight(right.severity) - severityWeight(left.severity))
  const generatedAt = new Date().toISOString()
  const findingsCards = sortedFindings
    .map((finding, index) => `
      <section class="finding-card">
        <div class="finding-head">
          <div>
            <span class="finding-kicker">Finding ${index + 1}</span>
            <h3>${escapeHtml(finding.title)}</h3>
          </div>
          <span class="severity severity-${finding.severity.toLowerCase()}">${escapeHtml(finding.severity)}</span>
        </div>
        <div class="finding-meta">
          <div><span>Asset</span><strong>${escapeHtml(finding.asset)}</strong></div>
          <div><span>Port</span><strong>${escapeHtml(finding.port)}</strong></div>
          <div><span>Status</span><strong>${escapeHtml(finding.status)}</strong></div>
          <div><span>Last Seen</span><strong>${escapeHtml(reportDate(finding.lastSeen))}</strong></div>
        </div>
        <div class="finding-copy">
          <div>
            <h4>Description</h4>
            <p>${escapeHtml(finding.summary)}</p>
          </div>
          <div>
            <h4>Recommended Remediation</h4>
            <p>${escapeHtml(finding.remediation)}</p>
          </div>
        </div>
      </section>
    `)
    .join('')

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>NIS2 Penetration Testing Report</title>
  <style>
    @page { size: A4; margin: 16mm; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, Arial, sans-serif; color: #10203a; background: #ffffff; }
    .report { width: 100%; }
    .hero { padding: 26px 28px; background: linear-gradient(135deg, #0d1f3a, #17355d 58%, #1c5b7a); color: #f6fbff; border-radius: 18px; }
    .hero-kicker { display: inline-block; font-size: 11px; letter-spacing: .18em; text-transform: uppercase; color: rgba(240, 248, 255, .74); }
    .hero h1 { margin: 10px 0 8px; font-size: 30px; line-height: 1.1; }
    .hero p { margin: 0; max-width: 760px; color: rgba(246, 251, 255, .84); font-size: 13px; line-height: 1.6; }
    .meta-grid, .summary-grid, .finding-meta { display: grid; gap: 12px; }
    .meta-grid { margin-top: 18px; grid-template-columns: repeat(4, minmax(0, 1fr)); }
    .summary-grid { grid-template-columns: repeat(4, minmax(0, 1fr)); }
    .metric, .summary-tile { border: 1px solid #d8e3f2; background: #f8fbff; border-radius: 14px; padding: 14px; }
    .hero .metric { border-color: rgba(255,255,255,.12); background: rgba(255,255,255,.07); }
    .metric span, .summary-tile span, .finding-meta span { display: block; font-size: 10px; text-transform: uppercase; letter-spacing: .16em; color: #637a99; }
    .hero .metric span { color: rgba(240,248,255,.68); }
    .metric strong, .summary-tile strong, .finding-meta strong { display: block; margin-top: 8px; font-size: 15px; color: #10203a; }
    .hero .metric strong { color: #ffffff; }
    .section { margin-top: 18px; padding: 22px 24px; border: 1px solid #d8e3f2; border-radius: 18px; background: #ffffff; }
    .section h2 { margin: 0 0 12px; font-size: 18px; color: #10203a; }
    .section p { margin: 0; font-size: 13px; line-height: 1.65; color: #334861; }
    .finding-card { margin-top: 16px; border: 1px solid #d8e3f2; border-radius: 18px; padding: 18px; background: linear-gradient(180deg, #ffffff, #f9fbfe); page-break-inside: avoid; }
    .finding-head { display: flex; justify-content: space-between; gap: 16px; align-items: flex-start; }
    .finding-kicker { font-size: 10px; text-transform: uppercase; letter-spacing: .16em; color: #60758f; }
    .finding-head h3 { margin: 8px 0 0; font-size: 20px; line-height: 1.2; color: #10203a; }
    .severity { padding: 8px 12px; border-radius: 999px; font-size: 11px; text-transform: uppercase; letter-spacing: .12em; font-weight: 700; }
    .severity-critical { background: #ffe3e3; color: #962b2b; }
    .severity-high { background: #ffe8da; color: #9d4a1d; }
    .severity-medium { background: #fff2cf; color: #8a6410; }
    .severity-low { background: #e6f5ea; color: #2f6d45; }
    .finding-meta { margin-top: 16px; grid-template-columns: repeat(4, minmax(0, 1fr)); }
    .finding-copy { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-top: 18px; }
    .finding-copy h4 { margin: 0 0 8px; font-size: 12px; text-transform: uppercase; letter-spacing: .14em; color: #60758f; }
    .finding-copy p { margin: 0; }
    .footer-note { margin-top: 18px; font-size: 11px; color: #70839c; text-align: right; }
    @media print {
      body { background: #ffffff; }
      .hero, .section, .finding-card { break-inside: avoid; }
    }
  </style>
</head>
<body>
  <main class="report">
    <section class="hero">
      <span class="hero-kicker">NIS2 Penetration Testing Report</span>
      <h1>${escapeHtml(selectedRun.target)}</h1>
      <p>Default export template for penetration testing evidence, remediation tracking, and audit-ready vulnerability review generated from the selected scan findings.</p>
      <div class="meta-grid">
        <div class="metric"><span>Report Date</span><strong>${escapeHtml(reportDate(generatedAt))}</strong></div>
        <div class="metric"><span>Scan Start</span><strong>${escapeHtml(selectedRun.startedAt)}</strong></div>
        <div class="metric"><span>Profile</span><strong>${escapeHtml(selectedRun.profile)}</strong></div>
        <div class="metric"><span>Status</span><strong>${escapeHtml(selectedRun.status)}</strong></div>
      </div>
    </section>
    <section class="section">
      <h2>Executive Summary</h2>
      <p>The assessed scope for this run was <strong>${escapeHtml(exportTarget.scope)}</strong>. The scan produced <strong>${sortedFindings.length}</strong> findings across the selected target, with priority weighted toward externally reachable management exposure, cryptographic weaknesses, and baseline drift. This template is intended to serve as the default NIS2-oriented penetration testing export for operational remediation and governance review.</p>
    </section>
    <section class="section">
      <h2>Engagement Scope And Method</h2>
      <div class="summary-grid">
        <div class="summary-tile"><span>Target</span><strong>${escapeHtml(exportTarget.name)}</strong></div>
        <div class="summary-tile"><span>Scope</span><strong>${escapeHtml(exportTarget.scope)}</strong></div>
        <div class="summary-tile"><span>Ports</span><strong>${escapeHtml(exportTarget.ports || 'Default')}</strong></div>
        <div class="summary-tile"><span>Account</span><strong>${escapeHtml(session.email || 'Premium user')}</strong></div>
      </div>
      <p style="margin-top:14px;">Collection was generated from the selected NIS2 Guardian run and reflects the vulnerability inventory recorded for that execution. Findings below are grouped as a practical remediation register and should be validated against change windows, asset ownership, and compensating controls before closure.</p>
    </section>
    <section class="section">
      <h2>Severity Overview</h2>
      <div class="summary-grid">
        <div class="summary-tile"><span>Critical</span><strong>${metrics.critical}</strong></div>
        <div class="summary-tile"><span>High</span><strong>${metrics.high}</strong></div>
        <div class="summary-tile"><span>Medium</span><strong>${metrics.medium}</strong></div>
        <div class="summary-tile"><span>Low</span><strong>${metrics.low}</strong></div>
        <div class="summary-tile"><span>Open</span><strong>${metrics.open}</strong></div>
        <div class="summary-tile"><span>Fixed</span><strong>${metrics.fixed}</strong></div>
        <div class="summary-tile"><span>Risk Score</span><strong>${escapeHtml(exportTarget.risk)}</strong></div>
        <div class="summary-tile"><span>Findings</span><strong>${sortedFindings.length}</strong></div>
      </div>
    </section>
    <section class="section">
      <h2>Detailed Findings</h2>
      ${findingsCards}
    </section>
    <section class="section">
      <h2>Remediation Guidance</h2>
      <p>Prioritize closure of Critical and High findings first, especially those affecting internet-exposed administration, authentication boundaries, and cryptographic posture. Track remediation evidence per asset owner, confirm compensating controls where immediate fixes are not possible, and rerun the target scan after changes to verify closure within the same reporting workflow.</p>
    </section>
    <p class="footer-note">Generated by NIS2 Guardian on ${escapeHtml(reportDate(generatedAt))}</p>
  </main>
</body>
</html>`
}

function percentFromProgress(progress: number) {
  return `${Math.max(0, Math.min(100, Math.round(progress)))}%`
}

function estimatedScanDurationMs(profile: Profile) {
  if (profile === 'Stealth') return 31 * 60 * 1000
  if (profile === 'Balanced') return 18 * 60 * 1000
  return 9 * 60 * 1000
}

function runOptionLabel(run: ScanRun) {
  return `${run.target} · ${run.startedAt} · ${run.status}`
}

function defaultScheduledForInput() {
  return formatDateTimeLocalInput(new Date(Date.now() + 60 * 60 * 1000).toISOString())
}

function navSerial(index: number) {
  return `${index + 1}`.padStart(2, '0')
}

function Logo() {
  return (
    <div className="brand-lockup">
      <div className="brand-mark" aria-hidden="true">
        <img className="brand-mark-image" src="/nis2-guardian-icon.svg" alt="" />
      </div>
      <div className="brand-copy">
        <KineticTitle as="strong" className="brand-title-cyber" text="NIS2 Guardian" />
        <span className="brand-subtitle-cyber">TACTICAL VALIDATION CONSOLE</span>
      </div>
    </div>
  )
}

function ShellBackdrop() {
  return (
    <div className="shell-backdrop" aria-hidden="true">
      <div className="shell-backdrop-layer shell-backdrop-grid" />
      <div className="shell-backdrop-layer shell-backdrop-scanlines" />
      <div className="shell-backdrop-layer shell-backdrop-glow" />
      <div className="shell-backdrop-layer shell-backdrop-noise" />
    </div>
  )
}

function App() {
  const [session, setSession] = useState<Session>(() => initialSession())
  const [targets, setTargets] = useState<Target[]>(() => readStoredJson<Target[]>(storageKeys.targets, targetsSeed))
  const [runs, setRuns] = useState<ScanRun[]>(() => readStoredJson<ScanRun[]>(storageKeys.runs, runsSeed))
  const [schedules, setSchedules] = useState<ScheduledScan[]>(() => readStoredJson<ScheduledScan[]>(storageKeys.schedules, []))
  const [selectedRunId, setSelectedRunId] = useState<number>(() => readStoredJson<number>(storageKeys.selectedRun, runsSeed[0].id))
  const [selectedTargetId, setSelectedTargetId] = useState<number>(() => readStoredJson<number>(storageKeys.selectedTarget, targetsSeed[0].id))
  const [selectedFindingId, setSelectedFindingId] = useState<number>(() => readStoredJson<number>(storageKeys.selectedFinding, findingsSeed[0].id))
  const [scanDepth, setScanDepth] = useState<Profile>('Balanced')
  const [reportExportFormat, setReportExportFormat] = useState<ExportFormat>('csv')
  const [activeNav, setActiveNav] = useState<(typeof navItems)[number]>('Overview')
  const [modalKind, setModalKind] = useState<ModalKind>(null)
  const [authEmail, setAuthEmail] = useState(() => initialSession().email || '')
  const [authPassword, setAuthPassword] = useState('')
  const [authStep, setAuthStep] = useState<AuthStep>('login')
  const [resetCode, setResetCode] = useState('')
  const [resetNewPassword, setResetNewPassword] = useState('')
  const [resetExpiresAt, setResetExpiresAt] = useState<string | null>(null)
  const [authMessage, setAuthMessage] = useState('')
  const [scheduleDraft, setScheduleDraft] = useState(() => ({
    targetId: targetsSeed[0].id,
    profile: 'Balanced' as Profile,
    frequency: 'Once' as ScheduleFrequency,
    scheduledFor: defaultScheduledForInput(),
  }))
  const [targetDraft, setTargetDraft] = useState({
    projectTitle: '',
    payment: 'No',
    ip: '',
    ports: '',
    schedule: 'Once' as ScheduleFrequency,
    profile: 'Balanced' as Profile,
    scheduledFor: defaultScheduledForInput(),
  })
  const [rerunDraft, setRerunDraft] = useState(() => ({
    schedule: normalizeFrequency(targetsSeed[0]?.schedule ?? 'Once'),
    scheduledFor: defaultScheduledForInput(),
  }))
  const [scanMessage, setScanMessage] = useState('')
  const [isScanning, setIsScanning] = useState(false)
  const [scanProgress, setScanProgress] = useState(0)
  const scanProgressRef = useRef<number | null>(null)
  const [threatIntel, setThreatIntel] = useState<ThreatIntelState>(threatIntelSeed)
  const [credentialSurveillance, setCredentialSurveillance] = useState<CredentialSurveillanceState>(credentialSurveillanceSeed)
  const [credentialTermDraft, setCredentialTermDraft] = useState('')
  const [isUpdatingCredentialWatchlist, setIsUpdatingCredentialWatchlist] = useState(false)
  const [threatSearch, setThreatSearch] = useState('')
  const [threatPage, setThreatPage] = useState(1)
  const [targetsPage, setTargetsPage] = useState(1)
  const [scansPage, setScansPage] = useState(1)
  const [schedulePage, setSchedulePage] = useState(1)
  const [lifecycleAnalyticsTargetId, setLifecycleAnalyticsTargetId] = useState<number | null>(null)
  const [findingsPage, setFindingsPage] = useState(1)
  const [priorityPage, setPriorityPage] = useState(1)
  const [leakSignalsPage, setLeakSignalsPage] = useState(1)

  const selectedTarget = targets.find((target) => target.id === selectedTargetId) ?? targets[0] ?? targetsSeed[0]
  const hasTargets = targets.length > 0
  const selectedRun = runs.find((run) => run.id === selectedRunId) ?? null
  const selectedRunTarget = selectedRun
    ? (
      (typeof selectedRun.targetId === 'number'
        ? targets.find((target) => target.id === selectedRun.targetId)
        : undefined)
      ?? targets.find((target) => target.name === selectedRun.target)
      ?? null
    )
    : null
  const selectedRunScope = selectedRun?.scope || selectedRunTarget?.scope || selectedTarget.scope
  const selectedRunPorts = selectedRun?.ports || selectedRunTarget?.ports || ''
  const selectedRunProfile = normalizeProfile(selectedRun?.profile || selectedRunTarget?.profile || selectedTarget.profile)
  const selectedRunSchedule = selectedRunTarget?.schedule || 'On-demand'
  const selectedRunLastRun = selectedRun?.startedAt || selectedRunTarget?.lastRun || selectedTarget.lastRun
  const selectedRunRisk = selectedRun?.score ?? selectedRunTarget?.risk ?? selectedTarget.risk
  const activeRun = runs.find((run) => run.status === 'Running' || run.status === 'Queued') ?? null
  const selectedRunFindings = selectedRun?.findings ?? []
  const selectedFinding = selectedRunFindings.find((finding) => finding.id === selectedFindingId) ?? selectedRunFindings[0] ?? null
  const lifecycleAnalyticsTarget = targets.find((target) => target.id === (lifecycleAnalyticsTargetId ?? selectedTargetId)) ?? selectedTarget ?? null
  const lifecycleAnalyticsRuns = useMemo(() => completedRunsForTarget(runs, lifecycleAnalyticsTarget), [runs, lifecycleAnalyticsTarget])
  const lifecycleAnalyticsLatestRun = lifecycleAnalyticsRuns[lifecycleAnalyticsRuns.length - 1] ?? null
  const lifecycleAnalyticsFindings = lifecycleAnalyticsLatestRun?.findings ?? []
  const lifecycleAnalyticsWindow = lifecycleAnalyticsRuns.slice(-6)
  const lifecycleRunLabels = lifecycleAnalyticsWindow.map((run) => formatShortDate(run.startedAt).slice(5, 16))
  const lifecycleFindingsSeries = lifecycleAnalyticsWindow.map((run) => (run.findings ?? []).length)
  const lifecycleOpenSeries = lifecycleAnalyticsWindow.map((run) => (run.findings ?? []).filter((finding) => finding.status !== 'Fixed').length)
  const lifecycleScoreSeries = lifecycleAnalyticsWindow.map((run) => run.score)
  const lifecycleFixedSeries = lifecycleAnalyticsWindow.map((run) => findingStatusCount(run.findings ?? [], 'Fixed'))
  const lifecycleHighSeries = lifecycleAnalyticsWindow.map((run) => findingSeverityCount(run.findings ?? [], 'High'))
  const lifecycleMediumSeries = lifecycleAnalyticsWindow.map((run) => findingSeverityCount(run.findings ?? [], 'Medium'))
  const selectedScheduleTarget = targets.find((target) => target.id === scheduleDraft.targetId) ?? targets[0] ?? null
  const scheduleQueueEntries = useMemo<ScheduleQueueEntry[]>(() => {
    return schedules.map((schedule) => {
      const target = targets.find((item) => item.id === schedule.targetId) ?? null
      return {
        kind: 'explicit' as const,
        schedule,
        target,
        targetName: target?.name ?? 'Missing target',
      }
    })
    .sort((left, right) => {
      return new Date(left.schedule.scheduledFor).getTime() - new Date(right.schedule.scheduledFor).getTime()
    })
  }, [schedules, targets])

  const isAuthenticated = session.status !== 'anonymous'
  const isPremium = session.status === 'premium'
  const currentMode = session.status === 'anonymous' ? 'Not connected' : session.status === 'free' ? 'Free workspace' : 'Premium workspace'
  const workspaceExpires = session.expiresAt ?? calculateExpiry(session.startedAt, session.status, session.plan)

  useEffect(() => {
    if (selectedRunFindings.length) {
      setSelectedFindingId(selectedRunFindings[0].id)
    } else {
      setSelectedFindingId(0)
    }
  }, [selectedRunId])

  useEffect(() => {
    if (!runs.length) {
      if (selectedRunId !== 0) {
        setSelectedRunId(0)
      }
      return
    }

    if (!runs.some((run) => run.id === selectedRunId)) {
      setSelectedRunId(runs[0].id)
    }
  }, [runs, selectedRunId])

  const metrics = useMemo(() => {
    const source = selectedRun ? selectedRunFindings : []
    const critical = source.filter((finding) => finding.severity === 'Critical').length
    const high = source.filter((finding) => finding.severity === 'High').length
    const medium = source.filter((finding) => finding.severity === 'Medium').length
    const low = source.filter((finding) => finding.severity === 'Low').length
    const fixed = source.filter((finding) => finding.status === 'Fixed').length
    const open = source.filter((finding) => finding.status !== 'Fixed').length
    return { critical, high, medium, low, open, fixed }
  }, [selectedRunFindings])
  const heroStats = useMemo(() => {
    switch (activeNav) {
      case 'Targets':
        return [
          { label: 'Target groups', value: String(targets.length) },
          { label: 'Profile', value: selectedTarget.profile },
          { label: 'Risk', value: String(selectedTarget.risk) },
          { label: 'Schedule', value: selectedTarget.schedule },
        ]
      case 'Scans':
        return [
          { label: 'Runs', value: String(runs.length) },
          { label: 'Active', value: activeRun?.status ?? 'Idle' },
          { label: 'Profile', value: selectedRun?.profile ?? selectedTarget.profile },
          { label: 'Score', value: selectedRun ? String(selectedRun.score) : String(selectedTarget.risk) },
        ]
      case 'Vulnerabilities':
        return [
          { label: 'Critical', value: String(metrics.critical) },
          { label: 'High', value: String(metrics.high) },
          { label: 'Open', value: String(metrics.open) },
          { label: 'Fixed', value: String(metrics.fixed) },
        ]
      case 'Threat Intel':
        return [
          { label: 'Items', value: String(threatIntel.summary.total) },
          { label: 'KEV', value: String(threatIntel.summary.knownExploited) },
          { label: 'Search', value: threatSearch ? 'Filtered' : 'All' },
          { label: 'Feeds ready', value: `${threatIntel.sources.filter((source) => source.status === 'ready').length}/${threatIntel.sources.length}` },
        ]
      case 'Leak Watch':
        return [
          { label: 'Signals', value: String(credentialSurveillance.summary.total) },
          { label: 'Tracked terms', value: String(credentialSurveillance.summary.trackedTerms) },
          { label: 'High severity', value: String(credentialSurveillance.summary.highSeverity) },
          { label: 'Sources', value: String(credentialSurveillance.sources.length) },
        ]
      case 'Schedule':
        return [
          { label: 'Queued jobs', value: String(scheduleQueueEntries.length) },
          { label: 'Next run', value: scheduleQueueEntries[0]?.targetName ?? 'None' },
          { label: 'Profile', value: scheduleQueueEntries[0]?.schedule.profile ?? 'None' },
          { label: 'Repeat', value: scheduleQueueEntries[0]?.schedule.frequency ?? 'None' },
        ]
      case 'Reports':
        return [
          { label: 'Format', value: reportExportFormat === 'csv' ? 'CSV' : 'NIS2 PDF' },
          { label: 'Run', value: selectedRun ? selectedRun.target : 'None' },
          { label: 'Findings', value: String(selectedRunFindings.length) },
          { label: 'Access', value: isPremium ? 'Premium' : 'Free' },
        ]
      case 'Settings':
        return [
          { label: 'Workspace', value: currentMode },
          { label: 'Plan', value: session.plan ?? 'Free' },
          { label: 'Login', value: isAuthenticated ? 'Connected' : 'Offline' },
          { label: 'Expiry', value: workspaceExpires ?? 'No expiry' },
        ]
      case 'Overview':
      default:
        return [
          { label: 'Live target', value: selectedTarget.name },
          { label: 'Risk', value: String(selectedRunRisk) },
          { label: 'Profile', value: selectedRunProfile },
          { label: 'Queue', value: activeRun?.status ?? 'Idle' },
        ]
    }
  }, [
    activeNav,
    activeRun?.status,
    credentialSurveillance.sources.length,
    credentialSurveillance.summary.highSeverity,
    credentialSurveillance.summary.total,
    credentialSurveillance.summary.trackedTerms,
    currentMode,
    isAuthenticated,
    isPremium,
    metrics.critical,
    metrics.fixed,
    metrics.high,
    metrics.open,
    reportExportFormat,
    runs.length,
    scheduleDraft.frequency,
    scheduleDraft.profile,
    scheduleQueueEntries.length,
    selectedRun,
    selectedRunFindings.length,
    selectedRunProfile,
    selectedRunRisk,
    selectedScheduleTarget?.name,
    selectedTarget.name,
    selectedTarget.profile,
    selectedTarget.risk,
    selectedTarget.schedule,
    session.email,
    session.plan,
    threatIntel.sources,
    threatIntel.summary.knownExploited,
    threatIntel.summary.total,
    threatSearch,
    targets.length,
    workspaceExpires,
  ])
  const heroTicker = useMemo(() => {
    return [
      `UNIT ${navCodes[activeNav]} // ${currentMode.toUpperCase()}`,
      `ACTIVE TARGET // ${selectedTarget.name.toUpperCase()}`,
      `RISK SCORE // ${selectedRunRisk}`,
      `PROFILE // ${selectedRunProfile.toUpperCase()}`,
      `QUEUE // ${(activeRun?.status ?? 'Idle').toUpperCase()}`,
      `RUNS // ${runs.length}`,
      `TARGETS // ${targets.length}`,
      `SEARCH // ${(threatSearch || 'ALL').toUpperCase()}`,
  ]
  }, [
    activeNav,
    activeRun?.status,
    currentMode,
    runs.length,
    selectedRunProfile,
    selectedRunRisk,
    selectedTarget.name,
    targets.length,
    threatSearch,
  ])

  async function fetchRuntimeState(message?: string) {
    const response = await fetch('/api/state')
    if (!response.ok) {
      throw new Error('Local runtime is not available.')
    }

    const payload = await parseJsonResponse(response) as Record<string, unknown>
    const nextRuns = hydrateRuns(Array.isArray(payload.jobs) ? payload.jobs as ScanRun[] : [], runs, targets)
    const nextTargets = hydrateTargets(Array.isArray(payload.targets) ? payload.targets as Target[] : [], targets, nextRuns)
    const normalizedRuns = hydrateRuns(nextRuns, runs, nextTargets)
    const nextSchedules = hydrateSchedules(Array.isArray(payload.schedules) ? payload.schedules as ScheduledScan[] : [], schedules)
    setTargets(nextTargets)
    setRuns(normalizedRuns)
    setSchedules(nextSchedules)
    if (payload.threatIntel && typeof payload.threatIntel === 'object') {
      const nextThreatIntel = payload.threatIntel as ThreatIntelState
      setThreatIntel(nextThreatIntel)
    }
    if (payload.credentialSurveillance && typeof payload.credentialSurveillance === 'object') {
      setCredentialSurveillance(payload.credentialSurveillance as CredentialSurveillanceState)
    }
    if (payload.auth && typeof payload.auth === 'object') {
      const auth = payload.auth as Record<string, unknown>
      setSession({
        status: normalizeSessionStatus(auth.status),
        email: String(auth.email || ''),
        ip: String(auth.ip || ''),
        plan: normalizePlan(auth.plan),
        startedAt: typeof auth.startedAt === 'string' ? auth.startedAt : null,
        expiresAt: typeof auth.expiresAt === 'string' ? auth.expiresAt : null,
      })
    }
    if (message) {
      setScanMessage(message)
    }
  }

  function openAuth(tab: AuthTab = 'login') {
    void tab
    setAuthStep('login')
    setAuthMessage('')
    setAuthEmail(session.email || '')
    setAuthPassword('')
    setResetCode('')
    setResetNewPassword('')
    setResetExpiresAt(null)
    setModalKind('auth')
  }

  function closeModal() {
    setModalKind(null)
    setLifecycleAnalyticsTargetId(null)
    setAuthStep('login')
    setAuthMessage('')
  }

  function clearScanTimers() {
    if (scanProgressRef.current !== null) {
      window.clearInterval(scanProgressRef.current)
      scanProgressRef.current = null
    }
  }

  async function refreshConsoleState(message = '') {
    try {
      await fetchRuntimeState(message)
    } catch (error) {
      setScanMessage(error instanceof Error ? error.message : 'Local runtime is not available.')
    }
  }

  async function clearRuns() {
    await fetch('/api/scans', { method: 'DELETE' })
    await fetchRuntimeState('Run history cleared.')
  }

  async function refreshThreatIntelFeed() {
    try {
      const response = await fetch('/api/threat-intel/refresh', { method: 'POST' })
      const payload = await parseJsonResponse(response) as ThreatIntelState | { error?: string }
      if (!response.ok) {
        throw new Error('error' in payload && payload.error ? payload.error : 'Threat intelligence refresh failed.')
      }
      setThreatIntel(payload as ThreatIntelState)
      setScanMessage('')
    } catch (error) {
      setScanMessage(error instanceof Error ? error.message : 'Threat intelligence refresh failed.')
    }
  }

  async function refreshCredentialSurveillanceFeed() {
    try {
      const response = await fetch('/api/credential-surveillance/refresh', { method: 'POST' })
      const payload = await parseJsonResponse(response) as CredentialSurveillanceState | { error?: string }
      if (!response.ok) {
        throw new Error('error' in payload && payload.error ? payload.error : 'Credential surveillance refresh failed.')
      }
      const nextState = payload as CredentialSurveillanceState
      setCredentialSurveillance(nextState)
      setScanMessage(nextState.lastError || '')
    } catch (error) {
      setScanMessage(error instanceof Error ? error.message : 'Credential surveillance refresh failed.')
    }
  }

  async function saveCredentialWatchlist(nextWatchlist: string[]) {
    const response = await fetch('/api/credential-surveillance/watchlist', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ watchlist: nextWatchlist }),
    })
    const payload = await parseJsonResponse(response) as CredentialSurveillanceState | { error?: string }
    if (!response.ok) {
      throw new Error('error' in payload && payload.error ? payload.error : 'Unable to update monitored terms.')
    }
    setCredentialSurveillance(payload as CredentialSurveillanceState)
  }

  async function addCredentialWatchTerm() {
    const term = credentialTermDraft.trim()
    if (!term) {
      return
    }
    if (credentialSurveillance.watchlist.includes(term)) {
      setCredentialTermDraft('')
      return
    }
    const previousWatchlist = credentialSurveillance.watchlist
    const nextWatchlist = [...previousWatchlist, term]
    try {
      setIsUpdatingCredentialWatchlist(true)
      setCredentialSurveillance((current) => ({
        ...current,
        watchlist: nextWatchlist,
      }))
      setCredentialTermDraft('')
      await saveCredentialWatchlist(nextWatchlist)
      setScanMessage('')
    } catch (error) {
      setCredentialSurveillance((current) => ({
        ...current,
        watchlist: previousWatchlist,
      }))
      setScanMessage(error instanceof Error ? error.message : 'Unable to update monitored terms.')
    } finally {
      setIsUpdatingCredentialWatchlist(false)
    }
  }

  async function removeCredentialWatchTerm(term: string) {
    const previousWatchlist = credentialSurveillance.watchlist
    const nextWatchlist = previousWatchlist.filter((entry) => entry !== term)
    try {
      setIsUpdatingCredentialWatchlist(true)
      setCredentialSurveillance((current) => ({
        ...current,
        watchlist: nextWatchlist,
      }))
      await saveCredentialWatchlist(nextWatchlist)
      setScanMessage('')
    } catch (error) {
      setCredentialSurveillance((current) => ({
        ...current,
        watchlist: previousWatchlist,
      }))
      setScanMessage(error instanceof Error ? error.message : 'Unable to update monitored terms.')
    } finally {
      setIsUpdatingCredentialWatchlist(false)
    }
  }

  async function removeSelectedRun() {
    if (!selectedRun) {
      return
    }

    await fetch(`/api/scans/${selectedRun.id}`, { method: 'DELETE' })
    await fetchRuntimeState(`Removed run for ${selectedRun.target}.`)
  }

  function clearFindings() {
    setSelectedFindingId(0)
    setScanMessage('')
  }

  async function removeSelectedFinding() {
    if (!selectedRun || !selectedFinding) {
      return
    }

    await fetch(`/api/scans/${selectedRun.id}/findings/${encodeURIComponent(String(selectedFinding.id))}`, { method: 'DELETE' })
    await fetchRuntimeState(`Removed finding ${selectedFinding.title}.`)
  }

  async function eraseTargets() {
    await fetch('/api/targets', { method: 'DELETE' })
    await fetchRuntimeState('Target list cleared.')
    setSelectedTargetId(0)
    setSelectedFindingId(0)
    setTargetDraft({
      projectTitle: '',
      payment: 'No',
      ip: '',
      ports: '',
      schedule: 'Once',
      profile: 'Balanced',
      scheduledFor: defaultScheduledForInput(),
    })
  }

  async function removeSelectedTarget() {
    if (!hasTargets) {
      return
    }

    await fetch(`/api/targets/${selectedTarget.id}`, { method: 'DELETE' })
    await fetchRuntimeState(`Removed target ${selectedTarget.name}.`)
  }

  function startProgressAnimation(profile: Profile, startedAtMs = Date.now()) {
    const expectedDurationMs = estimatedScanDurationMs(profile)
    setScanProgress(4)
    if (scanProgressRef.current !== null) {
      window.clearInterval(scanProgressRef.current)
    }

    scanProgressRef.current = window.setInterval(() => {
      const elapsedMs = Date.now() - startedAtMs
      const progress = Math.min(96, 4 + (elapsedMs / expectedDurationMs) * 92)
      setScanProgress(progress)
    }, 1000)
  }

  function handleNav(item: (typeof navItems)[number]) {
    setActiveNav(item)
  }

  async function exportReport() {
    if (!selectedRun) {
      setScanMessage('Select a scan before exporting.')
      return
    }

    if (!isPremium) {
      setScanMessage('Report export is available only for premium users.')
      return
    }

    const exportTarget = targets.find((target) => target.name === selectedRun.target) ?? targets[0] ?? targetsSeed[0]
    const exportRows = (selectedRun.findings ?? []).map((finding) => {
      return {
        scan_target: selectedRun.target,
        scan_status: selectedRun.status,
        scan_started: selectedRun.startedAt,
        scan_duration: selectedRun.duration,
        ip: finding.asset,
        vulnerability: finding.title,
        severity: finding.severity,
        status: finding.status,
        port: finding.port,
        risk_score: exportTarget?.risk ?? 0,
        first_seen: finding.firstSeen,
        last_seen: finding.lastSeen,
        recommendation: finding.remediation,
        summary: finding.summary,
      }
    })

    if (!exportRows.length) {
      setScanMessage('Selected scan has no findings to export.')
      return
    }

    if (reportExportFormat === 'csv') {
      downloadCsv(`nis2-guardian-report-${new Date().toISOString().slice(0, 10)}.csv`, exportRows)
      setScanMessage('CSV report exported.')
      return
    }

    const reportHtml = buildNis2ReportHtml({
      selectedRun,
      exportTarget,
      findings: selectedRun.findings ?? [],
      session,
      metrics,
    })

    const exportFilename = `nis2-template-report-${new Date().toISOString().slice(0, 10)}.pdf`

    if (window.guardianDesktop?.exportPdf) {
      try {
        const result = await window.guardianDesktop.exportPdf({ filename: exportFilename, html: reportHtml })
        if (result?.canceled) {
          setScanMessage('PDF export canceled.')
          return
        }
        setScanMessage(result?.filePath ? `PDF report exported to ${result.filePath}.` : 'PDF report exported.')
        return
      } catch (error) {
        setScanMessage(error instanceof Error ? error.message : 'PDF export failed.')
        return
      }
    }

    downloadHtml(exportFilename.replace(/\.pdf$/i, '.html'), reportHtml)
    setScanMessage('HTML fallback exported because desktop PDF export is unavailable.')
  }

  async function handleStopScan() {
    if (!activeRun) {
      return
    }

    await fetch(`/api/scans/${activeRun.id}/stop`, { method: 'POST' })
    await fetchRuntimeState('Scan stopped.')
  }

  function openNewTarget() {
    if (!isAuthenticated) {
      openAuth('login')
      return
    }

    setTargetDraft({
      projectTitle: '',
      payment: 'No',
      ip: '',
      ports: '',
      schedule: 'Once',
      profile: 'Balanced',
      scheduledFor: defaultScheduledForInput(),
    })
    setModalKind('target')
  }

  async function startScanForTarget(
    target: Target,
    profile: Profile,
    options: { navigateToOverview?: boolean; source?: 'manual' | 'schedule'; scheduleId?: number } = {},
  ) {
    if (!isAuthenticated) {
      openAuth('login')
      return
    }

    if (activeRun) {
      setScanMessage('Another scan is already running.')
      return
    }

    clearScanTimers()
    setScanProgress(0)
    setSelectedTargetId(target.id)
    if (options.navigateToOverview) {
      setActiveNav('Overview')
    }
    try {
      const response = await fetch('/api/scans/start', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          target: target.name,
          targetId: target.id,
          scope: target.scope,
          ports: target.ports,
          profile,
          scheduleId: options.scheduleId,
          source: options.source ?? 'manual',
        }),
      })

      const payload = await response.json().catch(() => ({}))
      if (!response.ok) {
        throw new Error(payload.error || 'Local runtime is not available.')
      }

      await fetchRuntimeState(`${options.source === 'schedule' ? 'Scheduled' : 'Queued'} ${profile} scan for ${target.name}`)
      if (payload.jobId) {
        setSelectedRunId(Number(payload.jobId))
      }
    } catch (error) {
      setScanMessage(error instanceof Error ? error.message : 'Local runtime is not available.')
    }
  }

  async function handleStartScan() {
    if (!targets.length) {
      setScanMessage('Add a target before launching a scan.')
      return
    }

    setScanDepth(selectedTarget.profile)
    setRerunDraft({
      schedule: normalizeFrequency(selectedTarget.schedule || 'Once'),
      scheduledFor: defaultScheduledForInput(),
    })
    setModalKind('start-scan')
  }

  function updateSelectedTargetSchedule(schedule: ScheduleFrequency) {
    setTargets((current) => current.map((target) => (
      target.id === selectedTargetId
        ? { ...target, schedule }
        : target
    )))
  }

  async function syncScheduledScan(targetId: number, profile: Profile, frequency: ScheduleFrequency, scheduledForInput: string) {
    const existingSchedules = schedules.filter((schedule) => schedule.targetId === targetId)

    for (const schedule of existingSchedules) {
      await fetch(`/api/schedules/${schedule.id}`, { method: 'DELETE' })
    }

    if (frequency === 'Once') {
      setSchedules((current) => current.filter((schedule) => schedule.targetId !== targetId))
      return
    }

    const scheduledFor = parseDateTimeLocalInput(scheduledForInput)
    if (!scheduledFor) {
      throw new Error('Choose a valid schedule date and time.')
    }

    if (new Date(scheduledFor).getTime() <= Date.now()) {
      throw new Error('Scheduled time must be in the future.')
    }

    const response = await fetch('/api/schedules', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        targetId,
        profile,
        frequency,
        scheduledFor,
      }),
    })
    const payload = await response.json()
    if (!response.ok) {
      throw new Error(payload.error || 'Unable to create schedule.')
    }

    setSchedules(hydrateSchedules(payload.schedules ?? [], schedules))
  }

  async function handleAuthSubmit() {
    const cleanEmail = authEmail.trim().toLowerCase()
    const cleanPassword = authPassword.trim()

    if (!cleanEmail) {
      setAuthMessage('Use a valid email address.')
      return
    }

    if (!cleanPassword) {
      setAuthMessage('Password is required.')
      return
    }

    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: cleanEmail,
          password: cleanPassword,
        }),
      })
      const payload = await response.json()
      if (!response.ok) {
        setAuthMessage(payload.error || 'Authentication failed.')
        return
      }

      const nextSession = payload.session ?? {}
      setSession({
        status: normalizeSessionStatus(nextSession.status),
        email: String(nextSession.email || cleanEmail),
        ip: String(nextSession.ip || 'server'),
        plan: normalizePlan(nextSession.plan),
        startedAt: typeof nextSession.startedAt === 'string' ? nextSession.startedAt : null,
        expiresAt: typeof nextSession.expiresAt === 'string' ? nextSession.expiresAt : null,
      })
      setModalKind(null)
      setAuthMessage('')
      setScanMessage('')
    } catch (error) {
      setAuthMessage(error instanceof Error ? error.message : 'Authentication failed.')
    }
  }

  async function handleRequestReset() {
    const cleanEmail = authEmail.trim().toLowerCase()
    if (!cleanEmail) {
      setAuthMessage('Use a valid email address.')
      return
    }

    try {
      const response = await fetch('/api/auth/request-reset', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: cleanEmail }),
      })
      const payload = await response.json()
      if (!response.ok) {
        setAuthMessage(payload.error || 'Unable to request reset code.')
        return
      }

      setResetExpiresAt(typeof payload.expiresAt === 'string' ? payload.expiresAt : null)
      setAuthStep('reset-password')
      setAuthMessage(typeof payload.code === 'string' ? `Reset code: ${payload.code}` : 'Reset code created.')
    } catch (error) {
      setAuthMessage(error instanceof Error ? error.message : 'Unable to request reset code.')
    }
  }

  async function handleResetPassword() {
    const cleanEmail = authEmail.trim().toLowerCase()
    const cleanCode = resetCode.trim().toUpperCase()
    const cleanPassword = resetNewPassword.trim()

    if (!cleanEmail) {
      setAuthMessage('Use a valid email address.')
      return
    }
    if (!cleanCode) {
      setAuthMessage('Reset code is required.')
      return
    }
    if (!cleanPassword) {
      setAuthMessage('New password is required.')
      return
    }

    try {
      const response = await fetch('/api/auth/reset-password', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: cleanEmail,
          code: cleanCode,
          newPassword: cleanPassword,
        }),
      })
      const payload = await response.json()
      if (!response.ok) {
        setAuthMessage(payload.error || 'Unable to reset password.')
        return
      }

      setAuthStep('login')
      setAuthPassword('')
      setResetCode('')
      setResetNewPassword('')
      setResetExpiresAt(null)
      setAuthMessage('Password changed. You can log in now.')
    } catch (error) {
      setAuthMessage(error instanceof Error ? error.message : 'Unable to reset password.')
    }
  }

  async function handleCreateTarget() {
    if (!isAuthenticated) {
      openAuth('login')
      return
    }

    if (!targetDraft.projectTitle.trim() || !targetDraft.ip.trim()) {
      return
    }

    const response = await fetch('/api/targets', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: targetDraft.projectTitle.trim(),
        projectTitle: targetDraft.projectTitle.trim(),
        payment: targetDraft.payment,
        ip: targetDraft.ip.trim(),
        scope: targetDraft.ip.trim(),
        ports: targetDraft.ports.trim(),
        schedule: targetDraft.schedule,
        profile: targetDraft.profile,
      }),
    })
    const payload = await response.json()
    if (!response.ok) {
      setScanMessage(payload.error || 'Unable to create target.')
      return
    }

    const createdTarget = payload.target
      ? hydrateTargets([payload.target as Target], targets, runs)[0]
      : {
          id: Date.now(),
          name: targetDraft.projectTitle.trim(),
          projectTitle: targetDraft.projectTitle.trim(),
          payment: targetDraft.payment,
          ip: targetDraft.ip.trim(),
          scope: targetDraft.ip.trim(),
          ports: targetDraft.ports.trim(),
          profile: targetDraft.profile,
          schedule: targetDraft.schedule,
          lastRun: 'Not yet',
          risk: 0,
          findings: 0,
          runCount: 0,
          isCustom: true,
        } satisfies Target
    const mergedTargets = payload.targets
      ? hydrateTargets(payload.targets as Target[], [...targets, createdTarget], runs)
      : [...targets, createdTarget]
    setTargets(mergedTargets)
    setSelectedTargetId(createdTarget.id)
    try {
      await syncScheduledScan(createdTarget.id, targetDraft.profile, targetDraft.schedule, targetDraft.scheduledFor)
    } catch (error) {
      setScanMessage(error instanceof Error ? error.message : 'Unable to save target schedule.')
      return
    }

    setModalKind(null)
    await startScanForTarget(createdTarget, targetDraft.profile, {
      navigateToOverview: true,
      source: 'manual',
    })
  }

  async function removeSchedule(scheduleId: number) {
    await fetch(`/api/schedules/${scheduleId}`, { method: 'DELETE' })
    await fetchRuntimeState('Schedule removed.')
  }

  async function toggleSchedule(scheduleId: number) {
    await fetch(`/api/schedules/${scheduleId}`, { method: 'PATCH' })
    await fetchRuntimeState('Schedule updated.')
  }

  async function rerunScheduledScan(entry: ScheduleQueueEntry) {
    if (!entry.target) {
      setScanMessage('This schedule no longer has an available target.')
      return
    }

    await startScanForTarget(entry.target, entry.schedule.profile, {
      navigateToOverview: true,
      source: 'schedule',
      scheduleId: entry.kind === 'explicit' ? entry.schedule.id : undefined,
    })
  }

  async function handleRerunSubmit() {
    if (!hasTargets || isScanning) {
      return
    }

    const nextTarget = targets.find((target) => target.id === selectedTargetId) ?? selectedTarget

    try {
      await syncScheduledScan(nextTarget.id, scanDepth, rerunDraft.schedule, rerunDraft.scheduledFor)
      updateSelectedTargetSchedule(rerunDraft.schedule)
    } catch (error) {
      setScanMessage(error instanceof Error ? error.message : 'Unable to save target schedule.')
      return
    }

    closeModal()
    await startScanForTarget(nextTarget, scanDepth, {
      navigateToOverview: activeNav === 'Targets' || activeNav === 'Scans',
      source: 'manual',
    })
  }

  async function handleLogout() {
    try {
      const response = await fetch('/api/auth/logout', { method: 'POST' })
      const payload = await response.json()
      const nextSession = payload.session ?? {}
      setSession({
        status: normalizeSessionStatus(nextSession.status),
        email: String(nextSession.email || ''),
        ip: String(nextSession.ip || ''),
        plan: normalizePlan(nextSession.plan),
        startedAt: typeof nextSession.startedAt === 'string' ? nextSession.startedAt : null,
        expiresAt: typeof nextSession.expiresAt === 'string' ? nextSession.expiresAt : null,
      })
    } catch {
      setSession({
        status: 'anonymous',
        email: '',
        ip: '',
        plan: null,
        startedAt: null,
        expiresAt: null,
      })
    }
    setModalKind('auth')
    setAuthMessage('')
  }

  useEffect(() => {
    writeStoredJson(storageKeys.session, session)
  }, [session])

  useEffect(() => {
    writeStoredJson(storageKeys.selectedRun, selectedRunId)
  }, [selectedRunId])

  useEffect(() => {
    writeStoredJson(storageKeys.selectedTarget, selectedTargetId)
  }, [selectedTargetId])

  useEffect(() => {
    writeStoredJson(storageKeys.selectedFinding, selectedFindingId)
  }, [selectedFindingId])

  useEffect(() => {
    writeStoredJson(storageKeys.targets, targets)
  }, [targets])

  useEffect(() => {
    writeStoredJson(storageKeys.runs, runs)
  }, [runs])

  useEffect(() => {
    writeStoredJson(storageKeys.schedules, schedules)
  }, [schedules])

  useEffect(() => {
    if (!targets.length) {
      return
    }

    if (!targets.some((target) => target.id === scheduleDraft.targetId)) {
      setScheduleDraft((current) => ({
        ...current,
        targetId: targets[0].id,
      }))
    }
  }, [targets, scheduleDraft.targetId])

  useEffect(() => {
    return () => {
      clearScanTimers()
    }
  }, [])

  useEffect(() => {
    void (async () => {
      try {
        const migrated = readStoredJson<boolean>(storageKeys.runtimeMigrated, false)
        if (!migrated) {
          const legacyTargets = readStoredJson<Target[]>(storageKeys.targets, [])
          const legacyRuns = readStoredJson<ScanRun[]>(storageKeys.runs, [])
          const legacySchedules = readStoredJson<ScheduledScan[]>(storageKeys.schedules, [])
          if (legacyTargets.length || legacyRuns.length || legacySchedules.length) {
            await fetch('/api/bootstrap-state', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({
                targets: legacyTargets,
                runs: legacyRuns,
                schedules: legacySchedules,
              }),
            })
          }
          writeStoredJson(storageKeys.runtimeMigrated, true)
        }

        await fetchRuntimeState()
      } catch {
        // Keep the last known UI state if the runtime is unavailable.
      }
    })()

    const intervalId = window.setInterval(() => {
      void fetchRuntimeState().catch(() => {})
    }, 5000)
    return () => {
      window.clearInterval(intervalId)
    }
  }, [])

  useEffect(() => {
    if (!activeRun) {
      clearScanTimers()
      setIsScanning(false)
      setScanProgress(0)
      return
    }

    setIsScanning(true)
    const parsedStartedAt = Date.parse(activeRun.startedAt)
    const startedAtMs = Number.isNaN(parsedStartedAt) ? Date.now() : parsedStartedAt
    startProgressAnimation(activeRun.profile, startedAtMs)

    return () => {
      clearScanTimers()
    }
  }, [activeRun?.id, activeRun?.status])

  function renderModals() {
    const analyticsLifecycleSlices = [
      { label: 'New', value: lifecycleAnalyticsFindings.filter((finding) => finding.status === 'New').length, color: '#ef4423' },
      { label: 'Open', value: lifecycleAnalyticsFindings.filter((finding) => finding.status === 'Open').length, color: '#f59e0b' },
      { label: 'Fixed', value: lifecycleAnalyticsFindings.filter((finding) => finding.status === 'Fixed').length, color: '#22c55e' },
    ]

    return (
      <>
        {modalKind === 'auth' ? (
          <div className="modal-backdrop" role="presentation">
            <div className="modal-card auth-modal" role="dialog" aria-modal="true" aria-labelledby="auth-title">
              <div className="modal-head">
                <div>
                  <span className="section-tag">Access</span>
                  <h2 id="auth-title">
                    {authStep === 'login' ? 'Login' : authStep === 'request-reset' ? 'Forgot password' : 'Reset password'}
                  </h2>
                </div>
                <button type="button" className="modal-close" onClick={closeModal} aria-label="Close dialog">
                  ×
                </button>
              </div>

              <form
                className="modal-body"
                onSubmit={(event) => {
                  event.preventDefault()
                  if (authStep === 'login') {
                    void handleAuthSubmit()
                    return
                  }
                  if (authStep === 'request-reset') {
                    void handleRequestReset()
                    return
                  }
                  void handleResetPassword()
                }}
              >
                <label className="field">
                  <span>Email</span>
                  <input
                    type="email"
                    value={authEmail}
                    onChange={(event) => setAuthEmail(event.target.value)}
                    placeholder="name@company.com"
                  />
                </label>

                {authStep === 'login' ? (
                  <label className="field">
                    <span>Password</span>
                    <input
                      type="password"
                      value={authPassword}
                      onChange={(event) => setAuthPassword(event.target.value)}
                      placeholder="••••••••"
                    />
                  </label>
                ) : null}

                {authStep === 'reset-password' ? (
                  <>
                    <label className="field">
                      <span>Reset code</span>
                      <input
                        type="text"
                        value={resetCode}
                        onChange={(event) => setResetCode(event.target.value.toUpperCase())}
                        placeholder="ABC123"
                      />
                    </label>

                    <label className="field">
                      <span>New password</span>
                      <input
                        type="password"
                        value={resetNewPassword}
                        onChange={(event) => setResetNewPassword(event.target.value)}
                        placeholder="New password"
                      />
                    </label>
                  </>
                ) : null}

                {authStep === 'reset-password' && resetExpiresAt ? (
                  <p className="mini-note">Code expires at {formatShortDate(resetExpiresAt)}.</p>
                ) : null}

                <div className="auth-footer">
                  {authStep === 'login' ? (
                    <>
                      <button className="button primary" type="submit">Login</button>
                      <button className="button secondary" type="button" onClick={() => { setAuthStep('request-reset'); setAuthMessage('') }}>
                        Forgot password
                      </button>
                    </>
                  ) : null}

                  {authStep === 'request-reset' ? (
                    <>
                      <button className="button primary" type="submit">Send code</button>
                      <button className="button secondary" type="button" onClick={() => { setAuthStep('login'); setAuthMessage('') }}>
                        Back to login
                      </button>
                    </>
                  ) : null}

                  {authStep === 'reset-password' ? (
                    <>
                      <button className="button primary" type="submit">Save password</button>
                      <button className="button secondary" type="button" onClick={() => { setAuthStep('login'); setAuthMessage('') }}>
                        Back to login
                      </button>
                    </>
                  ) : null}

                  <button className="button ghost" type="button" onClick={closeModal}>
                    Cancel
                  </button>
                </div>

                {authMessage ? <p className="auth-message">{authMessage}</p> : null}
              </form>
            </div>
          </div>
        ) : null}

        {modalKind === 'target' ? (
          <div className="modal-backdrop" role="presentation">
            <div className="modal-card target-modal" role="dialog" aria-modal="true" aria-labelledby="target-title">
              <div className="modal-head">
                <div>
                  <span className="section-tag">Targets</span>
                  <h2 id="target-title">Create target</h2>
                </div>
                <button type="button" className="modal-close" onClick={closeModal} aria-label="Close dialog">
                  ×
                </button>
              </div>

              <form className="modal-body" onSubmit={(event) => { event.preventDefault(); handleCreateTarget(); }}>
                <label className="field">
                  <span>Project title</span>
                  <input
                    type="text"
                    value={targetDraft.projectTitle}
                    onChange={(event) => setTargetDraft((current) => ({ ...current, projectTitle: event.target.value }))}
                    placeholder="Payment APIs"
                  />
                </label>

                <label className="field">
                  <span>IP</span>
                  <input
                    type="text"
                    value={targetDraft.ip}
                    onChange={(event) => setTargetDraft((current) => ({ ...current, ip: event.target.value }))}
                    placeholder="10.24.0.0/24"
                  />
                </label>

                <label className="field">
                  <span>Ports (optional)</span>
                  <input
                    type="text"
                    value={targetDraft.ports}
                    onChange={(event) => setTargetDraft((current) => ({ ...current, ports: event.target.value }))}
                    placeholder="80, 443, 8080"
                  />
                </label>

                <label className="field">
                  <span>Schedule</span>
                  <select
                    value={targetDraft.schedule}
                    onChange={(event) => setTargetDraft((current) => ({ ...current, schedule: event.target.value as ScheduleFrequency }))}
                  >
                    {(['Once', 'Daily', 'Monthly'] as ScheduleFrequency[]).map((frequency) => (
                      <option key={frequency} value={frequency}>
                        {frequency}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="field">
                  <span>Profile</span>
                  <select
                    value={targetDraft.profile}
                    onChange={(event) => setTargetDraft((current) => ({ ...current, profile: event.target.value as Profile }))}
                  >
                    {(['Quick', 'Balanced', 'Stealth'] as Profile[]).map((profile) => (
                      <option key={profile} value={profile}>
                        {profile}
                      </option>
                    ))}
                  </select>
                </label>

                <div className="auth-footer">
                  <button className="button primary" type="submit">
                    Create target and scan
                  </button>
                  <button className="button ghost" type="button" onClick={closeModal}>
                    Cancel
                  </button>
                </div>
              </form>
            </div>
          </div>
        ) : null}

        {modalKind === 'start-scan' ? (
          <div className="modal-backdrop" role="presentation">
            <div className="modal-card target-modal" role="dialog" aria-modal="true" aria-labelledby="start-scan-title">
              <div className="modal-head">
                <div>
                  <span className="section-tag">Scan</span>
                  <h2 id="start-scan-title">Rerun scan</h2>
                </div>
                <button type="button" className="modal-close" onClick={closeModal} aria-label="Close dialog">
                  ×
                </button>
              </div>

              <form
                className="modal-body"
                onSubmit={(event) => {
                  event.preventDefault()
                  void handleRerunSubmit()
                }}
              >
                <label className="field">
                  <span>Target</span>
                  <select
                    value={selectedTargetId}
                    onChange={(event) => setSelectedTargetId(Number(event.target.value))}
                    disabled={!hasTargets || isScanning}
                  >
                    {targets.map((target) => (
                      <option key={target.id} value={target.id}>
                        {target.name}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="field">
                  <span>Schedule</span>
                  <select
                    value={rerunDraft.schedule}
                    onChange={(event) => setRerunDraft((current) => ({ ...current, schedule: event.target.value as ScheduleFrequency }))}
                    disabled={!hasTargets || isScanning}
                  >
                    {(['Once', 'Daily', 'Monthly'] as ScheduleFrequency[]).map((frequency) => (
                      <option key={frequency} value={frequency}>
                        {frequency}
                      </option>
                    ))}
                  </select>
                </label>

                <div className="field">
                  <span>Scan depth</span>
                  <div className="modal-depth-pills" role="group" aria-label="Select scan depth">
                    {(['Quick', 'Balanced', 'Stealth'] as Profile[]).map((profile) => (
                      <button
                        key={profile}
                        type="button"
                        className={scanDepth === profile ? 'toggle-pill active' : 'toggle-pill'}
                        onClick={() => setScanDepth(profile)}
                      >
                        {profile}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="auth-footer">
                  <button className="button primary" type="submit" disabled={!hasTargets || isScanning}>
                  {isScanning ? 'Scanning...' : 'Rerun'}
                  </button>
                  <button className="button ghost" type="button" onClick={closeModal}>
                    Cancel
                  </button>
                </div>
              </form>
            </div>
          </div>
        ) : null}

        {modalKind === 'lifecycle-analytics' ? (
          <div className="modal-backdrop" role="presentation">
            <div className="modal-card target-modal" role="dialog" aria-modal="true" aria-labelledby="lifecycle-analytics-title">
              <div className="modal-head">
                <div>
                  <span className="section-tag">Analytics</span>
                  <h2 id="lifecycle-analytics-title">{lifecycleAnalyticsTarget?.projectTitle ?? 'Lifecycle charts'}</h2>
                </div>
                <button type="button" className="modal-close" onClick={closeModal} aria-label="Close dialog">
                  ×
                </button>
              </div>

              <div className="modal-body">
                <section className="status-summary">
                  <div className="status-summary-block">
                    <span className="status-summary-title">Target snapshot</span>
                    <div className="status-grid severity-grid">
                      <article className="status-tile">
                        <span>Runs</span>
                        <strong>{lifecycleAnalyticsRuns.length}</strong>
                      </article>
                      <article className="status-tile">
                        <span>Latest findings</span>
                        <strong>{lifecycleAnalyticsFindings.length}</strong>
                      </article>
                      {analyticsLifecycleSlices.map((slice) => (
                        <article key={slice.label} className="status-tile">
                          <span>{slice.label}</span>
                          <strong>{slice.value}</strong>
                        </article>
                      ))}
                    </div>
                  </div>

                  <div className="status-summary-block">
                    <span className="status-summary-title">Findings trend</span>
                    <div className="intel-fact trend-chart-panel">
                      <div className="trend-chart-legend">
                        <span>Findings per run</span>
                        <strong>{lifecycleFindingsSeries[lifecycleFindingsSeries.length - 1] ?? 0}</strong>
                      </div>
                      <svg className="trend-chart-svg" viewBox="0 0 520 170" preserveAspectRatio="none" aria-hidden="true">
                        <polyline points={buildLinePoints(lifecycleFindingsSeries)} fill="none" stroke="#ef4423" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                      <div className="trend-axis-labels">
                        {lifecycleRunLabels.map((label) => (
                          <span key={`findings-${label}`}>{label}</span>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="status-summary-block">
                    <span className="status-summary-title">Open vs fixed trend</span>
                    <div className="intel-fact trend-chart-panel">
                      <div className="trend-chart-legend">
                        <span className="trend-chip">
                          <i style={{ background: '#f59e0b' }} />
                          Open
                        </span>
                        <span className="trend-chip">
                          <i style={{ background: '#22c55e' }} />
                          Fixed
                        </span>
                      </div>
                      <svg className="trend-chart-svg" viewBox="0 0 520 170" preserveAspectRatio="none" aria-hidden="true">
                        <polyline points={buildLinePoints(lifecycleOpenSeries)} fill="none" stroke="#f59e0b" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
                        <polyline points={buildLinePoints(lifecycleFixedSeries)} fill="none" stroke="#22c55e" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                      <div className="trend-axis-labels">
                        {lifecycleRunLabels.map((label) => (
                          <span key={`status-${label}`}>{label}</span>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="status-summary-block">
                    <span className="status-summary-title">Risk and severity trend</span>
                    <div className="intel-fact trend-chart-panel">
                      <div className="trend-chart-legend">
                        <span className="trend-chip">
                          <i style={{ background: '#ef4423' }} />
                          Score
                        </span>
                        <span className="trend-chip">
                          <i style={{ background: '#ffb100' }} />
                          High
                        </span>
                        <span className="trend-chip">
                          <i style={{ background: '#5ab1ff' }} />
                          Medium
                        </span>
                      </div>
                      <svg className="trend-chart-svg" viewBox="0 0 520 170" preserveAspectRatio="none" aria-hidden="true">
                        <polyline points={buildLinePoints(lifecycleScoreSeries)} fill="none" stroke="#ef4423" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
                        <polyline points={buildLinePoints(lifecycleHighSeries)} fill="none" stroke="#ffb100" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                        <polyline points={buildLinePoints(lifecycleMediumSeries)} fill="none" stroke="#5ab1ff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                      <div className="trend-axis-labels">
                        {lifecycleRunLabels.map((label) => (
                          <span key={`risk-${label}`}>{label}</span>
                        ))}
                      </div>
                    </div>
                  </div>
                </section>

                <div className="auth-footer">
                  <button className="button ghost" type="button" onClick={closeModal}>
                    Close
                  </button>
                </div>
              </div>
            </div>
          </div>
        ) : null}
      </>
    )
  }

  const navContent = {
    Overview: {
      tag: 'Overview',
      title: 'Security Assessment Console',
      description: 'Track targets, compare baselines, and prove what was fixed.',
    },
    Targets: {
      tag: 'Targets',
      title: 'Target Management',
      description: 'Review scoped assets, focus active groups, and prepare the next run.',
    },
    Scans: {
      tag: 'Scans',
      title: 'Scan Operations',
      description: 'Launch, monitor, refresh, and review recent scan activity.',
    },
    Vulnerabilities: {
      tag: 'Vulnerabilities',
      title: 'Finding Review',
      description: 'Inspect current findings, lifecycle state, and remediation detail.',
    },
    'Threat Intel': {
      tag: 'Threat Intel',
      title: 'Defensive Threat Monitoring',
      description: 'Review prioritized CVE activity against your tracked targets and search the advisory stream.',
    },
    'Leak Watch': {
      tag: 'Leak Watch',
      title: 'Credential Surveillance',
      description: 'Monitor dark-web exposure signals for domains, emails, brands, and internal identifiers.',
    },
    Schedule: {
      tag: 'Schedule',
      title: 'Scheduled Queue',
      description: 'Review only the scans already scheduled from New Target and Rerun.',
    },
    Reports: {
      tag: 'Reports',
      title: 'Reporting',
      description: 'Export evidence for the selected run and review report coverage.',
    },
    Settings: {
      tag: 'Settings',
      title: 'Workspace Settings',
      description: 'Manage session state, local data, and workspace preferences.',
    },
  } as const

  const currentNavContent = navContent[activeNav]
  const headerTickerItems = [
    `${currentNavContent.tag.toUpperCase()} CHANNEL`,
    `${selectedTarget.name.toUpperCase()} TARGET`,
    `${scanDepth.toUpperCase()} PROFILE`,
    isScanning ? 'SCAN ACTIVE' : 'SCAN STANDBY',
  ]

  function renderSeverityStrip() {
    return (
      <section className="metric-strip">
        <article className="metric-block" data-severity="critical">
          <span>Critical</span>
          <strong>{metrics.critical}</strong>
          <p>Immediate action required.</p>
        </article>
        <article className="metric-block" data-severity="high">
          <span>High</span>
          <strong>{metrics.high}</strong>
          <p>Important exposed weaknesses.</p>
        </article>
        <article className="metric-block" data-severity="medium">
          <span>Medium</span>
          <strong>{metrics.medium}</strong>
          <p>Needs attention in the next cycle.</p>
        </article>
        <article className="metric-block" data-severity="low">
          <span>Low</span>
          <strong>{metrics.low}</strong>
          <p>Lower risk but still tracked.</p>
        </article>
      </section>
    )
  }

  function renderOverviewView() {
    return (
      <>
        <section className="scan-progress-panel" aria-label="Scan progress">
          <div className="scan-progress-head">
            <div>
              <span className="section-tag">Scan flow</span>
              <strong>{isScanning ? `Running ${scanDepth} scan` : 'Ready to launch'}</strong>
            </div>
            <div className="scan-progress-actions">
              <span className="scan-progress-percent">{percentFromProgress(scanProgress)}</span>
              {isScanning ? (
                <button className="button secondary compact-button" type="button" onClick={handleStopScan}>
                  Stop scan
                </button>
              ) : null}
            </div>
          </div>
          <div className="progress-track" aria-hidden="true">
            <div className="progress-fill" style={{ width: `${Math.max(4, scanProgress)}%` }} />
            <div className="progress-sweep" />
          </div>
          {isScanning ? <p>{`The local runtime is working through ${selectedTarget.name}.`}</p> : null}
        </section>

        {renderSeverityStrip()}

        <section className="workspace-grid targets-layout">
          <div className="workspace-column overview-column">
            <article className="console-card overview-primary-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Scans</span>
                  <h2>Recent Runs</h2>
                </div>
                <div className="card-tools findings-card-tools">
                  <button className="card-action card-action-danger" type="button" onClick={removeSelectedRun}>
                    Remove
                  </button>
                </div>
              </div>

              {runs.length ? (
                <div className="run-list">
                  {runs.slice(0, 3).map((run) => (
                    <article
                      key={run.id}
                      className={run.id === selectedRunId ? 'run-row active' : 'run-row'}
                      onClick={() => setSelectedRunId(run.id)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(event) => activateOnKeyDown(event, () => setSelectedRunId(run.id))}
                    >
                      <div className="run-main">
                        <strong>{run.target}</strong>
                        <div className="run-badges">
                          <span className={`tag tag-${tagClass(run.status)}`}>{run.status}</span>
                          <span className={`tag tag-${run.profile.toLowerCase()}`}>{run.profile}</span>
                        </div>
                      </div>
                      <div className="run-meta">
                        <span>
                          <strong>Started</strong>
                          {run.startedAt}
                        </span>
                        <span>
                          <strong>Duration</strong>
                          {run.duration}
                        </span>
                        <span className="delta-cell">
                          <strong>Delta</strong>
                          {`+${run.newCount} / -${run.fixedCount} / ${run.reopenedCount}`}
                        </span>
                      </div>
                    </article>
                  ))}
                </div>
              ) : (
                <div className="empty-state">
                  <strong>Run history cleared.</strong>
                  <p>Launch a new scan to repopulate the timeline.</p>
                </div>
              )}
            </article>
          </div>

          <aside className="workspace-side overview-side">
            <article className="console-card detail-card overview-side-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Details</span>
                  <h2>Target details</h2>
                </div>
              </div>

              {hasTargets ? (
                <div className="detail-body">
                  <div className="detail-row">
                    <span>Scope</span>
                    <strong>{selectedRunScope}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Ports</span>
                    <strong>{selectedRunPorts || 'Default'}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Profile</span>
                    <strong>{selectedRunProfile}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Schedule</span>
                    <strong>{selectedRunSchedule}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Last run</span>
                    <strong>{selectedRunLastRun}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Risk</span>
                    <strong>{selectedRunRisk}</strong>
                  </div>
                </div>
              ) : (
                <div className="empty-state detail-empty">
                  <strong>No active targets.</strong>
                  <p>Use New Target to add an IP, range, or group.</p>
                </div>
              )}
            </article>
          </aside>

          <article className="console-card powered-card overview-powered-card">
            <div className="card-head powered-head">
              <div>
                <span className="section-tag">Built by</span>
                <h2>AINOESIS</h2>
              </div>
              <div className="powered-actions">
                <a
                  className="button ghost compact-button powered-link"
                  href="https://ainoesis.com/"
                  target="_blank"
                  rel="noreferrer"
                >
                  Visit site
                </a>
              </div>
            </div>

            <div className="powered-body">
              <img
                className="powered-logo"
                src="/ainoesis-logo.png"
                alt="AINOESIS logo"
              />

              <div className="powered-copy">
                <p>
                  Developed with AINOESIS security engineering support to combine commercial presentation with a local operator runtime.
                </p>
                <div className="powered-badges">
                  <span>Security engineering</span>
                  <span>Product delivery</span>
                  <span>Cyber operations</span>
                </div>
              </div>
            </div>
          </article>

        </section>
      </>
    )
  }

  function renderTargetsView() {
    const perPage = 6
    const totalPages = Math.max(1, Math.ceil(targets.length / perPage))
    const currentPage = Math.min(targetsPage, totalPages)
    const pagedTargets = targets.slice((currentPage - 1) * perPage, currentPage * perPage)

    return (
      <>
        <section className="workspace-grid targets-layout">
        <div className="workspace-column overview-column">
          <article className="console-card overview-primary-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Targets</span>
                  <h2>Target Groups</h2>
                </div>
                <div className="card-tools findings-card-tools">
                  <button className="card-action card-action-danger" type="button" onClick={removeSelectedTarget}>
                    Remove
                  </button>
                </div>
            </div>

            {hasTargets ? (
              <div className="target-list">
                {pagedTargets.map((target) => (
                  <article
                    key={target.id}
                    className={target.id === selectedTargetId ? 'target-row active' : 'target-row'}
                    onClick={() => setSelectedTargetId(target.id)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(event) => activateOnKeyDown(event, () => setSelectedTargetId(target.id))}
                  >
                    <div className="target-main">
                      <strong>{target.projectTitle}</strong>
                      <span>{target.findings} findings · {target.runCount ?? 0} runs</span>
                    </div>
                    <div className="target-meta">
                      <span>
                        <strong>Payment</strong>
                        {target.payment}
                      </span>
                      <span>
                        <strong>IP</strong>
                        {target.ip}
                      </span>
                      <span>
                        <strong>Project title</strong>
                        {target.projectTitle}
                      </span>
                      <span>
                        <strong>Profile</strong>
                        <span className={`tag tag-${target.profile.toLowerCase()}`}>{target.profile}</span>
                      </span>
                      <span>
                        <strong>Schedule</strong>
                        {target.schedule}
                      </span>
                      <span>
                        <strong>Last run</strong>
                        {target.lastRun}
                      </span>
                      <span>
                        <strong>Runs</strong>
                        <span className="risk-cell tabular">{target.runCount ?? 0}</span>
                      </span>
                      <span>
                        <strong>Risk</strong>
                        <span className="risk-cell tabular">{target.risk}</span>
                      </span>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <div className="empty-state">
                <strong>Target list cleared.</strong>
                <p>Add a new IP, range, or group to launch scans again.</p>
              </div>
            )}

            {hasTargets ? (
              <div className="auth-footer">
                <button className="button ghost" type="button" onClick={() => setTargetsPage((page) => Math.max(1, page - 1))} disabled={currentPage <= 1}>
                  Previous
                </button>
                <span className="meta-text">{currentPage} / {totalPages}</span>
                <button className="button ghost" type="button" onClick={() => setTargetsPage((page) => Math.min(totalPages, page + 1))} disabled={currentPage >= totalPages}>
                  Next
                </button>
              </div>
            ) : null}
          </article>
        </div>
        </section>
      </>
    )
  }

  function renderScansView() {
    const perPage = 5
    const totalPages = Math.max(1, Math.ceil(runs.length / perPage))
    const currentPage = Math.min(scansPage, totalPages)
    const pagedRuns = runs.slice((currentPage - 1) * perPage, currentPage * perPage)

    return (
      <>
        <section className="workspace-grid scans-layout">
          <div className="workspace-column overview-column">
            <article className="console-card overview-primary-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Scans</span>
                  <h2>Recent Runs</h2>
                </div>
                <div className="card-tools findings-card-tools">
                  <button className="card-action card-action-danger" type="button" onClick={removeSelectedRun}>
                    Remove
                  </button>
                  <button className="card-action" type="button" onClick={() => refreshConsoleState('Runs refreshed.')}>
                    Refresh
                  </button>
                </div>
              </div>

              {runs.length ? (
                <div className="run-list">
                {pagedRuns.map((run) => {
                  const runTarget = (typeof run.targetId === 'number' ? targets.find((target) => target.id === run.targetId) : undefined)
                    ?? targets.find((target) => target.name === run.target)
                    ?? selectedTarget
                  return (
                  <article
                      key={run.id}
                      className={run.id === selectedRunId ? 'run-row active' : 'run-row'}
                      onClick={() => setSelectedRunId(run.id)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(event) => activateOnKeyDown(event, () => setSelectedRunId(run.id))}
                    >
                    <div className="run-main">
                        <strong>{run.targetLabel ?? run.target}</strong>
                        <div className="run-badges">
                          <span className={`tag tag-${tagClass(run.status)}`}>{run.status}</span>
                          <span className={`tag tag-${run.profile.toLowerCase()}`}>{run.profile}</span>
                        </div>
                      </div>
                      <div className="run-meta">
                        <span>
                          <strong>Started</strong>
                          {run.startedAt}
                        </span>
                        <span>
                          <strong>Scope</strong>
                          {run.scope || runTarget.scope}
                        </span>
                        <span>
                          <strong>Duration</strong>
                          {run.duration}
                        </span>
                        <span>
                          <strong>Run count</strong>
                          {run.runCount ?? runTarget.runCount ?? 0}
                        </span>
                        <span className="delta-cell">
                          <strong>Delta</strong>
                          {`+${run.newCount} / -${run.fixedCount} / ${run.reopenedCount}`}
                        </span>
                      </div>
                      <div className="run-actions">
                        <button
                          className="button ghost compact-button"
                          type="button"
                          onClick={(event) => {
                            event.stopPropagation()
                            void startScanForTarget(
                              runTarget,
                              normalizeProfile(run.profile),
                              { source: 'manual' },
                            )
                          }}
                        >
                          Rerun
                        </button>
                      </div>
                    </article>
                  )
                })}
                </div>
              ) : (
                <div className="empty-state">
                  <strong>Run history cleared.</strong>
                  <p>Launch a new scan to repopulate the timeline.</p>
                </div>
              )}

              {runs.length ? (
                <div className="auth-footer">
                  <button className="button ghost" type="button" onClick={() => setScansPage((page) => Math.max(1, page - 1))} disabled={currentPage <= 1}>
                    Previous
                  </button>
                  <span className="meta-text">{currentPage} / {totalPages}</span>
                  <button className="button ghost" type="button" onClick={() => setScansPage((page) => Math.min(totalPages, page + 1))} disabled={currentPage >= totalPages}>
                    Next
                  </button>
                </div>
              ) : null}
            </article>
          </div>

        </section>
      </>
    )
  }

  function renderVulnerabilitiesView() {
    const vulnerabilityLifecycleTarget = selectedRunTarget ?? selectedTarget
    const perPage = 5
    const totalPages = Math.max(1, Math.ceil(selectedRunFindings.length / perPage))
    const currentPage = Math.min(findingsPage, totalPages)
    const pagedFindings = selectedRunFindings.slice((currentPage - 1) * perPage, currentPage * perPage)

    return (
      <>
        {renderSeverityStrip()}

        <section className="workspace-grid vulnerabilities-layout">
          <div className="workspace-column vulnerabilities-column">
            <article className="console-card vulnerabilities-card vulnerabilities-main-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Vulnerabilities</span>
                  <h2>Targets</h2>
                </div>
                <div className="card-tools findings-card-tools vulnerabilities-toolbar">
                  <label className="field toolbar-field vulnerabilities-scan-field">
                    <span>Scan</span>
                    <select
                      value={selectedRun?.id ?? ''}
                      onChange={(event) => {
                        setSelectedRunId(Number(event.target.value))
                        setFindingsPage(1)
                      }}
                      disabled={!runs.length}
                      aria-label="Select scan for findings"
                    >
                      {runs.length ? (
                        runs.map((run) => (
                          <option key={run.id} value={run.id}>
                            {runOptionLabel(run)}
                          </option>
                        ))
                      ) : (
                        <option value="">No scans available</option>
                      )}
                    </select>
                  </label>
                  <div className="vulnerabilities-toolbar-actions">
                    <button
                      className="card-action vulnerabilities-primary-action"
                      type="button"
                      onClick={() => {
                        if (!vulnerabilityLifecycleTarget) {
                          return
                        }
                        setSelectedTargetId(vulnerabilityLifecycleTarget.id)
                        setLifecycleAnalyticsTargetId(vulnerabilityLifecycleTarget.id)
                        setModalKind('lifecycle-analytics')
                      }}
                      disabled={!vulnerabilityLifecycleTarget}
                    >
                      Open lifecycle
                    </button>
                    <button className="card-action card-action-danger vulnerabilities-danger-action" type="button" onClick={removeSelectedFinding}>
                      Remove
                    </button>
                  </div>
                </div>
              </div>

              {selectedRun ? (
                <div className="status-summary">
                  <div className="status-summary-block">
                    <span className="status-summary-title">Selected Scan</span>
                    <div className="status-grid lifecycle-grid selected-scan-grid">
                      <article className="status-tile selected-scan-tile">
                        <span>Target</span>
                        <strong>{vulnerabilityLifecycleTarget?.projectTitle ?? selectedRun.target}</strong>
                      </article>
                      <article className="status-tile selected-scan-tile">
                        <span>Findings</span>
                        <strong>{selectedRunFindings.length}</strong>
                      </article>
                      <article className="status-tile selected-scan-tile">
                        <span>Open</span>
                        <strong>{selectedRunFindings.filter((finding) => finding.status !== 'Fixed').length}</strong>
                      </article>
                      <article className="status-tile selected-scan-tile">
                        <span>Fixed</span>
                        <strong>{selectedRunFindings.filter((finding) => finding.status === 'Fixed').length}</strong>
                      </article>
                    </div>
                  </div>
                </div>
              ) : null}

              {selectedRunFindings.length ? (
                <div className="finding-list">
                  {pagedFindings.map((finding) => (
                    <article
                      key={finding.id}
                      className={finding.id === selectedFindingId ? 'finding-row active' : 'finding-row'}
                      onClick={() => setSelectedFindingId(finding.id)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(event) => activateOnKeyDown(event, () => setSelectedFindingId(finding.id))}
                    >
                      <div className="finding-main">
                        <strong>{finding.title}</strong>
                        <span>{(targets.find((target) => target.id === (finding.targetId ?? selectedRunTarget?.id))?.projectTitle ?? selectedRunTarget?.projectTitle ?? selectedRun?.target) || 'Unmapped target'}</span>
                      </div>
                      <div className="finding-meta">
                        <span>
                          <strong>Asset</strong>
                          {finding.asset}
                        </span>
                        <span>
                          <strong>Port</strong>
                          {finding.port}
                        </span>
                        <span>
                          <strong>Severity</strong>
                          <span className={`tag tag-${finding.severity.toLowerCase()}`}>{finding.severity}</span>
                        </span>
                        <span>
                          <strong>Status</strong>
                          <span className={`tag tag-status-${tagClass(finding.status)}`}>{finding.status}</span>
                        </span>
                        <span>
                          <strong>Last seen</strong>
                          {finding.lastSeen}
                        </span>
                      </div>
                      <div className="intel-note">
                        <strong>Finding details</strong>
                        <p>{finding.summary}</p>
                        <p>{finding.remediation}</p>
                      </div>
                    </article>
                  ))}
                </div>
              ) : (
                <div className="empty-state">
                  <strong>No findings for this scan.</strong>
                  <p>Select a different scan from this card or launch a new one.</p>
                </div>
              )}

              {selectedRunFindings.length ? (
                <div className="auth-footer">
                  <button className="button ghost" type="button" onClick={() => setFindingsPage((page) => Math.max(1, page - 1))} disabled={currentPage <= 1}>
                    Previous
                  </button>
                  <span className="meta-text">{currentPage} / {totalPages}</span>
                  <button className="button ghost" type="button" onClick={() => setFindingsPage((page) => Math.min(totalPages, page + 1))} disabled={currentPage >= totalPages}>
                    Next
                  </button>
                </div>
              ) : null}
            </article>
          </div>
        </section>
      </>
    )
  }

  function renderThreatIntelView() {
    const severityWeight: Record<Severity, number> = {
      Critical: 4,
      High: 3,
      Medium: 2,
      Low: 1,
    }
    const readThreatTime = (value: string | null) => {
      if (!value) {
        return 0
      }
      const timestamp = Date.parse(value)
      return Number.isNaN(timestamp) ? 0 : timestamp
    }
    const sortedItems = [...threatIntel.items].sort((left, right) => {
      const leftScore = severityWeight[left.severity] * 100 + (left.knownExploited ? 35 : 0) + Math.round((left.epss ?? 0) * 100)
      const rightScore = severityWeight[right.severity] * 100 + (right.knownExploited ? 35 : 0) + Math.round((right.epss ?? 0) * 100)
      const scoreDelta = rightScore - leftScore
      if (scoreDelta !== 0) {
        return scoreDelta
      }
      return readThreatTime(right.addedAt ?? right.publishedAt) - readThreatTime(left.addedAt ?? left.publishedAt)
    })
    const sourceCount = threatIntel.sources.length
    const readySources = threatIntel.sources.filter((source) => source.status === 'ready').length
    const exposedItems = sortedItems.filter((item) => targets.some((target) => targetMatchesThreat(target, item)))
    const filteredItems = sortedItems.filter((item) => {
      if (!threatSearch.trim()) {
        return true
      }
      const query = threatSearch.trim().toLowerCase()
      return [
        item.cveId,
        item.title,
        item.vendor,
        item.product,
        item.summary,
      ].join(' ').toLowerCase().includes(query)
    })
    const perPage = 4
    const totalPages = Math.max(1, Math.ceil(filteredItems.length / perPage))
    const currentPage = Math.min(threatPage, totalPages)
    const pagedItems = filteredItems.slice((currentPage - 1) * perPage, currentPage * perPage)
    const priorityItems = exposedItems
      .filter((item) => item.severity === 'Critical' || item.knownExploited || (item.epss ?? 0) >= 0.2)
    const priorityPerPage = 4
    const priorityTotalPages = Math.max(1, Math.ceil(priorityItems.length / priorityPerPage))
    const priorityCurrentPage = Math.min(priorityPage, priorityTotalPages)
    const pagedPriorityItems = priorityItems.slice((priorityCurrentPage - 1) * priorityPerPage, priorityCurrentPage * priorityPerPage)

    return (
      <section className="workspace-grid intel-view threat-view">
        <div className="workspace-column">
          <article className="console-card intel-primary-card">
            <div className="card-head intel-toolbar">
              <div>
                <span className="section-tag">Threat Intel</span>
                <h2>Exposure command panel</h2>
                <p className="intel-toolbar-copy">
                  Prioritized advisories are compared against your configured target identifiers so you can review likely relevance without a separate manual watchlist.
                </p>
              </div>
              <div className="card-tools intel-toolbar-tools">
                <div className="intel-toolbar-meta" aria-label="Threat intelligence state">
                  <article className="intel-toolbar-pill">
                    <span>Feeds ready</span>
                    <strong>{readySources}/{sourceCount || 0}</strong>
                  </article>
                  <article className="intel-toolbar-pill">
                    <span>Matched to targets</span>
                    <strong>{exposedItems.length}</strong>
                  </article>
                </div>
                <button className="button ghost compact-button" type="button" onClick={refreshThreatIntelFeed}>
                  Refresh feeds
                </button>
              </div>
            </div>

            <div className="intel-card-body">
              <section className="intel-stat-grid" aria-label="Threat intelligence summary">
                <article className="intel-stat">
                  <span>Total items</span>
                  <strong>{threatIntel.summary.total}</strong>
                  <p>All cached advisories and CVEs.</p>
                </article>
                <article className="intel-stat">
                  <span>Exploited</span>
                  <strong>{threatIntel.summary.knownExploited}</strong>
                  <p>Already tied to active exploitation.</p>
                </article>
                <article className="intel-stat">
                  <span>Critical</span>
                  <strong>{threatIntel.summary.critical}</strong>
                  <p>Highest-severity issues in the feed.</p>
                </article>
                <article className="intel-stat">
                  <span>High</span>
                  <strong>{threatIntel.summary.high}</strong>
                  <p>High-priority items needing review.</p>
                </article>
                <article className="intel-stat">
                  <span>Target matches</span>
                  <strong>{exposedItems.length}</strong>
                  <p>Advisories with target-term matches.</p>
                </article>
                <article className="intel-stat">
                  <span>Results</span>
                  <strong>{filteredItems.length}</strong>
                  <p>Prioritized stream.</p>
                </article>
              </section>

              <section className="intel-body-grid">
                <article className="intel-section intel-side-section intel-section-full">
                  <div className="intel-section-head">
                    <div>
                      <span className="section-tag">Exposure view</span>
                      <h3>Mapped targets</h3>
                    </div>
                    <span className="meta-text">{targets.length}</span>
                  </div>

                  {targets.length ? (
                    <div className="intel-scroll intel-watchlist-list">
                      {targets.map((target) => {
                        const targetHits = sortedItems.filter((item) => targetMatchesThreat(target, item))
                        return (
                          <div key={target.id} className="intel-watchlist-chip">
                            <span>{target.projectTitle} · {target.ip}</span>
                            <strong>{targetHits.length}</strong>
                          </div>
                        )
                      })}
                    </div>
                  ) : (
                    <div className="empty-state intel-empty intel-empty-compact">
                      <strong>No targets configured yet.</strong>
                      <p>Create targets first to map advisories against your systems.</p>
                    </div>
                  )}
                </article>

                <article className="intel-section intel-side-section intel-section-full">
                  <div className="intel-section-head">
                    <div>
                      <span className="section-tag">Immediate actions</span>
                      <h3>Analyst focus</h3>
                    </div>
                  </div>

                  {pagedPriorityItems.length ? (
                    <div className="intel-scroll intel-health-list">
                      {pagedPriorityItems.map((item) => (
                        <article key={item.id} className="intel-health-card">
                          <div className="intel-item-head">
                            <div className="intel-item-title">
                              <span className="intel-micro-label">{item.cveId || 'Advisory'}</span>
                              <strong>{item.title}</strong>
                            </div>
                            <span className={`tag tag-${item.severity.toLowerCase()}`}>{item.severity}</span>
                          </div>
                          <div className="intel-chip-row">
                            {item.knownExploited ? <span className="intel-chip intel-chip-alert">known exploited</span> : null}
                            {targets.filter((target) => targetMatchesThreat(target, item)).map((target) => (
                              <span key={`${item.id}-${target.id}`} className="intel-chip intel-chip-alert">
                                {target.projectTitle}
                              </span>
                            ))}
                          </div>
                        </article>
                      ))}
                    </div>
                  ) : (
                    <div className="empty-state intel-empty intel-empty-compact">
                      <strong>No target-related advisories yet.</strong>
                      <p>Refresh feeds after scans so the focus queue can map advisories to your targets.</p>
                    </div>
                  )}

                  {priorityItems.length ? (
                    <div className="auth-footer">
                      <button className="button ghost" type="button" onClick={() => setPriorityPage((page) => Math.max(1, page - 1))} disabled={priorityCurrentPage <= 1}>
                        Previous
                      </button>
                      <span className="meta-text">{priorityCurrentPage} / {priorityTotalPages}</span>
                      <button className="button ghost" type="button" onClick={() => setPriorityPage((page) => Math.min(priorityTotalPages, page + 1))} disabled={priorityCurrentPage >= priorityTotalPages}>
                        Next
                      </button>
                    </div>
                  ) : null}
                </article>

                <article className="intel-section intel-list-card intel-section-full">
                  <div className="intel-section-head">
                    <div>
                      <span className="section-tag">Advisory stream</span>
                      <h3>Prioritized search</h3>
                      <p>Filtered by CVE, vendor, product, or summary and annotated when target terms are matched.</p>
                    </div>
                    <span className="meta-text">{filteredItems.length} visible items</span>
                  </div>

                  <div className="intel-watchlist-form">
                    <label className="field">
                      <span>Search advisories</span>
                      <input
                        type="text"
                        value={threatSearch}
                        onChange={(event) => {
                          setThreatSearch(event.target.value)
                          setThreatPage(1)
                        }}
                        placeholder="cve, vendor, product, exploit, exchange"
                      />
                    </label>
                  </div>

                  {pagedItems.length ? (
                    <div className="intel-scroll intel-item-list">
                      {pagedItems.map((item) => {
                        const mappedTargets = targets.filter((target) => targetMatchesThreat(target, item))
                        return (
                        <article key={item.id} className="intel-item-card">
                          <div className="intel-item-head">
                            <div className="intel-item-title">
                              <span className="intel-micro-label">{item.cveId || 'Advisory'}</span>
                              <strong>{item.title}</strong>
                            </div>
                            <div className="intel-badge-row">
                              <span className={`tag tag-${item.severity.toLowerCase()}`}>{item.severity}</span>
                              {item.knownExploited ? <span className="tag intel-hot-tag">KEV</span> : null}
                              {mappedTargets.length ? <span className="tag tag-running">Target matched</span> : null}
                            </div>
                          </div>

                          <div className="intel-meta-grid">
                            <span>
                              <strong>Vendor</strong>
                              {item.vendor || 'Unknown'}
                            </span>
                            <span>
                              <strong>Product</strong>
                              {item.product || 'Unknown'}
                            </span>
                            <span>
                              <strong>EPSS</strong>
                              {item.epss != null ? `${(item.epss * 100).toFixed(2)}%` : 'Unavailable'}
                            </span>
                            <span>
                              <strong>Published</strong>
                              {item.publishedAt ? formatShortDate(item.publishedAt) : 'Unknown'}
                            </span>
                          </div>

                          <p className="intel-item-summary">{item.summary}</p>

                          <div className="intel-chip-row">
                            {(item.sources ?? [item.source]).map((source) => (
                              <span key={`${item.id}-${source}`} className="intel-chip">
                                {source}
                              </span>
                            ))}
                            {mappedTargets.map((target) => (
                              <span key={`${item.id}-${target.id}`} className="intel-chip intel-chip-alert">
                                target: {target.projectTitle}
                              </span>
                            ))}
                          </div>

                          <div className="intel-item-footer">
                            <span>{item.remediation || 'Review vendor remediation guidance before closure.'}</span>
                            <a className="button ghost compact-button powered-link" href={item.link} target="_blank" rel="noreferrer">
                              Open advisory
                            </a>
                          </div>
                        </article>
                        )
                      })}
                    </div>
                  ) : (
                    <div className="empty-state intel-empty">
                      <strong>No intelligence items matched.</strong>
                      <p>Refresh feeds or change the search query.</p>
                    </div>
                  )}

                  <div className="auth-footer">
                    <button className="button ghost" type="button" onClick={() => setThreatPage((current) => Math.max(1, current - 1))} disabled={currentPage <= 1}>
                      Previous
                    </button>
                    <span className="meta-text">{currentPage} / {totalPages}</span>
                    <button className="button ghost" type="button" onClick={() => setThreatPage((current) => Math.min(totalPages, current + 1))} disabled={currentPage >= totalPages}>
                      Next
                    </button>
                  </div>
                </article>
              </section>
            </div>
          </article>
        </div>
      </section>
    )
  }

  function renderLeakWatchView() {
    const sortedSignals = [...credentialSurveillance.items].sort((left, right) => {
      const leftTime = left.collectedAt ? new Date(left.collectedAt).getTime() : 0
      const rightTime = right.collectedAt ? new Date(right.collectedAt).getTime() : 0
      return rightTime - leftTime
    })
    const confirmedSignals = sortedSignals.filter((item) => item.confidence === 'confirmed').length
    const possibleSignals = sortedSignals.filter((item) => item.confidence === 'possible').length
    const matchedTerms = new Set(sortedSignals.flatMap((item) => item.matchedTerms))
    const sourceReadyCount = credentialSurveillance.sources.filter((source) => source.status === 'ready').length
    const sourceErrorCount = credentialSurveillance.sources.filter((source) => source.status === 'error').length
    const perPage = 5
    const totalPages = Math.max(1, Math.ceil(sortedSignals.length / perPage))
    const currentPage = Math.min(leakSignalsPage, totalPages)
    const pagedSignals = sortedSignals.slice((currentPage - 1) * perPage, currentPage * perPage)

    return (
      <section className="workspace-grid intel-view leak-view">
        <div className="workspace-column">
          <article className="console-card intel-primary-card">
            <div className="card-head intel-toolbar">
              <div>
                <span className="section-tag">Leak Watch</span>
                <h2>Credential surveillance</h2>
                <p className="intel-toolbar-copy">
                  A single dense review queue for exposed-credential chatter, breach mentions, combo-list references, and dark-web collection hits.
                </p>
              </div>
              <div className="card-tools intel-toolbar-tools">
                <div className="intel-toolbar-meta" aria-label="Leak watch state">
                  <article className="intel-toolbar-pill">
                    <span>Last refresh</span>
                    <strong>{credentialSurveillance.lastUpdatedAt ? formatShortDate(credentialSurveillance.lastUpdatedAt) : 'Not yet'}</strong>
                  </article>
                  <article className="intel-toolbar-pill">
                    <span>Sources ready</span>
                    <strong>{sourceReadyCount}/{credentialSurveillance.sources.length}</strong>
                  </article>
                </div>
                <button className="button ghost compact-button" type="button" onClick={refreshCredentialSurveillanceFeed}>
                  Refresh signals
                </button>
              </div>
            </div>

            <div className="intel-card-body">
              <section className="intel-stat-grid" aria-label="Credential surveillance summary">
                <article className="intel-stat">
                  <span>Signals cached</span>
                  <strong>{credentialSurveillance.summary.total}</strong>
                  <p>Current queue ready for analyst review.</p>
                </article>
                <article className="intel-stat">
                  <span>Confirmed hits</span>
                  <strong>{confirmedSignals}</strong>
                  <p>Signals marked as confirmed exposures.</p>
                </article>
                <article className="intel-stat">
                  <span>Matched terms</span>
                  <strong>{matchedTerms.size}/{credentialSurveillance.watchlist.length}</strong>
                  <p>Unique watch terms seen in the queue.</p>
                </article>
                <article className="intel-stat">
                  <span>High severity</span>
                  <strong>{credentialSurveillance.summary.highSeverity}</strong>
                  <p>Signals needing immediate escalation.</p>
                </article>
                <article className="intel-stat">
                  <span>Possible</span>
                  <strong>{possibleSignals}</strong>
                  <p>Awaiting analyst review.</p>
                </article>
                <article className="intel-stat">
                  <span>Feed errors</span>
                  <strong>{sourceErrorCount}</strong>
                  <p>{sourceErrorCount ? 'Some sources need attention.' : 'No source errors recorded.'}</p>
                </article>
              </section>

              <section className="intel-body-grid">
                <article className="intel-section intel-side-section intel-section-full">
                  <div className="intel-section-head">
                    <div>
                      <span className="section-tag">Watchlist</span>
                      <h3>Tracked terms</h3>
                    </div>
                    <span className="meta-text">{credentialSurveillance.watchlist.length}</span>
                  </div>

                  <div className="intel-watchlist-form">
                    <label className="field">
                      <span>Add domain, email, brand, or hostname</span>
                      <input
                        type="text"
                        value={credentialTermDraft}
                        onChange={(event) => setCredentialTermDraft(event.target.value)}
                        onKeyDown={(event) => {
                          if (event.key === 'Enter') {
                            event.preventDefault()
                            void addCredentialWatchTerm()
                          }
                        }}
                        placeholder="example.com or security@example.com"
                      />
                    </label>
                    <button className="button primary" type="button" onClick={addCredentialWatchTerm} disabled={isUpdatingCredentialWatchlist}>
                      Add term
                    </button>
                  </div>

                  {credentialSurveillance.watchlist.length ? (
                    <div className="intel-scroll intel-watchlist-list">
                      {credentialSurveillance.watchlist.map((term) => (
                        <div key={term} className="intel-watchlist-chip">
                          <span>{term}</span>
                          <button className="tag-remove" type="button" onClick={() => removeCredentialWatchTerm(term)} aria-label={`Remove ${term}`} disabled={isUpdatingCredentialWatchlist}>
                            ×
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="empty-state intel-empty intel-empty-compact">
                      <strong>No monitored terms yet.</strong>
                      <p>Add a domain, email, brand, or internal identifier to start surveillance.</p>
                    </div>
                  )}
                </article>

                <article className="intel-section intel-list-card">
                  <div className="intel-section-head">
                    <div>
                      <span className="section-tag">Signal queue</span>
                      <h3>Captured exposure events</h3>
                      <p>One contained queue with severity, confidence, source context, and matched terms.</p>
                    </div>
                    <span className="meta-text">{sortedSignals.length} visible items</span>
                  </div>

                  {sortedSignals.length ? (
                    <div className="intel-scroll intel-item-list">
                      {pagedSignals.map((item) => (
                        <article key={item.id} className="intel-item-card">
                          <div className="intel-item-head">
                            <div className="intel-item-title">
                              <strong>{item.title}</strong>
                              <span className="intel-inline-copy">{item.signalType || item.exposureType}</span>
                            </div>
                            <div className="intel-badge-row">
                              <span className={`tag tag-${item.severity.toLowerCase()}`}>{item.severity}</span>
                              <span className={`tag intel-confidence-tag intel-confidence-${item.confidence || 'possible'}`}>
                                {item.confidence || 'possible'}
                              </span>
                            </div>
                          </div>

                          <div className="intel-meta-grid">
                            <span>
                              <strong>Exposure</strong>
                              {item.exposureType}
                            </span>
                            <span>
                              <strong>Collected</strong>
                              {item.collectedAt ? formatShortDate(item.collectedAt) : 'Unknown'}
                            </span>
                            <span>
                              <strong>Source</strong>
                              {item.sources?.length ? item.sources.join(', ') : item.source}
                            </span>
                            <span>
                              <strong>Engine</strong>
                              {item.engine || 'Dark web'}
                            </span>
                          </div>

                          <p className="intel-item-summary">{item.summary}</p>

                          <div className="intel-chip-row">
                            {item.matchedTerms.map((term) => (
                              <span key={`${item.id}-${term}`} className="intel-chip intel-chip-alert">
                                match: {term}
                              </span>
                            ))}
                          </div>

                          <div className="intel-item-footer">
                            <span>{item.signalType || 'Review matched terms before escalation.'}</span>
                            <a className="button ghost compact-button powered-link" href={item.link} target="_blank" rel="noreferrer">
                              Open signal
                            </a>
                          </div>
                        </article>
                      ))}
                    </div>
                  ) : (
                    <div className="empty-state intel-empty">
                      <strong>No credential-exposure signals cached.</strong>
                      <p>Add monitored terms and refresh signals to populate the queue.</p>
                    </div>
                  )}

                  {sortedSignals.length ? (
                    <div className="auth-footer">
                      <button className="button ghost" type="button" onClick={() => setLeakSignalsPage((page) => Math.max(1, page - 1))} disabled={currentPage <= 1}>
                        Previous
                      </button>
                      <span className="meta-text">{currentPage} / {totalPages}</span>
                      <button className="button ghost" type="button" onClick={() => setLeakSignalsPage((page) => Math.min(totalPages, page + 1))} disabled={currentPage >= totalPages}>
                        Next
                      </button>
                    </div>
                  ) : null}
                </article>
              </section>
            </div>
          </article>
        </div>
      </section>
    )
  }

  function renderReportsView() {
    return (
      <section className="workspace-grid reports-layout">
        <div className="workspace-column reports-column">
          <article className="console-card reports-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Reports</span>
                <h2>Export report</h2>
              </div>
            </div>

            <div className="reports-body">
              <label className="field">
                <span>Scan</span>
                <select
                  value={selectedRun?.id ?? ''}
                  onChange={(event) => setSelectedRunId(Number(event.target.value))}
                  disabled={!runs.length}
                >
                  {runs.length ? (
                    runs.map((run) => (
                      <option key={run.id} value={run.id}>
                        {run.target} · {run.startedAt} · {run.status}
                      </option>
                    ))
                  ) : (
                    <option value="">No scans available</option>
                  )}
                </select>
              </label>
            </div>

            <div className="detail-body">
              <div className="detail-row">
                <span>Run</span>
                <strong>{selectedRun ? `${selectedRun.target} · ${selectedRun.startedAt}` : 'No run selected'}</strong>
              </div>
              <div className="detail-row">
                <span>Status</span>
                <strong>{selectedRun?.status ?? 'Unavailable'}</strong>
              </div>
              <div className="detail-row">
                <span>Findings</span>
                <strong>{selectedRunFindings.length}</strong>
              </div>
              <div className="detail-row">
                <span>Account</span>
                <strong>{session.email || 'Login required'}</strong>
              </div>
              <div className="detail-row">
                <span>Export access</span>
                <strong>{isPremium ? 'Premium enabled' : 'Premium required'}</strong>
              </div>
            </div>

            <div className="scan-depth-strip report-format-strip">
              <button
                className={reportExportFormat === 'csv' ? 'toggle-pill active' : 'toggle-pill'}
                type="button"
                onClick={() => setReportExportFormat('csv')}
              >
                CSV
              </button>
              <button
                className={reportExportFormat === 'nis2-template' ? 'toggle-pill active' : 'toggle-pill'}
                type="button"
                onClick={() => setReportExportFormat('nis2-template')}
              >
                NIS2 template report
              </button>
            </div>

            <div className="auth-footer">
              <button className="button primary" type="button" onClick={exportReport} disabled={!selectedRun || !isPremium}>
                Export
              </button>
              {!isPremium ? (
                <button className="button secondary" type="button" onClick={() => openAuth('login')}>
                  Refresh plan
                </button>
              ) : null}
              <button className="button ghost" type="button" onClick={() => refreshConsoleState('Report data refreshed.')}>
                Refresh data
              </button>
            </div>
          </article>
        </div>

        <aside className="workspace-side reports-side">
          <article className="console-card reports-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Coverage</span>
                <h2>Report Snapshot</h2>
              </div>
            </div>

            <div className="status-summary">
              <div className="status-summary-block">
                <span className="status-summary-title">Severity</span>
                <div className="status-grid severity-grid">
                  <article className="status-tile">
                    <span>Critical</span>
                    <strong>{metrics.critical}</strong>
                  </article>
                  <article className="status-tile">
                    <span>High</span>
                    <strong>{metrics.high}</strong>
                  </article>
                  <article className="status-tile">
                    <span>Medium</span>
                    <strong>{metrics.medium}</strong>
                  </article>
                  <article className="status-tile">
                    <span>Low</span>
                    <strong>{metrics.low}</strong>
                  </article>
                </div>
              </div>

              <div className="status-summary-block">
                <span className="status-summary-title">Lifecycle</span>
                <div className="status-grid lifecycle-grid">
                  <article className="status-tile">
                    <span>New</span>
                    <strong>{selectedRunFindings.filter((finding) => finding.status === 'New').length}</strong>
                  </article>
                  <article className="status-tile">
                    <span>Open</span>
                    <strong>{metrics.open}</strong>
                  </article>
                  <article className="status-tile">
                    <span>Fixed</span>
                    <strong>{metrics.fixed}</strong>
                  </article>
                </div>
              </div>
            </div>
          </article>
        </aside>
      </section>
    )
  }

  function renderScheduleView() {
    const perPage = 4
    const totalPages = Math.max(1, Math.ceil(scheduleQueueEntries.length / perPage))
    const currentPage = Math.min(schedulePage, totalPages)
    const pagedEntries = scheduleQueueEntries.slice((currentPage - 1) * perPage, currentPage * perPage)

    return (
      <section className="workspace-grid schedule-layout">
        <div className="workspace-column">
          <article className="console-card reports-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Schedule</span>
                <h2>Scheduled Runs</h2>
              </div>
            </div>

            {scheduleQueueEntries.length ? (
              <div className="schedule-list">
                {pagedEntries.map((entry) => {
                  const { schedule, target, targetName } = entry
                  return (
                    <article key={schedule.id} className="schedule-row">
                      <div className="schedule-main">
                        <strong>{scheduleStatusLabel(schedule, targetName)}</strong>
                        <span>{formatShortDate(schedule.scheduledFor)}</span>
                      </div>
                      <div className="schedule-meta">
                        <span>
                          <strong>Status</strong>
                          {schedule.enabled ? schedule.lastStatus : 'Disabled'}
                        </span>
                        <span>
                          <strong>Last run</strong>
                          {schedule.lastRunAt ? formatShortDate(schedule.lastRunAt) : target?.lastRun || 'Not yet'}
                        </span>
                        <span>
                          <strong>Next run</strong>
                          {schedule.enabled ? formatShortDate(schedule.scheduledFor) : 'Paused'}
                        </span>
                      </div>
                      <div className="powered-actions">
                        <button className="button ghost compact-button" type="button" onClick={() => rerunScheduledScan(entry)}>
                          Run now
                        </button>
                        <button className="button ghost compact-button" type="button" onClick={() => toggleSchedule(schedule.id)}>
                          {schedule.enabled ? 'Pause' : 'Resume'}
                        </button>
                        <button className="button danger compact-button" type="button" onClick={() => removeSchedule(schedule.id)}>
                          Delete
                        </button>
                      </div>
                    </article>
                  )
                })}
              </div>
            ) : (
              <div className="empty-state">
                <strong>No scheduled scans yet.</strong>
                <p>Create them from New Target or Rerun.</p>
              </div>
            )}

            {scheduleQueueEntries.length ? (
              <div className="auth-footer">
                <button className="button ghost" type="button" onClick={() => setSchedulePage((page) => Math.max(1, page - 1))} disabled={currentPage <= 1}>
                  Previous
                </button>
                <span className="meta-text">{currentPage} / {totalPages}</span>
                <button className="button ghost" type="button" onClick={() => setSchedulePage((page) => Math.min(totalPages, page + 1))} disabled={currentPage >= totalPages}>
                  Next
                </button>
              </div>
            ) : null}
          </article>
        </div>
      </section>
    )
  }

  function renderSettingsView() {
    return (
      <section className="workspace-grid settings-layout">
        <div className="workspace-column">
          <article className="console-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Settings</span>
                <h2>Workspace Controls</h2>
              </div>
            </div>

            <div className="account-card settings-account-card">
              <div className="account-metric">
                <span>Status</span>
                <strong>{currentMode}</strong>
              </div>
              <div className="account-metric">
                <span>Email</span>
                <strong>{session.email || 'Not connected'}</strong>
              </div>
              <div className="account-metric">
                <span>Plan</span>
                <strong>{session.plan ?? 'Free'}</strong>
              </div>
              <div className="account-metric">
                <span>Premium Started</span>
                <strong>{session.status === 'premium' && session.startedAt ? session.startedAt.slice(0, 10) : 'Not premium'}</strong>
              </div>
              <div className="account-metric">
                <span>Expires</span>
                <strong>{workspaceExpires ?? 'No expiry'}</strong>
              </div>
              <div className="account-metric">
                <span>Export Access</span>
                <strong>{isPremium ? 'Export enabled' : 'Free workspace only'}</strong>
              </div>
              <div className="account-metric">
                <span>Login</span>
                <strong>{session.status === 'anonymous' ? 'Not connected' : 'Connected'}</strong>
              </div>
            </div>

            <div className="auth-footer">
              <button className="button ghost" type="button" onClick={() => refreshConsoleState('Workspace refreshed.')}>
                Refresh workspace
              </button>
              <button className="button ghost" type="button" onClick={handleLogout}>
                Sign out
              </button>
            </div>
          </article>
        </div>

        <aside className="workspace-side">
          <article className="console-card maintenance-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Local Data</span>
                <h2>Workspace Reset</h2>
              </div>
            </div>

            <div className="settings-body maintenance-body">
              <p>Clean up local workspace data without affecting your account access.</p>

              <div className="maintenance-actions">
                <button className="button secondary" type="button" onClick={eraseTargets}>
                  Reset targets
                </button>
                <button className="button secondary" type="button" onClick={clearRuns}>
                  Reset scan history
                </button>
                <button className="button ghost" type="button" onClick={clearFindings}>
                  Clear findings view
                </button>
              </div>
            </div>
          </article>
        </aside>
      </section>
    )
  }

  function renderActiveView() {
    switch (activeNav) {
      case 'Targets':
        return renderTargetsView()
      case 'Scans':
        return renderScansView()
      case 'Vulnerabilities':
        return renderVulnerabilitiesView()
      case 'Threat Intel':
        return renderThreatIntelView()
      case 'Leak Watch':
        return renderLeakWatchView()
      case 'Schedule':
        return renderScheduleView()
      case 'Reports':
        return renderReportsView()
      case 'Settings':
        return renderSettingsView()
      case 'Overview':
      default:
        return renderOverviewView()
    }
  }

  return (
    <main className="platform-shell">
      <ShellBackdrop />
      <aside className="platform-sidebar">
        <Logo />

        <nav className="platform-nav" aria-label="Primary">
          {navItems.map((item, index) => (
            <button
              key={item}
              className={activeNav === item ? 'platform-nav-item active' : 'platform-nav-item'}
              onClick={() => handleNav(item)}
              type="button"
            >
              <span className="platform-nav-index">{navSerial(index)}</span>
              <span className="platform-nav-label">{item}</span>
              <span className="platform-nav-code">{navCodes[item]}</span>
            </button>
          ))}
        </nav>

        <div className="workspace-status">
          <span className="section-tag">Workspace frame</span>
          <strong>{currentMode}</strong>
          <div className="workspace-account">
            <span>Account node</span>
            <strong>{isAuthenticated ? `${session.email} · ${session.ip}` : 'Not connected'}</strong>
          </div>
          {isAuthenticated ? (
            <div className="workspace-expiry-row">
              <span>Expiry window</span>
              <strong>{workspaceExpires ?? 'soon'}</strong>
            </div>
          ) : null}
          <TelemetryRail
            className="workspace-status-rail"
            items={[
              { label: 'Targets', value: String(targets.length) },
              { label: 'Runs', value: String(runs.length) },
              { label: 'Plan', value: session.plan ?? 'Free' },
              { label: 'Access', value: isPremium ? 'Export' : 'Free' },
            ]}
          />
          <div className="workspace-actions">
            {isAuthenticated ? (
              <button className="button ghost" type="button" onClick={handleLogout}>
                Sign out
              </button>
            ) : (
              <button className="button primary" type="button" onClick={() => openAuth('login')}>
                Login
              </button>
            )}
          </div>
        </div>
      </aside>

      <section className="platform-main">
        <header className="command-bar">
          <div className="command-frame-markers" aria-hidden="true">
            <span />
            <span />
            <span />
            <span />
          </div>
          <div className="command-layout">
            <div className="command-title">
              <div className="command-kicker-row">
                <span className="section-tag">{currentNavContent.tag}</span>
                <span className="command-stamp">{`UNIT ${navCodes[activeNav]} / FRAME ${navSerial(navItems.indexOf(activeNav))}`}</span>
                <div className="command-actions">
                  {!isAuthenticated ? (
                    <button className="button primary" type="button" onClick={() => openAuth('login')}>
                      Login
                    </button>
                  ) : null}
                  {activeNav !== 'Vulnerabilities' && activeNav !== 'Threat Intel' && activeNav !== 'Leak Watch' && activeNav !== 'Schedule' && activeNav !== 'Reports' && activeNav !== 'Settings' ? (
                    <>
                      <button className="button secondary command-action-button" type="button" onClick={openNewTarget}>
                        New Target
                      </button>
                      <button className="button primary command-action-button" type="button" onClick={handleStartScan} disabled={isScanning || !hasTargets}>
                        {isScanning ? 'Scanning...' : !hasTargets ? 'Add target first' : 'Rerun'}
                      </button>
                      {isScanning ? (
                        <button className="button danger" type="button" onClick={handleStopScan}>
                          Abort
                        </button>
                      ) : null}
                    </>
                  ) : null}
                </div>
              </div>
              <KineticTitle as="h1" className="command-signal-title" text={currentNavContent.title.toUpperCase()} />
              <p>{currentNavContent.description}</p>
              {scanMessage ? <p className="status-message">{scanMessage}</p> : null}
              <TelemetryRail className="command-ledger" items={heroStats} />
              <SignalTicker className="command-ticker" items={heroTicker.length ? heroTicker : headerTickerItems} />
            </div>
          </div>
        </header>

        {renderActiveView()}

        {renderModals()}
      </section>
    </main>
  )
}

export default App
