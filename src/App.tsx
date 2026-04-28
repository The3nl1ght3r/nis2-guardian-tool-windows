import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import './App.css'

type Severity = 'Critical' | 'High' | 'Medium' | 'Low'
type FindingStatus = 'New' | 'Open' | 'Fixed'
type Profile = 'Quick' | 'Balanced' | 'Deep'
type RunStatus = 'Completed' | 'Running' | 'Queued' | 'Stopped' | 'Failed'
type PlanTier = 'Free' | 'Premium'
type SessionStatus = 'anonymous' | 'free' | 'premium'
type AuthTab = 'login'
type ModalKind = 'auth' | 'target' | null
type AuthStep = 'login' | 'request-reset' | 'reset-password'
type ExportFormat = 'csv' | 'nis2-template'
type ScheduleFrequency = 'Once' | 'Daily' | 'Weekly'
type ContactTopic = 'Technical issue' | 'Deployment help' | 'Access problem' | 'Other'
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
  scope: string
  ports: string
  profile: Profile
  schedule: string
  lastRun: string
  risk: number
  findings: number
  isCustom?: boolean
}

type ScanRun = {
  id: number
  target: string
  targetId?: number | null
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

type Finding = {
  id: number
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
  { id: 1, name: 'Public Perimeter', scope: '10.24.0.0/24', ports: '', profile: 'Balanced', schedule: 'Monthly', lastRun: '2026-04-15 03:08', risk: 71, findings: 14 },
  { id: 2, name: 'Payment APIs', scope: '172.16.44.18, 172.16.44.19', ports: '443, 8443', profile: 'Deep', schedule: 'Monthly', lastRun: '2026-04-10 01:42', risk: 58, findings: 9 },
  { id: 3, name: 'Branch West', scope: '192.168.40.0/24', ports: '', profile: 'Quick', schedule: 'On-demand', lastRun: '2026-04-14 05:11', risk: 84, findings: 5 },
]

const runsSeed: ScanRun[] = [
  { id: 301, target: 'Public Perimeter', profile: 'Balanced', startedAt: '2026-04-15 03:08', duration: '18m', status: 'Completed', score: 71, newCount: 3, fixedCount: 8, reopenedCount: 1 },
  { id: 302, target: 'Payment APIs', profile: 'Deep', startedAt: '2026-04-10 01:42', duration: '31m', status: 'Completed', score: 58, newCount: 4, fixedCount: 2, reopenedCount: 0 },
  { id: 303, target: 'Branch West', profile: 'Quick', startedAt: '2026-04-16 06:00', duration: 'Pending', status: 'Queued', score: 84, newCount: 1, fixedCount: 5, reopenedCount: 0 },
  { id: 304, target: 'DMZ Extensions', profile: 'Balanced', startedAt: '2026-04-16 10:12', duration: '12m', status: 'Running', score: 76, newCount: 0, fixedCount: 3, reopenedCount: 0 },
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

const navItems = ['Overview', 'Targets', 'Scans', 'Vulnerabilities', 'Threat Intel', 'Schedule', 'Reports', 'Settings', 'Support'] as const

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
    if (raw.trim().startsWith('<!doctype') || raw.trim().startsWith('<html')) {
      throw new Error('The desktop app is connected to an older runtime instance. Restart NIS2 Guardian to load the updated backend.')
    }
    throw new Error('The runtime returned a non-JSON response.')
  }

  try {
    return JSON.parse(raw) as unknown
  } catch {
    throw new Error('The runtime returned invalid JSON.')
  }
}

function isValidEmail(value: string) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)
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
  if (profile === 'Deep') return 31 * 60 * 1000
  if (profile === 'Balanced') return 18 * 60 * 1000
  return 9 * 60 * 1000
}

function runOptionLabel(run: ScanRun) {
  return `${run.target} · ${run.startedAt} · ${run.status}`
}

function scheduleDateValue(value: string) {
  if (typeof value !== 'string' || !value.includes('T')) {
    return ''
  }
  return value.slice(0, 10)
}

function scheduleTimeValue(value: string) {
  if (typeof value !== 'string' || !value.includes('T')) {
    return '09:00'
  }
  return value.slice(11, 16)
}

function buildScheduleDateTime(dateValue: string, timeValue: string) {
  if (!dateValue) {
    return ''
  }
  return `${dateValue}T${timeValue || '09:00'}`
}

function scheduleDateLabel(value: string) {
  const date = new Date(`${value}T12:00:00`)
  if (Number.isNaN(date.getTime())) {
    return value
  }

  return new Intl.DateTimeFormat('en-GB', {
    weekday: 'short',
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  }).format(date)
}

function Logo() {
  return (
    <div className="brand-lockup">
      <div className="brand-mark" aria-hidden="true">
        <svg className="brand-mark-svg" viewBox="0 0 128 128" role="img" aria-hidden="true">
          <circle cx="64" cy="64" r="45" className="brand-ring brand-ring-outer" />
          <path
            className="brand-eye-outline"
            d="M64 36C44 36 28.5 51 20 64c8.5 13 24 28 44 28s35.5-15 44-28c-8.5-13-24-28-44-28Z"
          />
          <path
            className="brand-eye-fill"
            d="M64 42c-15.4 0-27.9 11-35.7 22 7.8 11 20.3 22 35.7 22s27.9-11 35.7-22C91.9 53 79.4 42 64 42Z"
          />
          <path
            className="brand-core-shape"
            d="M64 48 78 56v16c0 10.2-8.2 18.1-14 21.1C58.2 90.1 50 82.2 50 72V56l14-8Z"
          />
          <path className="brand-core-cut" d="M64 58 69 61v10l-5 3-5-3V61l5-3Z" />
        </svg>
      </div>
      <div className="brand-copy">
        <strong className="brand-title-cyber">NIS2 Guardian</strong>
        <span className="brand-subtitle-cyber">Autonomous Security Validation</span>
      </div>
    </div>
  )
}

function ShellBackdrop() {
  return (
    <div className="shell-backdrop" aria-hidden="true">
      <video className="shell-backdrop-video" autoPlay muted loop playsInline preload="auto">
        <source src="/tool-background.mp4" type="video/mp4" />
      </video>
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
  const [contactEmail, setContactEmail] = useState(() => initialSession().email || '')
  const [contactTopic, setContactTopic] = useState<ContactTopic>('Technical issue')
  const [contactDetails, setContactDetails] = useState('')
  const [contactMessage, setContactMessage] = useState('')
  const [scheduleDraft, setScheduleDraft] = useState(() => ({
    targetId: targetsSeed[0].id,
    profile: 'Balanced' as Profile,
    frequency: 'Once' as ScheduleFrequency,
    scheduledFor: formatDateTimeLocalInput(new Date(Date.now() + 60 * 60 * 1000).toISOString()),
  }))
  const [targetDraft, setTargetDraft] = useState({
    name: '',
    scope: '',
    ports: '',
  })
  const [scanMessage, setScanMessage] = useState('')
  const [isScanning, setIsScanning] = useState(false)
  const [scanProgress, setScanProgress] = useState(0)
  const scanProgressRef = useRef<number | null>(null)
  const [threatIntel, setThreatIntel] = useState<ThreatIntelState>(threatIntelSeed)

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
  const selectedRunProfile = selectedRun?.profile || selectedRunTarget?.profile || selectedTarget.profile
  const selectedRunSchedule = selectedRunTarget?.schedule || 'On-demand'
  const selectedRunLastRun = selectedRun?.startedAt || selectedRunTarget?.lastRun || selectedTarget.lastRun
  const selectedRunRisk = selectedRun?.score ?? selectedRunTarget?.risk ?? selectedTarget.risk
  const activeRun = runs.find((run) => run.status === 'Running' || run.status === 'Queued') ?? null
  const selectedRunFindings = selectedRun?.findings ?? []
  const selectedFinding = selectedRunFindings.find((finding) => finding.id === selectedFindingId) ?? selectedRunFindings[0] ?? null
  const selectedScheduleTarget = targets.find((target) => target.id === scheduleDraft.targetId) ?? targets[0] ?? null
  const scheduleDateOptions = useMemo(() => {
    const start = new Date()
    start.setHours(0, 0, 0, 0)

    return Array.from({ length: 90 }, (_value, index) => {
      const next = new Date(start)
      next.setDate(start.getDate() + index)
      const year = next.getFullYear()
      const month = `${next.getMonth() + 1}`.padStart(2, '0')
      const day = `${next.getDate()}`.padStart(2, '0')
      const value = `${year}-${month}-${day}`
      return { value, label: scheduleDateLabel(value) }
    })
  }, [])
  const scheduleTimeOptions = useMemo(() => {
    const options: string[] = []
    for (let hour = 0; hour < 24; hour += 1) {
      for (let minute = 0; minute < 60; minute += 30) {
        options.push(`${`${hour}`.padStart(2, '0')}:${`${minute}`.padStart(2, '0')}`)
      }
    }
    return options
  }, [])
  const selectedScheduleDate = scheduleDateValue(scheduleDraft.scheduledFor)
  const selectedScheduleTime = scheduleTimeValue(scheduleDraft.scheduledFor)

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

  async function fetchRuntimeState(message?: string) {
    const response = await fetch('/api/state')
    if (!response.ok) {
      throw new Error('Local runtime is not available.')
    }

    const payload = await parseJsonResponse(response) as Record<string, any>
    setTargets(Array.isArray(payload.targets) ? payload.targets : [])
    setRuns(Array.isArray(payload.jobs) ? payload.jobs : [])
    setSchedules(Array.isArray(payload.schedules) ? payload.schedules : [])
    if (payload.threatIntel && typeof payload.threatIntel === 'object') {
      const nextThreatIntel = payload.threatIntel as ThreatIntelState
      setThreatIntel(nextThreatIntel)
    }
    if (payload.auth) {
      setSession({
        status: normalizeSessionStatus(payload.auth.status),
        email: String(payload.auth.email || ''),
        ip: String(payload.auth.ip || ''),
        plan: normalizePlan(payload.auth.plan),
        startedAt: typeof payload.auth.startedAt === 'string' ? payload.auth.startedAt : null,
        expiresAt: typeof payload.auth.expiresAt === 'string' ? payload.auth.expiresAt : null,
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
    setAuthStep('login')
    setAuthMessage('')
  }

  function clearScanTimers() {
    if (scanProgressRef.current !== null) {
      window.clearInterval(scanProgressRef.current)
      scanProgressRef.current = null
    }
  }

  async function refreshConsoleState(message = 'Console refreshed.') {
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
      setScanMessage('Threat intelligence refreshed from public defensive feeds.')
    } catch (error) {
      setScanMessage(error instanceof Error ? error.message : 'Threat intelligence refresh failed.')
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
    setScanMessage('Findings cleared from the view.')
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
      name: '',
      scope: '',
      ports: '',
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
    if (item === 'Support') {
      setContactEmail(session.email || '')
      setContactMessage('')
    }
    setActiveNav(item)
  }

  function handleContactSubmit() {
    const cleanEmail = contactEmail.trim().toLowerCase()
    const cleanDetails = contactDetails.trim()

    if (!isValidEmail(cleanEmail)) {
      setContactMessage('Use a valid email address.')
      return
    }

    if (!cleanDetails) {
      setContactMessage('Add a short description of the issue.')
      return
    }

    setContactMessage('Support request captured. AINOESIS will follow up for runtime, deployment, and access questions.')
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
      name: '',
      scope: '',
      ports: '',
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

    await startScanForTarget(selectedTarget, scanDepth, {
      navigateToOverview: activeNav === 'Targets' || activeNav === 'Scans',
      source: 'manual',
    })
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
      setScanMessage('Workspace access updated from the licensing server.')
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

    if (!targetDraft.name.trim() || !targetDraft.scope.trim()) {
      return
    }

    const response = await fetch('/api/targets', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: targetDraft.name.trim(),
        scope: targetDraft.scope.trim(),
        ports: targetDraft.ports.trim(),
        profile: scanDepth,
      }),
    })
    const payload = await response.json()
    if (!response.ok) {
      setScanMessage(payload.error || 'Unable to create target.')
      return
    }

    setTargets(payload.targets ?? targets)
    setSelectedTargetId(payload.target?.id ?? selectedTargetId)
    setModalKind(null)
    setScanMessage('Target added.')
  }

  async function createSchedule() {
    if (!isAuthenticated) {
      openAuth('login')
      return
    }

    if (!selectedScheduleTarget) {
      setScanMessage('Add a target before creating a schedule.')
      return
    }

    const scheduledFor = parseDateTimeLocalInput(scheduleDraft.scheduledFor)
    if (!scheduledFor) {
      setScanMessage('Choose a valid schedule date and time.')
      return
    }

    if (new Date(scheduledFor).getTime() <= Date.now()) {
      setScanMessage('Scheduled time must be in the future.')
      return
    }

    const response = await fetch('/api/schedules', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        targetId: selectedScheduleTarget.id,
        profile: scheduleDraft.profile,
        frequency: scheduleDraft.frequency,
        scheduledFor,
      }),
    })
    const payload = await response.json()
    if (!response.ok) {
      setScanMessage(payload.error || 'Unable to create schedule.')
      return
    }
    setSchedules(payload.schedules ?? schedules)
    setScanMessage(`Scheduled ${scheduleDraft.profile} scan for ${selectedScheduleTarget.name}.`)
  }

  async function removeSchedule(scheduleId: number) {
    await fetch(`/api/schedules/${scheduleId}`, { method: 'DELETE' })
    await fetchRuntimeState('Schedule removed.')
  }

  async function toggleSchedule(scheduleId: number) {
    await fetch(`/api/schedules/${scheduleId}`, { method: 'PATCH' })
    await fetchRuntimeState('Schedule updated.')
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
                  <span>Name</span>
                  <input
                    type="text"
                    value={targetDraft.name}
                    onChange={(event) => setTargetDraft((current) => ({ ...current, name: event.target.value }))}
                    placeholder="Payment APIs"
                  />
                </label>

                <label className="field">
                  <span>Scope</span>
                  <input
                    type="text"
                    value={targetDraft.scope}
                    onChange={(event) => setTargetDraft((current) => ({ ...current, scope: event.target.value }))}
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

                <div className="auth-footer">
                  <button className="button primary" type="submit">
                    Add target
                  </button>
                  <button className="button ghost" type="button" onClick={closeModal}>
                    Cancel
                  </button>
                </div>
              </form>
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
      description: 'Refresh public exploitation signals, maintain a watchlist, and review prioritized CVE activity.',
    },
    Schedule: {
      tag: 'Schedule',
      title: 'Scheduled Scans',
      description: 'Plan recurring scans for any target and let the local workspace launch them automatically.',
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
    Support: {
      tag: 'Support',
      title: 'AINOESIS Support',
      description: 'Use the local support form for technical issues, deployment guidance, and account access follow-up.',
    },
  } as const

  const currentNavContent = navContent[activeNav]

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
              <label className="field toolbar-field scan-target-field">
                <span>Target</span>
                <select
                  value={selectedTargetId}
                  onChange={(event) => setSelectedTargetId(Number(event.target.value))}
                  disabled={!hasTargets || isScanning}
                  aria-label="Select target for scan"
                >
                  {targets.length ? (
                    targets.map((target) => (
                      <option key={target.id} value={target.id}>
                        {target.name}
                      </option>
                    ))
                  ) : (
                    <option value="">No targets available</option>
                  )}
                </select>
              </label>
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

        <section className="scan-depth-strip">
          {(['Quick', 'Balanced', 'Deep'] as Profile[]).map((profile) => (
            <button
              key={profile}
              type="button"
              className={scanDepth === profile ? 'toggle-pill active' : 'toggle-pill'}
              onClick={() => setScanDepth(profile)}
            >
              {profile}
            </button>
          ))}
          <span className="scan-depth-note">Choose scan depth before launch.</span>
        </section>

        <section className="metric-strip">
          <article className="metric-block">
            <span>Critical</span>
            <strong>{metrics.critical}</strong>
            <p>Immediate action required.</p>
          </article>
          <article className="metric-block">
            <span>High</span>
            <strong>{metrics.high}</strong>
            <p>Important exposed weaknesses.</p>
          </article>
          <article className="metric-block">
            <span>Medium</span>
            <strong>{metrics.medium}</strong>
            <p>Needs attention in the next cycle.</p>
          </article>
          <article className="metric-block">
            <span>Low</span>
            <strong>{metrics.low}</strong>
            <p>Lower risk but still tracked.</p>
          </article>
        </section>

        <section className="workspace-grid">
          <div className="workspace-column overview-column">
            <article className="console-card overview-primary-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Scans</span>
                  <h2>Recent Runs</h2>
                </div>
                <div className="card-tools">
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
    return (
      <>
        <section className="scan-depth-strip">
          {(['Quick', 'Balanced', 'Deep'] as Profile[]).map((profile) => (
            <button
              key={profile}
              type="button"
              className={scanDepth === profile ? 'toggle-pill active' : 'toggle-pill'}
              onClick={() => setScanDepth(profile)}
            >
              {profile}
            </button>
          ))}
          <span className="scan-depth-note">Choose scan depth before launch.</span>
        </section>

        <section className="workspace-grid">
        <div className="workspace-column overview-column">
          <article className="console-card overview-primary-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Targets</span>
                  <h2>Target Groups</h2>
                </div>
                <div className="card-tools">
                  <button className="card-action card-action-danger" type="button" onClick={removeSelectedTarget}>
                    Remove
                  </button>
                </div>
            </div>

            {hasTargets ? (
              <div className="target-list">
                {targets.map((target) => (
                  <article
                    key={target.id}
                    className={target.id === selectedTargetId ? 'target-row active' : 'target-row'}
                    onClick={() => setSelectedTargetId(target.id)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(event) => activateOnKeyDown(event, () => setSelectedTargetId(target.id))}
                  >
                    <div className="target-main">
                      <strong>{target.name}</strong>
                      <span>{target.findings} findings</span>
                    </div>
                    <div className="target-meta">
                      <span>
                        <strong>Scope</strong>
                        {target.scope}
                      </span>
                      <span>
                        <strong>Ports</strong>
                        {target.ports || 'Default'}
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
                  <strong>{selectedTarget.scope}</strong>
                </div>
                <div className="detail-row">
                  <span>Ports</span>
                  <strong>{selectedTarget.ports || 'Default'}</strong>
                </div>
                <div className="detail-row">
                  <span>Profile</span>
                  <strong>{selectedTarget.profile}</strong>
                </div>
                <div className="detail-row">
                  <span>Schedule</span>
                  <strong>{selectedTarget.schedule}</strong>
                </div>
                <div className="detail-row">
                  <span>Last run</span>
                  <strong>{selectedTarget.lastRun}</strong>
                </div>
                <div className="detail-row">
                  <span>Risk</span>
                  <strong>{selectedTarget.risk}</strong>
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
        </section>
      </>
    )
  }

  function renderScansView() {
    return (
      <>
        <section className="scan-depth-strip">
          {(['Quick', 'Balanced', 'Deep'] as Profile[]).map((profile) => (
            <button
              key={profile}
              type="button"
              className={scanDepth === profile ? 'toggle-pill active' : 'toggle-pill'}
              onClick={() => setScanDepth(profile)}
            >
              {profile}
            </button>
          ))}
          <span className="scan-depth-note">Choose scan depth before launch.</span>
        </section>

        <section className="workspace-grid">
          <div className="workspace-column overview-column">
            <article className="console-card overview-primary-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Scans</span>
                  <h2>Recent Runs</h2>
                </div>
                <div className="card-tools">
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
                  {runs.map((run) => (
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
            <article className="console-card overview-side-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Details</span>
                  <h2>Run details</h2>
                </div>
              </div>

              {selectedRun ? (
                <div className="detail-body">
                  <div className="detail-row">
                    <span>Target</span>
                    <strong>{selectedRun.target}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Status</span>
                    <strong>{selectedRun.status}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Profile</span>
                    <strong>{selectedRun.profile}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Started</span>
                    <strong>{selectedRun.startedAt}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Duration</span>
                    <strong>{selectedRun.duration}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Score</span>
                    <strong>{selectedRun.score}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Scope</span>
                    <strong>{selectedRunScope}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Ports</span>
                    <strong>{selectedRunPorts || 'Default'}</strong>
                  </div>
                  <div className="detail-row">
                    <span>Schedule</span>
                    <strong>{selectedRunSchedule}</strong>
                  </div>
                </div>
              ) : (
                <div className="empty-state">
                  <strong>No run selected.</strong>
                  <p>Launch or select a scan to inspect its state.</p>
                </div>
              )}
            </article>
          </aside>
        </section>
      </>
    )
  }

  function renderVulnerabilitiesView() {
    return (
      <>
        <section className="metric-strip">
          <article className="metric-block">
            <span>Critical</span>
            <strong>{metrics.critical}</strong>
            <p>Immediate action required.</p>
          </article>
          <article className="metric-block">
            <span>High</span>
            <strong>{metrics.high}</strong>
            <p>Important exposed weaknesses.</p>
          </article>
          <article className="metric-block">
            <span>Medium</span>
            <strong>{metrics.medium}</strong>
            <p>Needs attention in the next cycle.</p>
          </article>
          <article className="metric-block">
            <span>Low</span>
            <strong>{metrics.low}</strong>
            <p>Lower risk but still tracked.</p>
          </article>
        </section>

        <section className="workspace-grid vulnerabilities-layout">
          <div className="workspace-column vulnerabilities-column">
            <article className="console-card vulnerabilities-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Vulnerabilities</span>
                  <h2>Findings Table</h2>
                </div>
                <div className="card-tools">
                  <label className="field toolbar-field">
                    <span>Scan</span>
                    <select
                      value={selectedRun?.id ?? ''}
                      onChange={(event) => setSelectedRunId(Number(event.target.value))}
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
                  <button className="card-action card-action-danger" type="button" onClick={removeSelectedFinding}>
                    Remove
                  </button>
                </div>
              </div>

              {selectedRunFindings.length ? (
                <div className="finding-list">
                  {selectedRunFindings.map((finding) => (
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
                        <span>{finding.summary}</span>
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
                    </article>
                  ))}
                </div>
              ) : (
                <div className="empty-state">
                  <strong>No findings for this scan.</strong>
                  <p>Select a different scan from this card or launch a new one.</p>
                </div>
              )}
            </article>
          </div>

          <aside className="workspace-side vulnerabilities-side">
            <article className="console-card inspector-card vulnerabilities-card">
              <div className="card-head">
                <div>
                  <span className="section-tag">Inspector</span>
                  <h2>Finding details</h2>
                </div>
              </div>

              {selectedFinding ? (
                <div className="inspector-body">
                  <div className="inspector-title">
                    <strong>{selectedFinding.title}</strong>
                    <div className="inspector-tags">
                      <span className={`tag tag-${selectedFinding.severity.toLowerCase()}`}>{selectedFinding.severity}</span>
                      <span className={`tag tag-status-${tagClass(selectedFinding.status)}`}>{selectedFinding.status}</span>
                    </div>
                  </div>

                  <div className="inspector-meta">
                    <span>Asset: {selectedFinding.asset}</span>
                    <span>Port: {selectedFinding.port}</span>
                    <span>First seen: {selectedFinding.firstSeen}</span>
                    <span>Last seen: {selectedFinding.lastSeen}</span>
                  </div>

                  <p>{selectedFinding.summary}</p>

                  <div className="remediation-box">
                    <span>Recommended remediation</span>
                    <p>{selectedFinding.remediation}</p>
                  </div>
                </div>
              ) : (
                <div className="empty-state">
                  <strong>No finding selected.</strong>
                  <p>Pick a row from the list to inspect the details.</p>
                </div>
              )}
            </article>
          </aside>

          <article className="console-card lifecycle-summary-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Lifecycle</span>
                <h2>Status Summary</h2>
              </div>
              <div className="card-tools">
                <button className="card-action card-action-danger" type="button" onClick={removeSelectedFinding}>
                  Remove
                </button>
                <button className="card-action" type="button" onClick={() => refreshConsoleState('Lifecycle refreshed.')}>
                  Refresh
                </button>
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
        </section>
      </>
    )
  }

  function renderThreatIntelView() {
    return (
      <section className="workspace-grid reports-layout">
        <div className="workspace-column reports-column">
          <article className="console-card reports-card threat-intel-main-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Threat Intelligence</span>
                <h2>Zero-day brokerage</h2>
              </div>
              <div className="card-tools">
                <button className="button ghost compact-button" type="button" onClick={refreshThreatIntelFeed}>
                  Refresh feeds
                </button>
              </div>
            </div>

            <div className="settings-body">
              <article className="console-card intelligence-card">
                <div className="intelligence-body">
                  <div className="intelligence-copy">
                    <p>
                      Automated monitoring of exploit-vendor channels, restricted vulnerability-market discussions, and zero-day brokerage signals to
                      surface defensive intelligence faster than manual analyst review.
                    </p>
                    <div className="powered-badges">
                      <span>Exploit market watch</span>
                      <span>Early exposure signals</span>
                      <span>Analyst acceleration</span>
                    </div>
                  </div>
                </div>
              </article>

              <div className="status-summary">
                <div className="status-summary-block">
                  <span className="status-summary-title">Signal Summary</span>
                  <div className="status-grid severity-grid">
                    <article className="status-tile">
                      <span>Total items</span>
                      <strong>{threatIntel.summary.total}</strong>
                    </article>
                    <article className="status-tile">
                      <span>Known exploited</span>
                      <strong>{threatIntel.summary.knownExploited}</strong>
                    </article>
                    <article className="status-tile">
                      <span>Critical</span>
                      <strong>{threatIntel.summary.critical}</strong>
                    </article>
                    <article className="status-tile">
                      <span>Watchlist hits</span>
                      <strong>{threatIntel.summary.watchlistMatches}</strong>
                    </article>
                  </div>
                </div>
              </div>

            </div>

            {threatIntel.items.length ? (
              <div className="schedule-list threat-intel-list">
                {threatIntel.items.map((item) => (
                  <article key={item.id} className="schedule-row threat-row">
                    <div className="schedule-main">
                      <strong>{item.cveId || item.title}</strong>
                      <span>{item.title !== item.cveId ? item.title : item.summary}</span>
                    </div>
                    <div className="threat-meta-grid">
                      <span>
                        <strong>Severity</strong>
                        <span className={`tag tag-${item.severity.toLowerCase()}`}>{item.severity}</span>
                      </span>
                      <span>
                        <strong>EPSS</strong>
                        {item.epss != null ? `${(item.epss * 100).toFixed(2)}%` : 'Unavailable'}
                      </span>
                      <span>
                        <strong>Exploited</strong>
                        {item.knownExploited ? 'Yes' : 'No'}
                      </span>
                      <span>
                        <strong>Published</strong>
                        {item.publishedAt ? formatShortDate(item.publishedAt) : 'Unknown'}
                      </span>
                    </div>
                    <p className="threat-summary">{item.summary}</p>
                    <div className="powered-badges">
                      {(item.sources ?? [item.source]).map((source) => (
                        <span key={`${item.id}-${source}`}>{source}</span>
                      ))}
                      {item.vendor ? <span>{item.vendor}</span> : null}
                      {item.product ? <span>{item.product}</span> : null}
                      {(item.matchedWatchlist ?? []).map((keyword) => (
                        <span key={`${item.id}-${keyword}`}>watchlist: {keyword}</span>
                      ))}
                    </div>
                    <div className="powered-actions">
                      <a className="button ghost compact-button powered-link" href={item.link} target="_blank" rel="noreferrer">
                        Open advisory
                      </a>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <div className="empty-state">
                <strong>No intelligence items cached.</strong>
                <p>Use Refresh feeds to populate the local threat-monitoring cache.</p>
              </div>
            )}
          </article>
        </div>

        <aside className="workspace-side reports-side">
          <article className="console-card reports-card threat-intel-side-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Source Health</span>
                <h2>Feed Status</h2>
              </div>
            </div>

            <div className="schedule-list threat-sources-list">
              {threatIntel.sources.map((source) => (
                <article key={source.key} className="schedule-row threat-source-row">
                  <div className="schedule-main">
                    <strong>{source.label}</strong>
                    <span>{source.detail}</span>
                  </div>
                  <div className="threat-meta-grid">
                    <span>
                      <strong>Status</strong>
                      <span className={`tag tag-status-${tagClass(source.status)}`}>{source.status}</span>
                    </span>
                    <span>
                      <strong>Updated</strong>
                      {source.lastUpdatedAt ? formatShortDate(source.lastUpdatedAt) : 'Not yet'}
                    </span>
                  </div>
                </article>
              ))}
            </div>

            <div className="detail-body">
              <div className="detail-row">
                <span>Last refresh</span>
                <strong>{threatIntel.lastUpdatedAt ? formatShortDate(threatIntel.lastUpdatedAt) : 'Not yet'}</strong>
              </div>
              <div className="detail-row">
                <span>Last attempt</span>
                <strong>{threatIntel.lastAttemptedAt ? formatShortDate(threatIntel.lastAttemptedAt) : 'Not yet'}</strong>
              </div>
              <div className="detail-row">
                <span>Watchlist terms</span>
                <strong>{threatIntel.watchlist.length || 'None'}</strong>
              </div>
              <div className="detail-row">
                <span>Last error</span>
                <strong>{threatIntel.lastError || 'None'}</strong>
              </div>
            </div>
          </article>
        </aside>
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
    return (
      <section className="workspace-grid">
        <div className="workspace-column">
          <article className="console-card reports-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Schedule</span>
                <h2>Create Scheduled Scan</h2>
              </div>
            </div>

            <div className="settings-body">
              <div className="split-grid">
                <label className="field">
                  <span>Target</span>
                  <select
                    value={scheduleDraft.targetId}
                    onChange={(event) => setScheduleDraft((current) => ({ ...current, targetId: Number(event.target.value) }))}
                    disabled={!targets.length}
                  >
                    {targets.length ? (
                      targets.map((target) => (
                        <option key={target.id} value={target.id}>
                          {target.name}
                        </option>
                      ))
                    ) : (
                      <option value="">No targets available</option>
                    )}
                  </select>
                </label>

                <label className="field">
                  <span>Profile</span>
                  <select
                    value={scheduleDraft.profile}
                    onChange={(event) => setScheduleDraft((current) => ({ ...current, profile: event.target.value as Profile }))}
                  >
                    {(['Quick', 'Balanced', 'Deep'] as Profile[]).map((profile) => (
                      <option key={profile} value={profile}>
                        {profile}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="split-grid">
                <label className="field">
                  <span>Repeat</span>
                  <select
                    value={scheduleDraft.frequency}
                    onChange={(event) =>
                      setScheduleDraft((current) => ({ ...current, frequency: event.target.value as ScheduleFrequency }))
                    }
                  >
                    {(['Once', 'Daily', 'Weekly'] as ScheduleFrequency[]).map((frequency) => (
                      <option key={frequency} value={frequency}>
                        {frequency}
                      </option>
                    ))}
                  </select>
                </label>

                <div className="schedule-start-grid">
                  <label className="field">
                    <span>Date</span>
                    <select
                      value={selectedScheduleDate}
                      onChange={(event) =>
                        setScheduleDraft((current) => ({
                          ...current,
                          scheduledFor: buildScheduleDateTime(event.target.value, scheduleTimeValue(current.scheduledFor)),
                        }))
                      }
                    >
                      {scheduleDateOptions.map((option) => (
                        <option key={option.value} value={option.value}>
                          {option.label}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label className="field">
                    <span>Time</span>
                    <select
                      value={selectedScheduleTime}
                      onChange={(event) =>
                        setScheduleDraft((current) => ({
                          ...current,
                          scheduledFor: buildScheduleDateTime(scheduleDateValue(current.scheduledFor), event.target.value),
                        }))
                      }
                    >
                      {scheduleTimeOptions.map((option) => (
                        <option key={option} value={option}>
                          {option}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              </div>

              <p className="field-hint">Scheduled scans run automatically while the local app is open. If a run is overdue on reopen, it queues on load.</p>

              <div className="auth-footer">
                <button className="button primary" type="button" onClick={createSchedule} disabled={!targets.length}>
                  Save schedule
                </button>
                <button
                  className="button ghost"
                  type="button"
                  onClick={() =>
                    setScheduleDraft((current) => ({
                      ...current,
                      scheduledFor: formatDateTimeLocalInput(new Date(Date.now() + 60 * 60 * 1000).toISOString()),
                    }))
                  }
                >
                  Reset time
                </button>
              </div>
            </div>
          </article>
        </div>

        <aside className="workspace-side">
          <article className="console-card reports-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Queue</span>
                <h2>Scheduled Runs</h2>
              </div>
            </div>

            {schedules.length ? (
              <div className="schedule-list">
                {schedules.map((schedule) => {
                  const target = targets.find((item) => item.id === schedule.targetId)
                  const targetName = target?.name ?? 'Missing target'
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
                          {schedule.lastRunAt ? formatShortDate(schedule.lastRunAt) : 'Not yet'}
                        </span>
                        <span>
                          <strong>Next run</strong>
                          {schedule.enabled ? formatShortDate(schedule.scheduledFor) : 'Paused'}
                        </span>
                      </div>
                      <div className="powered-actions">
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
                <p>Create a schedule for a target to automate the next run.</p>
              </div>
            )}
          </article>
        </aside>
      </section>
    )
  }

  function renderSettingsView() {
    return (
      <section className="workspace-grid">
        <div className="workspace-column">
          <article className="console-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Settings</span>
                <h2>Workspace Controls</h2>
              </div>
            </div>

            <div className="account-card">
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

  function renderSupportView() {
    return (
      <section className="workspace-grid">
        <div className="workspace-column support-column">
          <article className="console-card support-card">
            <div className="card-head">
              <div>
                <span className="section-tag">Support</span>
                <h2>AINOESIS technical support</h2>
              </div>
              <a
                className="button ghost compact-button powered-link"
                href="https://ainoesis.com/"
                target="_blank"
                rel="noreferrer"
              >
                Visit site
              </a>
            </div>

            <div className="support-body">
              <div className="support-layout">
                <div className="support-copy">
                  <div className="contact-intro">
                    <p>Use this form for technical issues, local deployment questions, runtime setup problems, or account access follow-up.</p>
                  </div>

                  <div className="support-highlights">
                    <article className="support-highlight">
                      <strong>Technical issues</strong>
                      <span>Runtime errors, failed scans, unexpected findings behavior, or workflow blockers.</span>
                    </article>
                    <article className="support-highlight">
                      <strong>Deployment help</strong>
                      <span>Local setup questions, package installation guidance, and environment-specific support.</span>
                    </article>
                    <article className="support-highlight">
                      <strong>Access follow-up</strong>
                      <span>Account access problems, activation questions, or workspace access clarification.</span>
                    </article>
                  </div>
                </div>

                <form
                  className="support-form"
                  onSubmit={(event) => {
                    event.preventDefault()
                    handleContactSubmit()
                  }}
                >
                  <div className="split-grid">
                    <label className="field">
                      <span>Email</span>
                      <input
                        type="email"
                        value={contactEmail}
                        onChange={(event) => setContactEmail(event.target.value)}
                        placeholder="name@company.com"
                      />
                    </label>

                    <label className="field">
                      <span>Topic</span>
                      <select
                        value={contactTopic}
                        onChange={(event) => setContactTopic(event.target.value as ContactTopic)}
                      >
                        <option>Technical issue</option>
                        <option>Deployment help</option>
                        <option>Access problem</option>
                        <option>Other</option>
                      </select>
                    </label>
                  </div>

                  <label className="field">
                    <span>Details</span>
                    <textarea
                      className="contact-textarea"
                      value={contactDetails}
                      onChange={(event) => setContactDetails(event.target.value)}
                      placeholder="Describe the local runtime issue, setup blocker, or support request."
                      rows={6}
                    />
                  </label>

                  <div className="auth-footer">
                    <button className="button primary" type="submit">
                      Send request
                    </button>
                  </div>

                  {contactMessage ? (
                    <p className={isValidEmail(contactEmail.trim().toLowerCase()) && contactDetails.trim() ? 'contact-success' : 'auth-message'}>
                      {contactMessage}
                    </p>
                  ) : null}
                </form>
              </div>
            </div>
          </article>
        </div>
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
      case 'Schedule':
        return renderScheduleView()
      case 'Reports':
        return renderReportsView()
      case 'Settings':
        return renderSettingsView()
      case 'Support':
        return renderSupportView()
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
          {navItems.map((item) => (
            <button
              key={item}
              className={activeNav === item ? 'platform-nav-item active' : 'platform-nav-item'}
              onClick={() => handleNav(item)}
              type="button"
            >
              {item}
            </button>
          ))}
        </nav>

        <div className="workspace-status">
          <span className="section-tag">Workspace</span>
          <strong>{currentMode}</strong>
          <div className="workspace-account">
            <span>Account</span>
            <strong>{isAuthenticated ? `${session.email} · ${session.ip}` : 'Not connected'}</strong>
          </div>
          {isAuthenticated ? (
            <div className="workspace-expiry-row">
              <span>Expires</span>
              <strong>{workspaceExpires ?? 'soon'}</strong>
            </div>
          ) : null}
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
          <div className="command-title">
            <span className="section-tag">{currentNavContent.tag}</span>
            <h1>{currentNavContent.title}</h1>
            <p>{currentNavContent.description}</p>
            {scanMessage ? <p className="status-message">{scanMessage}</p> : null}
          </div>

          <div className="command-actions">
            {!isAuthenticated ? (
              <button className="button primary" type="button" onClick={() => openAuth('login')}>
                Login
              </button>
            ) : null}
            {activeNav !== 'Vulnerabilities' && activeNav !== 'Threat Intel' && activeNav !== 'Schedule' && activeNav !== 'Reports' && activeNav !== 'Settings' && activeNav !== 'Support' ? (
              <>
                <button className="button secondary" type="button" onClick={openNewTarget}>
                  New Target
                </button>
                <button className="button primary" type="button" onClick={handleStartScan} disabled={isScanning || !hasTargets}>
                  {isScanning ? `Scanning ${scanDepth}...` : !hasTargets ? 'Add target first' : `Start ${scanDepth} Scan`}
                </button>
                {isScanning ? (
                  <button className="button secondary" type="button" onClick={handleStopScan}>
                    Stop scan
                  </button>
                ) : null}
              </>
            ) : null}
          </div>
        </header>

        {renderActiveView()}

        {renderModals()}
      </section>
    </main>
  )
}

export default App
