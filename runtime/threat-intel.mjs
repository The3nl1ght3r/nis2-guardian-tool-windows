import { searchZeroDayBrokerageSignals } from './onionclaw.mjs'

const DEFAULT_THREAT_INTEL = {
  watchlist: [],
  items: [],
  sources: [
    { key: 'cisa-kev', label: 'CISA KEV', status: 'idle', detail: 'Not refreshed yet.', lastUpdatedAt: null },
    { key: 'nvd-critical', label: 'NVD Critical CVEs', status: 'idle', detail: 'Not refreshed yet.', lastUpdatedAt: null },
    { key: 'first-epss', label: 'FIRST EPSS', status: 'idle', detail: 'Waiting for CVE enrichment.', lastUpdatedAt: null },
    { key: 'onionclaw-zero-day', label: 'OnionClaw Zero-Day Watch', status: 'idle', detail: 'Not refreshed yet.', lastUpdatedAt: null },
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

const OFFICIAL_LINKS = {
  kev: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  kevLanding: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
  nvd: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
  nvdLanding: 'https://nvd.nist.gov/developers/vulnerabilities',
  epss: 'https://api.first.org/data/v1/epss',
}

function nowIso() {
  return new Date().toISOString()
}

function isoDaysAgo(days) {
  return new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString()
}

function normalizeThreatIntelState(value) {
  if (!value || typeof value !== 'object') {
    return structuredClone(DEFAULT_THREAT_INTEL)
  }

  const next = structuredClone(DEFAULT_THREAT_INTEL)
  next.watchlist = Array.isArray(value.watchlist)
    ? value.watchlist.map((item) => String(item || '').trim()).filter(Boolean)
    : []
  next.items = Array.isArray(value.items) ? value.items : []
  next.sources = Array.isArray(value.sources) && value.sources.length ? value.sources : next.sources
  next.summary = value.summary && typeof value.summary === 'object' ? { ...next.summary, ...value.summary } : next.summary
  next.lastUpdatedAt = typeof value.lastUpdatedAt === 'string' ? value.lastUpdatedAt : null
  next.lastAttemptedAt = typeof value.lastAttemptedAt === 'string' ? value.lastAttemptedAt : null
  next.lastError = typeof value.lastError === 'string' ? value.lastError : null
  return next
}

function normalizeWatchlistEntries(entries) {
  return [...new Set(
    (Array.isArray(entries) ? entries : [])
      .map((entry) => String(entry || '').trim())
      .filter(Boolean),
  )]
}

function detectSeverity(cve = {}) {
  const metrics = cve.metrics ?? {}
  for (const key of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
    const rows = Array.isArray(metrics[key]) ? metrics[key] : []
    for (const row of rows) {
      const baseSeverity = String(row?.cvssData?.baseSeverity || row?.baseSeverity || '').trim()
      if (baseSeverity) {
        const normalized = baseSeverity.charAt(0).toUpperCase() + baseSeverity.slice(1).toLowerCase()
        if (['Critical', 'High', 'Medium', 'Low'].includes(normalized)) {
          return normalized
        }
      }
    }
  }
  return 'Medium'
}

function englishDescription(descriptions = []) {
  return descriptions.find((item) => item?.lang === 'en')?.value ?? descriptions[0]?.value ?? ''
}

function matchWatchlist(item, watchlist) {
  if (!watchlist.length) {
    return []
  }

  const haystack = [
    item.cveId,
    item.vendor,
    item.product,
    item.title,
    item.summary,
    ...(Array.isArray(item.tags) ? item.tags : []),
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase()

  return watchlist.filter((keyword) => haystack.includes(keyword.toLowerCase()))
}

function priorityFor(item) {
  const severityScore = item.severity === 'Critical' ? 40 : item.severity === 'High' ? 26 : item.severity === 'Medium' ? 12 : 5
  const exploitedScore = item.knownExploited ? 50 : 0
  const watchlistScore = (item.matchedWatchlist?.length ?? 0) * 12
  const epssScore = Math.round(Number(item.epss || 0) * 100)
  return exploitedScore + severityScore + watchlistScore + epssScore
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, {
    headers: {
      accept: 'application/json',
      'user-agent': 'nis2-guardian-threat-intel/1.0',
    },
    ...options,
  })

  if (!response.ok) {
    throw new Error(`Feed request failed with ${response.status}`)
  }

  return response.json()
}

async function fetchKevItems() {
  const payload = await fetchJson(OFFICIAL_LINKS.kev)
  const rows = Array.isArray(payload.vulnerabilities) ? payload.vulnerabilities : []
  return rows.slice(0, 30).map((entry) => ({
    id: `kev:${entry.cveID}`,
    cveId: entry.cveID,
    title: entry.vulnerabilityName || entry.cveID,
    vendor: entry.vendorProject || '',
    product: entry.product || '',
    source: 'CISA KEV',
    sources: ['CISA KEV'],
    severity: 'High',
    knownExploited: true,
    summary: entry.shortDescription || entry.requiredAction || 'Known exploited vulnerability listed by CISA.',
    publishedAt: entry.dateAdded || null,
    addedAt: entry.dateAdded || null,
    ransomwareUse: entry.knownRansomwareCampaignUse || 'Unknown',
    remediation: entry.requiredAction || '',
    link: entry.notes || OFFICIAL_LINKS.kevLanding,
    tags: ['Known exploited', entry.vendorProject || '', entry.product || ''].filter(Boolean),
  }))
}

async function fetchNvdItems() {
  const start = isoDaysAgo(7)
  const end = nowIso()
  const params = new URLSearchParams({
    pubStartDate: start,
    pubEndDate: end,
    cvssV3Severity: 'CRITICAL',
    resultsPerPage: '20',
  })
  const payload = await fetchJson(`${OFFICIAL_LINKS.nvd}?${params.toString()}`)
  const rows = Array.isArray(payload.vulnerabilities) ? payload.vulnerabilities : []

  return rows.map((entry) => {
    const cve = entry.cve ?? {}
    return {
      id: `nvd:${cve.id}`,
      cveId: cve.id,
      title: cve.id,
      vendor: '',
      product: '',
      source: 'NVD',
      sources: ['NVD'],
      severity: detectSeverity(cve),
      knownExploited: false,
      summary: englishDescription(cve.descriptions),
      publishedAt: cve.published || null,
      addedAt: cve.published || null,
      ransomwareUse: 'Unknown',
      remediation: 'Review vendor advisory and prioritize remediation according to asset exposure and business impact.',
      link: cve.id ? `https://nvd.nist.gov/vuln/detail/${cve.id}` : OFFICIAL_LINKS.nvdLanding,
      tags: ['NVD critical', cve.sourceIdentifier || ''].filter(Boolean),
    }
  })
}

async function fetchEpssScores(cveIds) {
  const uniqueIds = [...new Set(cveIds.filter(Boolean))]
  if (!uniqueIds.length) {
    return new Map()
  }

  const payload = await fetchJson(`${OFFICIAL_LINKS.epss}?cve=${encodeURIComponent(uniqueIds.join(','))}`)
  const rows = Array.isArray(payload.data) ? payload.data : []
  const map = new Map()
  for (const row of rows) {
    map.set(String(row.cve), {
      epss: Number(row.epss || 0),
      percentile: Number(row.percentile || 0),
      date: row.date || null,
    })
  }
  return map
}

function mergeItems(kevItems, nvdItems, onionItems, watchlist) {
  const merged = new Map()

  for (const item of [...kevItems, ...nvdItems, ...onionItems]) {
    const key = item.cveId || item.id
    const existing = merged.get(key)
    if (!existing) {
      merged.set(key, { ...item })
      continue
    }

    merged.set(key, {
      ...existing,
      ...item,
      source: existing.knownExploited ? existing.source : item.source,
      sources: [...new Set([...(existing.sources || []), ...(item.sources || [])])],
      knownExploited: Boolean(existing.knownExploited || item.knownExploited),
      severity: existing.severity === 'Critical' || item.severity === 'Critical'
        ? 'Critical'
        : existing.severity === 'High' || item.severity === 'High'
          ? 'High'
          : existing.severity === 'Medium' || item.severity === 'Medium'
            ? 'Medium'
            : 'Low',
      summary: existing.summary || item.summary,
      link: existing.link || item.link,
      tags: [...new Set([...(existing.tags || []), ...(item.tags || [])])],
    })
  }

  const items = [...merged.values()].map((item) => ({
    ...item,
    matchedWatchlist: matchWatchlist(item, watchlist),
  }))

  items.sort((left, right) => priorityFor(right) - priorityFor(left))
  return items.slice(0, 40)
}

function summarizeItems(items) {
  return {
    total: items.length,
    knownExploited: items.filter((item) => item.knownExploited).length,
    critical: items.filter((item) => item.severity === 'Critical').length,
    high: items.filter((item) => item.severity === 'High').length,
    watchlistMatches: items.filter((item) => (item.matchedWatchlist?.length ?? 0) > 0).length,
  }
}

function replaceSourceStatus(sources, nextSource) {
  const updated = sources.map((source) => source.key === nextSource.key ? nextSource : source)
  return updated.some((source) => source.key === nextSource.key) ? updated : [...updated, nextSource]
}

export async function refreshThreatIntel(currentState) {
  const state = normalizeThreatIntelState(currentState)
  const watchlist = normalizeWatchlistEntries(state.watchlist)
  let sources = [...state.sources]
  const attemptedAt = nowIso()

  try {
    const [kevResult, nvdResult, onionClawResult] = await Promise.allSettled([
      fetchKevItems(),
      fetchNvdItems(),
      searchZeroDayBrokerageSignals(),
    ])

    const kevItems = kevResult.status === 'fulfilled' ? kevResult.value : []
    sources = replaceSourceStatus(sources, {
      key: 'cisa-kev',
      label: 'CISA KEV',
      status: kevResult.status === 'fulfilled' ? 'ready' : 'error',
      detail: kevResult.status === 'fulfilled'
        ? `${kevItems.length} known exploited vulnerabilities ingested.`
        : (kevResult.reason instanceof Error ? kevResult.reason.message : 'Unable to refresh CISA KEV.'),
      lastUpdatedAt: kevResult.status === 'fulfilled' ? attemptedAt : null,
    })

    const nvdItems = nvdResult.status === 'fulfilled' ? nvdResult.value : []
    sources = replaceSourceStatus(sources, {
      key: 'nvd-critical',
      label: 'NVD Critical CVEs',
      status: nvdResult.status === 'fulfilled' ? 'ready' : 'error',
      detail: nvdResult.status === 'fulfilled'
        ? `${nvdItems.length} critical CVEs published in the last 7 days ingested.`
        : (nvdResult.reason instanceof Error ? nvdResult.reason.message : 'Unable to refresh NVD critical CVEs.'),
      lastUpdatedAt: nvdResult.status === 'fulfilled' ? attemptedAt : null,
    })

    const onionItems = onionClawResult.status === 'fulfilled' ? onionClawResult.value.items : []
    sources = replaceSourceStatus(sources, {
      key: 'onionclaw-zero-day',
      label: 'OnionClaw Zero-Day Watch',
      status: onionClawResult.status === 'fulfilled' ? 'ready' : 'error',
      detail: onionClawResult.status === 'fulfilled'
        ? `${onionItems.length} zero-day brokerage signals collected through OnionClaw.`
        : (onionClawResult.reason instanceof Error ? onionClawResult.reason.message : 'Unable to refresh OnionClaw zero-day watch.'),
      lastUpdatedAt: onionClawResult.status === 'fulfilled' ? attemptedAt : null,
    })

    const merged = mergeItems(kevItems, nvdItems, onionItems, watchlist)
    const epssMap = await fetchEpssScores(merged.map((item) => item.cveId))
    const enriched = merged.map((item) => ({
      ...item,
      epss: epssMap.get(item.cveId)?.epss ?? null,
      epssPercentile: epssMap.get(item.cveId)?.percentile ?? null,
      epssDate: epssMap.get(item.cveId)?.date ?? null,
    }))

    sources = replaceSourceStatus(sources, {
      key: 'first-epss',
      label: 'FIRST EPSS',
      status: 'ready',
      detail: `${epssMap.size} CVE records enriched with exploit prediction scores.`,
      lastUpdatedAt: attemptedAt,
    })

    return {
      watchlist,
      items: enriched,
      sources,
      summary: summarizeItems(enriched),
      lastUpdatedAt: attemptedAt,
      lastAttemptedAt: attemptedAt,
      lastError: null,
    }
  } catch (error) {
    return {
      ...state,
      watchlist,
      sources: replaceSourceStatus(sources, {
        key: 'first-epss',
        label: 'FIRST EPSS',
        status: 'error',
        detail: error instanceof Error ? error.message : 'Threat intelligence refresh failed.',
        lastUpdatedAt: null,
      }),
      lastAttemptedAt: attemptedAt,
      lastError: error instanceof Error ? error.message : 'Threat intelligence refresh failed.',
    }
  }
}

export function shouldRefreshThreatIntel(threatIntelState, maxAgeMs = 6 * 60 * 60 * 1000) {
  const normalized = normalizeThreatIntelState(threatIntelState)
  if (!normalized.lastUpdatedAt) {
    return true
  }
  const lastUpdatedMs = Date.parse(normalized.lastUpdatedAt)
  if (Number.isNaN(lastUpdatedMs)) {
    return true
  }
  return Date.now() - lastUpdatedMs > maxAgeMs
}

export { normalizeThreatIntelState, normalizeWatchlistEntries }
