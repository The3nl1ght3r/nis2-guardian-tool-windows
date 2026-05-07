import { searchCredentialExposureSignals } from './onionclaw.mjs'

const DEFAULT_CREDENTIAL_SURVEILLANCE = {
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

function nowIso() {
  return new Date().toISOString()
}

function normalizeWatchTerms(entries) {
  return [...new Set(
    (Array.isArray(entries) ? entries : [])
      .map((entry) => String(entry || '').trim())
      .filter(Boolean)
      .slice(0, 8),
  )]
}

export function normalizeCredentialSurveillanceState(value) {
  if (!value || typeof value !== 'object') {
    return structuredClone(DEFAULT_CREDENTIAL_SURVEILLANCE)
  }

  const next = structuredClone(DEFAULT_CREDENTIAL_SURVEILLANCE)
  next.watchlist = normalizeWatchTerms(value.watchlist)
  next.items = Array.isArray(value.items) ? value.items : []
  next.sources = Array.isArray(value.sources) && value.sources.length ? value.sources : next.sources
  next.summary = value.summary && typeof value.summary === 'object' ? { ...next.summary, ...value.summary } : next.summary
  next.lastUpdatedAt = typeof value.lastUpdatedAt === 'string' ? value.lastUpdatedAt : null
  next.lastAttemptedAt = typeof value.lastAttemptedAt === 'string' ? value.lastAttemptedAt : null
  next.lastError = typeof value.lastError === 'string' ? value.lastError : null
  return next
}

function summarizeItems(items, watchlist) {
  const matchedTerms = new Set()
  for (const item of items) {
    for (const term of item.matchedTerms ?? []) {
      matchedTerms.add(term)
    }
  }

  return {
    total: items.length,
    trackedTerms: watchlist.length,
    matchedTerms: matchedTerms.size,
    highSeverity: items.filter((item) => item.severity === 'High' || item.severity === 'Critical').length,
  }
}

function replaceSourceStatus(sources, nextSource) {
  const updated = sources.map((source) => source.key === nextSource.key ? nextSource : source)
  return updated.some((source) => source.key === nextSource.key) ? updated : [...updated, nextSource]
}

function scoreItem(item) {
  const exactMatchBoost = (item.matchedTerms?.length ?? 0) * 30
  const severityBoost = item.severity === 'Critical' ? 40 : item.severity === 'High' ? 26 : 12
  const confidenceBoost = item.confidence === 'confirmed' ? 50 : item.confidence === 'possible' ? 22 : 0
  const keywordBoost = Math.min((item.matchedKeywords?.length ?? 0) * 5, 20)
  return exactMatchBoost + severityBoost + confidenceBoost + keywordBoost + (item.score ?? 0)
}

function publicFailureMessage(error) {
  const raw = error instanceof Error ? error.message : String(error || '')
  if (/dark-web search unavailable|onionclaw|search\.py|timed out|tor is not active/i.test(raw)) {
    return 'Credential surveillance temporarily unavailable.'
  }
  return raw || 'Credential surveillance refresh failed.'
}

export async function refreshCredentialSurveillance(currentState) {
  const state = normalizeCredentialSurveillanceState(currentState)
  const watchlist = normalizeWatchTerms(state.watchlist)
  const attemptedAt = nowIso()
  let sources = [...state.sources]

  if (!watchlist.length) {
    return {
      ...state,
      watchlist,
      items: [],
      sources: replaceSourceStatus(sources, {
        key: 'dark-web-credential-watch',
        label: 'Credential Surveillance',
        status: 'idle',
        detail: 'Add monitored terms to begin.',
        lastUpdatedAt: null,
      }),
      summary: summarizeItems([], watchlist),
      lastAttemptedAt: attemptedAt,
      lastUpdatedAt: null,
      lastError: null,
    }
  }

  try {
    const settled = await Promise.allSettled(watchlist.slice(0, 5).map((term) => searchCredentialExposureSignals(term)))
    const aggregated = []
    const failures = []
    const diagnostics = {
      rawCandidates: 0,
      reviewedCandidates: 0,
      filteredNoise: 0,
      fetchFailures: 0,
    }

    for (const result of settled) {
      if (result.status !== 'fulfilled') {
        failures.push(result.reason)
        continue
      }
      diagnostics.rawCandidates += result.value.diagnostics?.rawCandidates ?? 0
      diagnostics.reviewedCandidates += result.value.diagnostics?.reviewedCandidates ?? 0
      diagnostics.filteredNoise += result.value.diagnostics?.filteredNoise ?? 0
      diagnostics.fetchFailures += result.value.diagnostics?.fetchFailures ?? 0
      aggregated.push(...result.value.items)
    }

    const deduped = new Map()
    for (const item of aggregated) {
      const key = item.link || item.id
      const existing = deduped.get(key)
      if (!existing) {
        deduped.set(key, item)
        continue
      }

      deduped.set(key, {
        ...existing,
        matchedTerms: [...new Set([...(existing.matchedTerms ?? []), ...(item.matchedTerms ?? [])])],
      })
    }

    const items = [...deduped.values()]
      .sort((left, right) => scoreItem(right) - scoreItem(left))
      .slice(0, 24)
      .map((item) => ({
        ...item,
        collectedAt: attemptedAt,
      }))

    const successfulSearches = settled.filter((result) => result.status === 'fulfilled').length
    const firstFailure = failures.find((error) => error instanceof Error)
    const fallbackError = failures.find((error) => typeof error === 'string')
    const failureMessage = failures.length
      ? publicFailureMessage(firstFailure || fallbackError)
      : null

    sources = replaceSourceStatus(sources, {
      key: 'dark-web-credential-watch',
      label: 'Credential Surveillance',
      status: successfulSearches ? 'ready' : 'error',
      detail: successfulSearches
        ? items.length
          ? `${items.length} verified leak-like signals collected across ${watchlist.length} monitored terms.`
          : `${diagnostics.rawCandidates} raw candidates reviewed across ${watchlist.length} monitored terms; ${diagnostics.filteredNoise} filtered as noise.`
        : (failureMessage || 'Credential surveillance unavailable right now.'),
      lastUpdatedAt: successfulSearches ? attemptedAt : null,
    })

    return {
      watchlist,
      items,
      sources,
      summary: summarizeItems(items, watchlist),
      lastUpdatedAt: successfulSearches ? attemptedAt : null,
      lastAttemptedAt: attemptedAt,
      lastError: successfulSearches ? null : failureMessage,
    }
  } catch (error) {
    return {
      ...state,
      watchlist,
      summary: summarizeItems(state.items ?? [], watchlist),
      sources: replaceSourceStatus(sources, {
        key: 'dark-web-credential-watch',
        label: 'Credential Surveillance',
        status: 'error',
        detail: 'Credential surveillance unavailable right now.',
        lastUpdatedAt: null,
      }),
      lastAttemptedAt: attemptedAt,
      lastError: publicFailureMessage(error),
    }
  }
}

export function shouldRefreshCredentialSurveillance(currentState, maxAgeMs = 6 * 60 * 60 * 1000) {
  const state = normalizeCredentialSurveillanceState(currentState)
  if (!state.watchlist.length) {
    return false
  }
  if (!state.lastUpdatedAt) {
    return true
  }
  const lastUpdatedMs = Date.parse(state.lastUpdatedAt)
  if (Number.isNaN(lastUpdatedMs)) {
    return true
  }
  return Date.now() - lastUpdatedMs > maxAgeMs
}

export { normalizeWatchTerms }
