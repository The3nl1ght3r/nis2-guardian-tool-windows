import { homedir } from 'node:os'
import path from 'node:path'
import { access, readdir } from 'node:fs/promises'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { ensureTorService } from './tor-service.mjs'
import { resolveBundledCommand, resolveOnionClawDirCandidates, runtimePathValue } from '../scripts/runtime-paths.mjs'

const execFileAsync = promisify(execFile)
let resolvedOnionClawDirPromise = null

async function resolveOnionClawDir() {
  if (!resolvedOnionClawDirPromise) {
    resolvedOnionClawDirPromise = (async () => {
      const candidateHomes = new Set([
        homedir(),
        process.env.HOME || '',
        process.env.SUDO_USER ? path.join('/home', process.env.SUDO_USER) : '',
        '/root',
      ].filter(Boolean))

      try {
        const homeEntries = await readdir('/home', { withFileTypes: true })
        for (const entry of homeEntries) {
          if (entry.isDirectory()) {
            candidateHomes.add(path.join('/home', entry.name))
          }
        }
      } catch {
        // ignore /home discovery failures
      }

      const explicitDir = process.env.NIS2_GUARDIAN_ONIONCLAW_DIR
      const candidates = [
        explicitDir,
        ...resolveOnionClawDirCandidates(),
        ...[...candidateHomes].map((base) => path.join(base, '.codex', 'skills', 'OnionClaw')),
      ].filter(Boolean)

      for (const candidate of candidates) {
        try {
          await access(path.join(candidate, 'check_tor.py'))
          return candidate
        } catch {
          // try next candidate
        }
      }

      throw new Error('OnionClaw skill directory not found.')
    })()
  }

  return resolvedOnionClawDirPromise
}

async function ensureScript(scriptName) {
  const onionClawDir = await resolveOnionClawDir()
  const scriptPath = path.join(onionClawDir, scriptName)
  await access(scriptPath)
  return { scriptPath, onionClawDir }
}

async function runOnionClaw(scriptName, args = []) {
  const { scriptPath, onionClawDir } = await ensureScript(scriptName)
  const pythonExec = resolveBundledCommand('python3') || resolveBundledCommand('python') || 'python3'
  const vendorDir = path.join(onionClawDir, 'vendor')
  try {
    const { stdout, stderr } = await execFileAsync(pythonExec, [scriptPath, ...args], {
      cwd: onionClawDir,
      timeout: scriptName === 'search.py' ? 75_000 : 45_000,
      maxBuffer: 1024 * 1024 * 8,
      env: {
        ...process.env,
        PATH: runtimePathValue(),
        PYTHONPATH: [vendorDir, process.env.PYTHONPATH || ''].filter(Boolean).join(path.delimiter),
      },
    })
    return parseOnionClawJson(`${stdout || ''}${stderr || ''}`.trim(), scriptName)
  } catch (error) {
    const raw = `${error?.stdout || ''}${error?.stderr || ''}`.trim()
    if (raw) {
      return parseOnionClawJson(raw, scriptName)
    }

    const timedOut = error?.killed || error?.signal === 'SIGTERM'
    const timeoutSuffix = timedOut ? ' (timed out)' : ''
    const exitSuffix = typeof error?.code !== 'undefined' ? ` (exit ${error.code})` : ''
    throw new Error(scriptName === 'search.py'
      ? `Dark-web search unavailable${timeoutSuffix}.`
      : `OnionClaw ${scriptName} failed${timeoutSuffix}${exitSuffix}.`)
  }
}

function parseOnionClawJson(raw, scriptName) {
  const trimmed = raw.trim()
  if (!trimmed) {
    throw new Error(`OnionClaw ${scriptName} returned no JSON output.`)
  }

  const lines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)

  for (let index = lines.length - 1; index >= 0; index -= 1) {
    const candidate = lines.slice(index).join('\n')
    try {
      return JSON.parse(candidate)
    } catch {
      // keep scanning upward for the last valid JSON block
    }
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return JSON.parse(trimmed)
  }

  throw new Error(raw)
}

async function searchDarkWeb(query, maxResults = 8) {
  await ensureTorService({ homeDir: process.env.NIS2_GUARDIAN_HOME })
  const torStatus = await runOnionClaw('check_tor.py', ['--json'])
  if (!torStatus?.tor_active) {
    throw new Error(torStatus?.error || 'Tor is not active for OnionClaw.')
  }

  const results = await runOnionClaw('search.py', [
    '--query',
    query,
    '--max',
    String(maxResults),
    '--json',
  ])

  return {
    torStatus,
    items: Array.isArray(results) ? results : [],
  }
}

async function fetchDarkWebPage(url) {
  const normalizedUrl = String(url || '').trim()
  if (!normalizedUrl) {
    return null
  }

  const payload = await runOnionClaw('fetch.py', [
    '--url',
    normalizedUrl,
    '--json',
  ])

  if (!payload || typeof payload !== 'object') {
    return null
  }

  return payload
}

function normalizeText(value) {
  return String(value || '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim()
}

function escapeRegex(value) {
  return String(value || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function uniqueTerms(values) {
  return [...new Set(values.map((value) => String(value || '').trim()).filter(Boolean))]
}

const GENERIC_HOST_TOKENS = new Set([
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
  'gov',
])

function expandTermVariants(term) {
  const normalizedTerm = String(term || '').trim().toLowerCase()
  if (!normalizedTerm) {
    return []
  }

  const variants = new Set([normalizedTerm])

  if (normalizedTerm.includes('@')) {
    const [localPart, domainPart] = normalizedTerm.split('@')
    if (localPart) {
      variants.add(localPart)
    }
    if (domainPart) {
      variants.add(domainPart)
      variants.add(domainPart.replace(/^www\./, ''))
      if (domainPart.includes('.')) {
        const rootToken = domainPart.split('.')[0]
        if (rootToken && rootToken.length >= 4 && !GENERIC_HOST_TOKENS.has(rootToken)) {
          variants.add(rootToken)
        }
      }
    }
    return [...variants]
  }

  if (normalizedTerm.includes('.')) {
    variants.add(normalizedTerm.replace(/^www\./, ''))
    const hostParts = normalizedTerm.replace(/^www\./, '').split('.')
    if (hostParts[0] && hostParts[0].length >= 4 && !GENERIC_HOST_TOKENS.has(hostParts[0])) {
      variants.add(hostParts[0])
    }
  }

  return [...variants]
}

const HIGH_SIGNAL_KEYWORDS = [
  'credential',
  'credentials',
  'password',
  'passwords',
  'combo',
  'combos',
  'combolist',
  'dump',
  'dumps',
  'database leak',
  'db leak',
  'breach',
  'breached',
  'leak',
  'leaked',
  'logs',
  'logins',
  'accounts',
  'account dump',
  'access',
  'stealer',
]

const NEGATIVE_SIGNAL_KEYWORDS = [
  'tor browser',
  'the tor project',
  'password generator',
  'operating systems',
  'ssl certificate',
  'certificate',
  'source code',
  'github',
  'documentation',
  'wiki',
  'tutorial',
]

function countPhraseMatches(text, phrase) {
  if (!text || !phrase) {
    return 0
  }
  const matches = text.match(new RegExp(escapeRegex(phrase), 'g'))
  return matches ? matches.length : 0
}

function scoreCredentialCandidate(term, rawItem, pagePayload) {
  const title = normalizeText(rawItem?.title)
  const url = normalizeText(rawItem?.url)
  const body = normalizeText(pagePayload?.text)
  const corpus = `${title} ${url} ${body}`.trim()
  const termVariants = expandTermVariants(term)

  let exactTermScore = 0
  const matchedTerms = []

  for (const variant of termVariants) {
    const titleHits = countPhraseMatches(title, variant)
    const urlHits = countPhraseMatches(url, variant)
    const bodyHits = countPhraseMatches(body, variant)

    if (titleHits || urlHits || bodyHits) {
      matchedTerms.push(term)
    }

    exactTermScore += titleHits * 24
    exactTermScore += urlHits * 18
    exactTermScore += Math.min(bodyHits, 4) * 10
  }

  let leakKeywordScore = 0
  const matchedKeywords = []
  for (const keyword of HIGH_SIGNAL_KEYWORDS) {
    const hits = countPhraseMatches(corpus, keyword)
    if (hits) {
      matchedKeywords.push(keyword)
      leakKeywordScore += hits <= 2 ? hits * 12 : 24
    }
  }

  let negativeScore = 0
  for (const keyword of NEGATIVE_SIGNAL_KEYWORDS) {
    const hits = countPhraseMatches(corpus, keyword)
    if (hits) {
      negativeScore += hits * 25
    }
  }

  const hasLeakLanguage = matchedKeywords.length >= 2
  const hasTermEvidence = exactTermScore >= 24
  const score = exactTermScore + leakKeywordScore - negativeScore

  let confidence = 'noise'
  if (hasTermEvidence && hasLeakLanguage && score >= 70) {
    confidence = 'confirmed'
  } else if (hasTermEvidence && matchedKeywords.length >= 1 && score >= 45) {
    confidence = 'possible'
  }

  return {
    score,
    confidence,
    matchedTerms: uniqueTerms(matchedTerms),
    matchedKeywords,
  }
}

export async function searchZeroDayBrokerageSignals() {
  const { torStatus, items } = await searchDarkWeb('zero-day brokerage exploit market', 8)

  return {
    torStatus,
    items: items.map((item, index) => ({
      id: `onionclaw:${item.url || index}`,
      cveId: '',
      title: String(item.title || 'Zero-day brokerage signal').trim(),
      vendor: '',
      product: '',
      source: 'OnionClaw',
      sources: ['OnionClaw'],
      severity: 'High',
      knownExploited: false,
      summary: `Dark-web search signal from ${String(item.engine || 'OnionClaw').trim()} for zero-day brokerage monitoring.`,
      publishedAt: null,
      addedAt: null,
      ransomwareUse: 'Unknown',
      remediation: 'Validate relevance manually before escalating. Treat as early warning intelligence.',
      link: String(item.url || '').trim(),
      tags: ['Zero-day brokerage', String(item.engine || '').trim()].filter(Boolean),
    })),
  }
}

export async function searchCredentialExposureSignals(term) {
  const normalizedTerm = String(term || '').trim()
  if (!normalizedTerm) {
    return { torStatus: null, items: [], diagnostics: { queries: [], rawCandidates: 0, reviewedCandidates: 0, filteredNoise: 0, fetchFailures: 0 } }
  }

  const queries = [...new Set([
    `${normalizedTerm} credentials leak`,
    `"${normalizedTerm}" credentials leak`,
    `${normalizedTerm} password dump`,
    `"${normalizedTerm}" breach`,
    `"${normalizedTerm}" combo list`,
  ])]

  const settled = await Promise.allSettled(queries.map((query) => searchDarkWeb(query, 5)))
  const successful = settled.filter((result) => result.status === 'fulfilled')

  if (!successful.length) {
    const firstError = settled.find((result) => result.status === 'rejected')
    throw firstError?.reason instanceof Error ? firstError.reason : new Error('Dark-web credential surveillance failed.')
  }

  const torStatus = successful[0].status === 'fulfilled' ? successful[0].value.torStatus : null
  const deduped = new Map()
  let rawCandidates = 0

  for (const result of successful) {
    if (result.status !== 'fulfilled') {
      continue
    }
    rawCandidates += result.value.items.length
    for (const item of result.value.items) {
      const url = String(item?.url || '').trim()
      const title = String(item?.title || 'Credential exposure signal').trim()
      const key = url || `${title}:${String(item?.engine || '')}`
      if (!deduped.has(key)) {
        deduped.set(key, item)
      }
    }
  }

  let filteredNoise = 0
  let fetchFailures = 0
  const candidateEntries = await Promise.allSettled(
    [...deduped.values()].slice(0, 8).map(async (item, index) => {
      let pagePayload = null
      try {
        pagePayload = await fetchDarkWebPage(item?.url)
      } catch {
        fetchFailures += 1
      }
      const evaluation = scoreCredentialCandidate(normalizedTerm, item, pagePayload)
      if (evaluation.confidence === 'noise') {
        filteredNoise += 1
        return null
      }

      const signalType = evaluation.confidence === 'confirmed' ? 'Confirmed leak' : 'Possible exposure'
      return {
        id: `credential-watch:${normalizedTerm}:${item.url || index}`,
        title: String(item.title || 'Credential exposure signal').trim(),
        summary: `${signalType} for ${normalizedTerm} based on leak-language and on-page term matches from ${String(item.engine || 'dark-web monitoring').trim()}.`,
        link: String(item.url || '').trim(),
        source: 'Dark web',
        sources: ['Dark web'],
        engine: String(item.engine || '').trim(),
        severity: evaluation.confidence === 'confirmed' ? 'Critical' : 'High',
        exposureType: normalizedTerm.includes('@') ? 'Email exposure' : normalizedTerm.includes('.') ? 'Domain exposure' : 'Credential mention',
        matchedTerms: evaluation.matchedTerms.length ? evaluation.matchedTerms : [normalizedTerm],
        signalType,
        confidence: evaluation.confidence,
        matchedKeywords: evaluation.matchedKeywords,
        score: evaluation.score,
      }
    }),
  )

  const items = candidateEntries
    .filter((entry) => entry.status === 'fulfilled' && entry.value)
    .map((entry) => entry.value)
    .sort((left, right) => right.score - left.score)
    .slice(0, 6)

  return {
    torStatus,
    items,
    diagnostics: {
      queries,
      rawCandidates,
      reviewedCandidates: Math.min(deduped.size, 8),
      filteredNoise,
      fetchFailures,
    },
  }
}
