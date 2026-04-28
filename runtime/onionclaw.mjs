import { homedir } from 'node:os'
import path from 'node:path'
import { access } from 'node:fs/promises'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)
const onionClawDir = process.env.NIS2_GUARDIAN_ONIONCLAW_DIR || path.join(homedir(), '.codex', 'skills', 'OnionClaw')

async function ensureScript(scriptName) {
  const scriptPath = path.join(onionClawDir, scriptName)
  await access(scriptPath)
  return scriptPath
}

async function runOnionClaw(scriptName, args = []) {
  const scriptPath = await ensureScript(scriptName)
  try {
    const { stdout, stderr } = await execFileAsync('python3', [scriptPath, ...args], {
      cwd: onionClawDir,
      timeout: 45_000,
      maxBuffer: 1024 * 1024 * 8,
      env: process.env,
    })
    return parseOnionClawJson(`${stdout || ''}${stderr || ''}`.trim(), scriptName)
  } catch (error) {
    const raw = `${error?.stdout || ''}${error?.stderr || ''}`.trim()
    if (raw) {
      return parseOnionClawJson(raw, scriptName)
    }
    throw error
  }
}

function parseOnionClawJson(raw, scriptName) {
  const candidates = [
    [raw.indexOf('{'), raw.lastIndexOf('}')],
    [raw.indexOf('['), raw.lastIndexOf(']')],
  ]

  for (const [start, end] of candidates) {
    if (start !== -1 && end !== -1 && end >= start) {
      return JSON.parse(raw.slice(start, end + 1))
    }
  }

  throw new Error(raw || `OnionClaw ${scriptName} returned no JSON output.`)
}

export async function searchZeroDayBrokerageSignals() {
  const torStatus = await runOnionClaw('check_tor.py', ['--json'])
  if (!torStatus?.tor_active) {
    throw new Error(torStatus?.error || 'Tor is not active for OnionClaw.')
  }

  const results = await runOnionClaw('search.py', [
    '--query',
    'zero-day brokerage exploit market',
    '--max',
    '8',
    '--json',
  ])

  const items = Array.isArray(results) ? results : []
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
