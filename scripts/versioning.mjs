#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const baseVersion = '1.1.0'

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

function runtimeHomeDir() {
  return process.env.NIS2_GUARDIAN_HOME || rootDir
}

function runtimeDataDir() {
  return path.join(runtimeHomeDir(), 'runtime-data')
}

function versionFile() {
  return path.join(runtimeDataDir(), 'version.json')
}

function normalizeVersion(value) {
  if (typeof value !== 'string') {
    return baseVersion
  }
  return /^\d+\.\d+\.\d+$/.test(value) ? value : baseVersion
}

export function bumpPatch(version) {
  const [major, minor, patch] = normalizeVersion(version).split('.').map(Number)
  return `${major}.${minor}.${patch + 1}`
}

export async function readVersionState() {
  try {
    const raw = await readFile(versionFile(), 'utf8')
    const parsed = JSON.parse(raw)
    return {
      currentVersion: normalizeVersion(parsed.currentVersion),
      lastToolUpdateAt: parsed.lastToolUpdateAt ?? null,
      lastToolCheckAt: parsed.lastToolCheckAt ?? null,
      toolVersions: parsed.toolVersions ?? {},
    }
  } catch {
    return {
      currentVersion: baseVersion,
      lastToolUpdateAt: null,
      lastToolCheckAt: null,
      toolVersions: {},
    }
  }
}

export async function writeVersionState(nextState) {
  await mkdir(runtimeDataDir(), { recursive: true })
  await writeFile(versionFile(), JSON.stringify({
    currentVersion: normalizeVersion(nextState.currentVersion),
    lastToolUpdateAt: nextState.lastToolUpdateAt ?? null,
    lastToolCheckAt: nextState.lastToolCheckAt ?? null,
    toolVersions: nextState.toolVersions ?? {},
  }, null, 2))
}
