import { app, BrowserWindow, Menu, Tray, dialog, ipcMain, nativeImage, screen, shell } from 'electron'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { installAutostartService } from '../scripts/install-autostart.mjs'
import { ensureRuntimeDependencies } from '../scripts/install-runtime-deps.mjs'
import { startRuntimeServer } from '../runtime/server.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const rootDir = path.resolve(__dirname, '..')
const distDir =
  process.env.NIS2_GUARDIAN_DIST_DIR ??
  (!app.isPackaged && existsSync(path.join(rootDir, 'dist-build-user', 'index.html'))
    ? path.join(rootDir, 'dist-build-user')
    : path.join(rootDir, 'dist-build'))
let runtimePort = Number(process.env.NIS2_GUARDIAN_PORT || 8787)

let mainWindow = null
let tray = null
let embeddedRuntimeStarted = false
const backgroundServiceMode = process.argv.includes('--guardian-background-service')
const appIconPath = path.join(rootDir, 'public', 'nis2-guardian-icon.png')

ipcMain.handle('guardian:export-pdf', async (_event, payload = {}) => {
  const html = typeof payload.html === 'string' ? payload.html : ''
  const suggestedFilename = typeof payload.filename === 'string' && payload.filename.trim()
    ? payload.filename.trim()
    : `nis2-template-report-${new Date().toISOString().slice(0, 10)}.pdf`

  if (!html) {
    throw new Error('PDF export content is empty.')
  }

  const saveDialog = await dialog.showSaveDialog(mainWindow ?? null, {
    title: 'Export NIS2 Report',
    defaultPath: path.join(app.getPath('downloads'), suggestedFilename),
    filters: [{ name: 'PDF', extensions: ['pdf'] }],
  })

  if (saveDialog.canceled || !saveDialog.filePath) {
    return { canceled: true }
  }

  const pdfWindow = new BrowserWindow({
    show: false,
    width: 1240,
    height: 1754,
    backgroundColor: '#ffffff',
    webPreferences: {
      sandbox: false,
    },
  })

  try {
    await pdfWindow.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(html)}`)
    const pdfBuffer = await pdfWindow.webContents.printToPDF({
      printBackground: true,
      pageSize: 'A4',
      landscape: false,
      preferCSSPageSize: true,
      margins: {
        top: 0,
        bottom: 0,
        left: 0,
        right: 0,
      },
    })
    await writeFile(saveDialog.filePath, pdfBuffer)
    return { canceled: false, filePath: saveDialog.filePath }
  } finally {
    pdfWindow.destroy()
  }
})

function runtimeUrl() {
  return `http://127.0.0.1:${runtimePort}/`
}

function runtimeHomeDir() {
  return path.join(app.getPath('userData'), 'guardian-runtime')
}

function desktopStateFile() {
  return path.join(runtimeHomeDir(), 'desktop-state.json')
}

async function readDesktopState() {
  try {
    const raw = await readFile(desktopStateFile(), 'utf8')
    return JSON.parse(raw)
  } catch {
    return { firstRunCompleted: false }
  }
}

async function writeDesktopState(nextState) {
  await mkdir(runtimeHomeDir(), { recursive: true })
  await writeFile(desktopStateFile(), JSON.stringify(nextState, null, 2))
}

async function probeRuntime(portToCheck) {
  const baseUrl = `http://127.0.0.1:${portToCheck}/`
  try {
    const healthResponse = await fetch(`${baseUrl}api/health`)
    if (!healthResponse.ok) {
      return { ok: false, compatible: false }
    }

    const threatIntelResponse = await fetch(`${baseUrl}api/threat-intel`)
    if (!threatIntelResponse.ok) {
      return { ok: true, compatible: false }
    }

    const threatIntel = await threatIntelResponse.json().catch(() => null)
    if (!threatIntel || typeof threatIntel !== 'object' || !Array.isArray(threatIntel.sources)) {
      return { ok: true, compatible: false }
    }

    return { ok: true, compatible: true }
  } catch {
    return { ok: false, compatible: false }
  }
}

async function waitForRuntime(portToCheck, timeoutMs = 8000) {
  const startedAt = Date.now()
  while (Date.now() - startedAt < timeoutMs) {
    const probe = await probeRuntime(portToCheck)
    if (probe.compatible) {
      return true
    }
    await new Promise((resolve) => setTimeout(resolve, 400))
  }
  return false
}

async function chooseRuntimePort() {
  const preferredPort = Number(process.env.NIS2_GUARDIAN_PORT || 8787)
  const preferredProbe = await probeRuntime(preferredPort)
  if (preferredProbe.compatible) {
    return preferredPort
  }
  if (!preferredProbe.ok) {
    return preferredPort
  }

  for (const fallbackPort of [8788, 8789, 8790, 8791, 8792]) {
    const probe = await probeRuntime(fallbackPort)
    if (probe.compatible || !probe.ok) {
      return fallbackPort
    }
  }

  return preferredPort
}

async function ensureBackgroundRuntime() {
  const desktopState = await readDesktopState()
  runtimePort = await chooseRuntimePort()

  process.env.NIS2_GUARDIAN_HOME = runtimeHomeDir()
  process.env.NIS2_GUARDIAN_DIST_DIR = distDir
  process.env.NIS2_GUARDIAN_PORT = String(runtimePort)

  if (!desktopState.firstRunCompleted) {
    await ensureRuntimeDependencies({ updateMode: false, jsonMode: true }).catch(() => null)
    await installAutostartService().catch(() => null)
    desktopState.firstRunCompleted = true
    await writeDesktopState(desktopState)
  }

  const available = await waitForRuntime(runtimePort, 4000)
  if (available) {
    return
  }

  await startRuntimeServer({
    homeDir: runtimeHomeDir(),
    distDir,
    port: runtimePort,
  })
  embeddedRuntimeStarted = true
}

async function runBackgroundServiceMode() {
  runtimePort = await chooseRuntimePort()
  process.env.NIS2_GUARDIAN_HOME = runtimeHomeDir()
  process.env.NIS2_GUARDIAN_DIST_DIR = distDir
  process.env.NIS2_GUARDIAN_PORT = String(runtimePort)
  await mkdir(runtimeHomeDir(), { recursive: true })
  await ensureRuntimeDependencies({ updateMode: false, jsonMode: true }).catch(() => null)
  await startRuntimeServer({
    homeDir: runtimeHomeDir(),
    distDir,
    port: runtimePort,
  })
  embeddedRuntimeStarted = true
}

function createTray() {
  const icon = nativeImage.createFromPath(appIconPath)
  tray = new Tray(icon)
  tray.setToolTip('NIS2 Guardian')
  tray.setContextMenu(Menu.buildFromTemplate([
    {
      label: 'Open NIS2 Guardian',
      click: () => {
        if (!mainWindow) {
          void createWindow()
          return
        }
        mainWindow.show()
        mainWindow.maximize()
        mainWindow.focus()
      },
    },
    {
      label: 'Toggle Fullscreen',
      click: () => {
        if (!mainWindow) {
          return
        }
        mainWindow.setFullScreen(!mainWindow.isFullScreen())
        if (!mainWindow.isFullScreen()) {
          mainWindow.maximize()
        }
      },
    },
    {
      label: 'Quit',
      click: () => {
        app.exit(0)
      },
    },
  ]))
  tray.on('double-click', () => {
    if (!mainWindow) {
      void createWindow()
      return
    }
    mainWindow.show()
    mainWindow.maximize()
    mainWindow.focus()
  })
}

async function createWindow() {
  await ensureBackgroundRuntime()
  const { workAreaSize } = screen.getPrimaryDisplay()
  const minWidth = Math.max(820, Math.min(1180, workAreaSize.width - 80))
  const minHeight = Math.max(620, Math.min(760, workAreaSize.height - 80))
  const width = Math.max(1180, Math.min(1360, Math.floor(workAreaSize.width * 0.82)))
  const height = Math.max(760, Math.min(860, Math.floor(workAreaSize.height * 0.82)))

  mainWindow = new BrowserWindow({
    width,
    height,
    minWidth,
    minHeight,
    maximizable: true,
    fullscreenable: true,
    center: true,
    show: false,
    title: 'NIS2 Guardian',
    icon: appIconPath,
    autoHideMenuBar: true,
    backgroundColor: '#09111f',
    webPreferences: {
      preload: path.join(rootDir, 'electron', 'preload.mjs'),
      contextIsolation: true,
      sandbox: false,
    },
  })

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    void shell.openExternal(url)
    return { action: 'deny' }
  })

  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith(runtimeUrl())) {
      event.preventDefault()
      void shell.openExternal(url)
    }
  })

  mainWindow.webContents.on('before-input-event', (event, input) => {
    if (input.type !== 'keyDown') {
      return
    }
    if (input.key === 'F11' || ((input.control || input.meta) && input.shift && input.key.toUpperCase() === 'F')) {
      event.preventDefault()
      const nextFullscreen = !mainWindow?.isFullScreen()
      mainWindow?.setFullScreen(nextFullscreen)
      if (!nextFullscreen) {
        mainWindow?.maximize()
      }
    }
  })

  await mainWindow.loadURL(runtimeUrl())
  mainWindow.once('ready-to-show', () => {
    mainWindow?.maximize()
    mainWindow?.show()
  })

  mainWindow.on('close', (event) => {
    if (!app.isQuiting) {
      event.preventDefault()
      mainWindow?.hide()
    }
  })

  mainWindow.on('closed', () => {
    mainWindow = null
  })
}

app.on('before-quit', () => {
  app.isQuiting = true
})

app.whenReady().then(async () => {
  if (backgroundServiceMode) {
    await runBackgroundServiceMode()
    return
  }
  app.setLoginItemSettings({ openAtLogin: true })
  await mkdir(runtimeHomeDir(), { recursive: true })
  createTray()
  await createWindow()
})

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    void createWindow()
    return
  }
  mainWindow?.show()
  mainWindow?.maximize()
})

app.on('window-all-closed', () => {
  // keep tray/background behavior on Linux too
})

process.on('SIGTERM', () => {
  if (embeddedRuntimeStarted) {
    process.exit(0)
  }
})
