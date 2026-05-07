#!/usr/bin/env node
import { chmod, copyFile, mkdir, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const action = process.argv[2] === 'remove' ? 'remove' : 'install'
const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const homeDir = os.homedir()
const launcherPath = path.join(homeDir, 'bin', 'launch-nis2-guardian-menu.sh')
const desktopEntryPath = path.join(homeDir, '.local', 'share', 'applications', 'nis2-guardian.desktop')
const iconPngSource = path.join(rootDir, 'public', 'nis2-guardian-icon.png')
const iconSvgSource = path.join(rootDir, 'public', 'nis2-guardian-icon.svg')
const iconPngTarget = path.join(homeDir, '.local', 'share', 'icons', 'hicolor', '512x512', 'apps', 'nis2-guardian.png')
const iconSvgTarget = path.join(homeDir, '.local', 'share', 'icons', 'hicolor', 'scalable', 'apps', 'nis2-guardian.svg')
const legacyDesktopEntryPath = path.join(homeDir, '.local', 'share', 'applications', 'nis2-guardian-legacy.desktop')
const currentDesktopEntryPath = path.join(homeDir, '.local', 'share', 'applications', 'nis2-guardian-tool-current.desktop')

async function install() {
  await mkdir(path.dirname(launcherPath), { recursive: true })
  await mkdir(path.dirname(desktopEntryPath), { recursive: true })
  await mkdir(path.dirname(iconPngTarget), { recursive: true })
  await mkdir(path.dirname(iconSvgTarget), { recursive: true })

  const launcher = `#!/usr/bin/env bash
set -euo pipefail

LOG_DIR="${homeDir}/.config/nis2-guardian"
LOG_FILE="$LOG_DIR/launcher.log"

ROOT_DIR="${rootDir}"
LOCAL_LAUNCHER="$ROOT_DIR/launch-local-app.sh"

mkdir -p "$LOG_DIR"
{
  printf '\\n[%s] launcher start\\n' "$(date '+%Y-%m-%d %H:%M:%S')"
  printf 'uid=%s user=%s display=%s xdg_session_type=%s dbus=%s\\n' "$(id -u)" "\${USER:-unknown}" "\${DISPLAY:-}" "\${XDG_SESSION_TYPE:-}" "\${DBUS_SESSION_BUS_ADDRESS:-}"
} >> "$LOG_FILE"

if [ ! -x "$LOCAL_LAUNCHER" ]; then
  printf '%s\\n' "NIS2 Guardian launcher error: local launcher not found at $LOCAL_LAUNCHER." >&2
  exit 1
fi

printf 'restarting-local-source-build\\n' >> "$LOG_FILE"
pkill -f "$ROOT_DIR/node_modules/.bin/electron" 2>/dev/null || true
pkill -f "$ROOT_DIR/node_modules/electron/dist/electron" 2>/dev/null || true
pkill -f "$ROOT_DIR/dist-local/linux-unpacked/nis2-guardian" 2>/dev/null || true
pkill -f "/opt/NIS2 Guardian/nis2-guardian" 2>/dev/null || true
sleep 1

printf 'launching=%s\\n' "$LOCAL_LAUNCHER" >> "$LOG_FILE"
cd "$ROOT_DIR"
nohup "$LOCAL_LAUNCHER" >> "$LOG_FILE" 2>&1 &
disown || true
exit 0
`

  const desktopEntry = `[Desktop Entry]
Version=1.0
Type=Application
Name=NIS2 Guardian
Comment=Current local source build
Exec=${launcherPath}
Icon=nis2-guardian
StartupWMClass=nis2-guardian
StartupNotify=true
Terminal=false
Categories=GTK;Network;System;Security;
`

  await writeFile(launcherPath, launcher)
  await chmod(launcherPath, 0o755)
  await writeFile(desktopEntryPath, desktopEntry)
  await rm(legacyDesktopEntryPath, { force: true })
  await rm(currentDesktopEntryPath, { force: true })
  await copyFile(iconPngSource, iconPngTarget)
  await copyFile(iconSvgSource, iconSvgTarget)

  spawnSync('desktop-file-validate', [desktopEntryPath], { stdio: 'inherit' })
  spawnSync('update-desktop-database', [path.dirname(desktopEntryPath)], { stdio: 'inherit' })
  spawnSync('gtk-update-icon-cache', ['-f', '-t', path.join(homeDir, '.local', 'share', 'icons', 'hicolor')], { stdio: 'inherit' })
}

async function remove() {
  await rm(launcherPath, { force: true })
  await rm(desktopEntryPath, { force: true })
  await rm(legacyDesktopEntryPath, { force: true })
  await rm(currentDesktopEntryPath, { force: true })
  await rm(iconPngTarget, { force: true })
  await rm(iconSvgTarget, { force: true })

  spawnSync('update-desktop-database', [path.dirname(desktopEntryPath)], { stdio: 'inherit' })
  spawnSync('gtk-update-icon-cache', ['-f', '-t', path.join(homeDir, '.local', 'share', 'icons', 'hicolor')], { stdio: 'inherit' })
}

if (action === 'remove') {
  await remove()
} else {
  await install()
}
