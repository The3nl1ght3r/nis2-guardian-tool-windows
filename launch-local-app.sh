#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="/home/john/Desktop/nis2-guardian-tool"

cd "$ROOT_DIR"
export NIS2_GUARDIAN_DIST_DIR="$ROOT_DIR/dist-build-codex"
if [ ! -d "$ROOT_DIR/dist-build-codex" ] && [ -d "$ROOT_DIR/dist-build-local" ]; then
  export NIS2_GUARDIAN_DIST_DIR="$ROOT_DIR/dist-build-local"
elif [ ! -d "$ROOT_DIR/dist-build-codex" ] && [ ! -d "$ROOT_DIR/dist-build-local" ]; then
  export NIS2_GUARDIAN_DIST_DIR="$ROOT_DIR/dist-build-codex"
fi

if [ "${EUID:-$(id -u)}" -eq 0 ]; then
  exec "$ROOT_DIR/node_modules/.bin/electron" . --no-sandbox "$@"
fi

exec "$ROOT_DIR/node_modules/.bin/electron" . "$@"
