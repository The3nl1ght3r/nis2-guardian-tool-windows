# NIS2 Guardian Tool

Desktop runtime and local scanning console for NIS2 Guardian.

This repository contains the Electron app, the React UI, and the local runtime that performs host discovery, HTTP/TLS checks, scheduled scans, and export workflows on the operator machine.

## Stack

- Electron
- React 18
- Vite
- TypeScript
- Local Node.js runtime

## Features

- Desktop console for local scan operations
- Target management and run history
- Scheduled scans with local persistence
- CSV and PDF export support
- Threat intelligence view
- Local authentication/session integration
- Linux packaging through `electron-builder`

## Runtime Scanning

The runtime executes local command-line tools behind the UI, including:

- `nmap`
- `curl`
- `openssl`
- `nuclei`
- `nikto`

Use only on systems and networks you are authorized to assess.

## Development

Install dependencies:

```bash
npm install
```

Run the UI in browser dev mode:

```bash
npm run dev
```

Run the local runtime directly:

```bash
npm run runtime
```

Launch the local desktop workflow on Linux/macOS:

```bash
./run-local.sh
```

Launch on Windows:

```bat
run-local.bat
```

Open the local console at:

```text
http://127.0.0.1:8787/
```

## Scripts

- `npm run dev` starts the Vite development server
- `npm run desktop` launches Electron in development mode
- `npm run runtime` starts the local runtime server
- `npm run build` builds the frontend
- `npm run build:linux-app` builds Linux desktop packages
- `npm run install-menu` installs or refreshes the Linux Applications menu entry
- `npm run remove-menu` removes the Linux Applications menu entry
- `npm run build:linux-menu` builds Linux desktop packages and refreshes the menu entry
- `npm run lint` runs ESLint
- `npm run check-runtime` checks required scanning tools
- `npm run setup-runtime` installs or verifies required runtime tools
- `npm run update-runtime-tools` refreshes local runtime tool availability
- `npm run install-service` installs local autostart support
- `npm run remove-service` removes local autostart support

## Project Structure

- `src/` React application
- `electron/` Electron main and preload processes
- `runtime/` local scan runtime and threat intelligence logic
- `scripts/` packaging, runtime bootstrap, and service scripts
- `public/` static desktop assets
- `build/` packaging icons and release metadata

## Notes

- The runtime stores local state and scan history on the operator machine.
- The website and access portal live in the separate `NIS2-Guardian` repository.
- On Linux, `npm run build:linux-menu` writes the repo-managed desktop build to `dist-local/` and refreshes the Applications menu entry. Run `npm run install-menu` to refresh the launcher after an existing build/update.
