# NIS2 Guardian Local Tool

This bundle contains the local console UI and the runtime server that executes scans on the customer machine.

## Launch

Linux/macOS:

```bash
npm install
npm run install-service
./run-local.sh
```

Windows:

```bat
npm install
npm run install-service
run-local.bat
```

Or start the runtime directly:

```bash
node runtime/server.mjs
```

Then open:

```text
http://127.0.0.1:8787/
```

## Notes

- The UI does not display the internal scan tool names.
- The runtime uses local command-line scanners behind the scenes.
- `npm install` now checks and attempts to install the required runtime tools: `nmap`, `curl`, `openssl`, `nuclei`, and `nikto`.
- You can re-run the tool bootstrap manually with `npm run setup-runtime` or verify availability with `npm run check-runtime`.
- `npm run update-runtime-tools` performs a manual runtime tool update check.
- `npm run install-service` installs the local runtime as an OS startup service so scheduled scans continue even when the browser UI is closed.
- `npm run remove-service` removes that startup service.
- The sidebar shows the current runtime version. Base release is `1.1.0`; when runtime tool versions actually change, the patch version increments, for example `1.1.1`.
- Use only on targets you are authorized to test.
