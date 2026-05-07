Bundled runtime payloads live here.

Recommended layout for packaged Linux builds:

- `runtime-tools/bin/tor`
- `runtime-tools/bin/nuclei`
- `runtime-tools/onionclaw/check_tor.py`
- `runtime-tools/onionclaw/search.py`
- `runtime-tools/onionclaw/fetch.py`

Anything placed under `runtime-tools/` is copied into packaged app resources and preferred over system-wide binaries.
