Bundled runtime payloads live here.

Recommended layout for packaged Linux builds:

- `runtime-tools/bin/tor`
- `runtime-tools/assets/nuclei_<version>_linux_amd64.zip`
- `runtime-tools/share/tor/geoip`
- `runtime-tools/share/tor/geoip6`
- `runtime-tools/onionclaw/check_tor.py`
- `runtime-tools/onionclaw/search.py`
- `runtime-tools/onionclaw/fetch.py`
- `runtime-tools/onionclaw/sicry.py`
- `runtime-tools/onionclaw/vendor/...`

Anything placed under `runtime-tools/` is copied into packaged app resources and preferred over system-wide binaries. The runtime extracts `nuclei` from the bundled zip into the writable runtime home on first use.
