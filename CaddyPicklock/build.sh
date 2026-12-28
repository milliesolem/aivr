#!/usr/bin/env bash
# CaddyPicklock — build the REAL vulnerable (v2.11.9) and fixed (1971eb8) Caddy binaries.
#
# Produces two full, unmodified cmd/caddy binaries:
#   $CACHE/caddy-vuln.bin   (tag v2.11.9, commit 0d98caea58f794f88e709b1bef2880996a471bca)
#   $CACHE/caddy-fixed.bin  (commit 1971eb8bcab1cf2f4a5ef0283ce4e39efdbf759e, which
#                            contains both fixes 924072a1 and 1971eb8b)
#
# Everything is cached under /home/millie/tmp/caddyescape so the PoC can be re-run
# offline (run.sh calls this only when the binaries are missing).
set -u
CACHE="${AIVR_CADDYPICKLOCK_CACHE:-/home/millie/tmp/caddyescape}"
mkdir -p "$CACHE" "$CACHE/tmp"

export GOTOOLCHAIN=auto
export GOCACHE="${GOCACHE:-/home/millie/tmp/gocache}"
export GOMODCACHE="${GOMODCACHE:-/home/millie/go/pkg/mod}"
export TMPDIR="${TMPDIR:-$CACHE/tmp}"
export GOTMPDIR="$TMPDIR"

fetch_src() {  # $1=name  $2=commit-or-tag
  if [ ! -d "$CACHE/$1" ]; then
    echo "[build] downloading caddyserver/caddy @ $2 ..."
    mkdir -p "$CACHE/$1"
    curl -fsSL --max-time 180 \
      "https://codeload.github.com/caddyserver/caddy/tar.gz/$2" \
      | tar xz -C "$CACHE/$1" --strip-components=1 || return 1
  fi
}

build() {  # $1=name  $2=out
  echo "[build] compiling $1 (actual caddyserver/caddy cmd/caddy) ..."
  ( cd "$CACHE/$1/cmd/caddy" && timeout 500 go build -o "$2" . ) || return 1
}

if [ ! -x "$CACHE/caddy-vuln.bin" ]; then
  fetch_src caddy-vuln-v2.11.9 v2.11.9 || exit 3
  build caddy-vuln-v2.11.9 "$CACHE/caddy-vuln.bin" || exit 3
fi
if [ ! -x "$CACHE/caddy-fixed.bin" ]; then
  fetch_src caddy-fixed-1971eb8 1971eb8bcab1cf2f4a5ef0283ce4e39efdbf759e || exit 3
  build caddy-fixed-1971eb8 "$CACHE/caddy-fixed.bin" || exit 3
fi

echo "[build] done:"
ls -la "$CACHE/caddy-vuln.bin" "$CACHE/caddy-fixed.bin"
