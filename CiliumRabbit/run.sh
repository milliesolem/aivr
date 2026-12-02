#!/usr/bin/env bash
# CiliumRabbit — cluster-wide cilium-agent DoS via malformed policy CIDR
# PoC runner (Go 1.24, stdlib only — no network, no deps).
set -u
cd "$(dirname "$0")"

export GOTOOLCHAIN=local
export GOFLAGS=-mod=mod

echo "[*] CiliumRabbit: compiling & running exploit.go (Go 1.24, stdlib only)"
timeout 60 go run exploit.go
rc=$?
echo "[*] go run exit code: ${rc}"
exit "${rc}"
