#!/usr/bin/env bash
# SshOverrun — OpenSSH SFTP sftp_realpath() off-by-one stack over-read (CWE-125).
# Self-contained, offline. Compiles the verbatim upstream sftp_realpath() with a
# guard page behind `left[PATH_MAX]` so the one-byte over-read faults deterministically,
# then runs both the vulnerable (V_10_6_P2) and fixed (master) behaviour.
set -u
cd "$(dirname "$0")"

ZIG="${ZIG:-/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig}"
command -v "$ZIG" >/dev/null 2>&1 || ZIG="$(command -v zig || true)"
CC=("$ZIG" cc)
[ -x "$ZIG" ] || { command -v cc >/dev/null 2>&1 && CC=(cc) || { echo "no C compiler"; exit 2; }; }

echo "=================================================================="
echo " SshOverrun  OpenSSH SFTP sftp_realpath() off-by-one over-read"
echo "=================================================================="
"${CC[@]}" -O2 poc.c -o poc || { echo "build failed"; exit 2; }
./poc
