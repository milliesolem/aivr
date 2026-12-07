#!/usr/bin/env bash
# SqliteOverrun — SQLite3 CLI heredoc off-by-one buffer overrun (CWE-120/787)
set -euo pipefail
cd "$(dirname "$0")"

ZIG="${ZIG:-/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig}"

"$ZIG" cc -O2 -o shell_overrun shell_overrun.c
./shell_overrun
