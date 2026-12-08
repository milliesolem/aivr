#!/usr/bin/env bash
# SqlRabbit — PostgreSQL exprLocation() uncontrolled-recursion stack overflow (CWE-674)
set -euo pipefail
cd "$(dirname "$0")"

ZIG="${ZIG:-/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig}"

"$ZIG" cc -O1 -o pg_stack_of pg_stack_of.c
./pg_stack_of 500000
