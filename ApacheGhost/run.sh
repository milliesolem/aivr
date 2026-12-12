#!/usr/bin/env bash
# ApacheGhost — build the vulnerable/fixed mod_session modules plus mod_autoindex
# and reproduce the BZ 56052 use-after-free against a real Apache httpd worker.
set -u
cd "$(dirname "$0")"

ZIG="${ZIG:-/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig}"
if [ -x "$ZIG" ]; then
    CC=("$ZIG" cc)
else
    CC=("${CC:-cc}")
fi

TREE="${HTTPD_TREE:-/home/millie/.cache/apache-build/httpd-2.4.71}"
PREFIX="${HTTPD_PREFIX:-/home/millie/.cache/apache-build/prefix}"
INC=(
    -I"$TREE/os/unix" -I"$TREE/include"
    -I"$PREFIX/include/apr-1" -I"$PREFIX/include"
    -DPCRE2_STATIC
    -I"$TREE/modules/aaa" -I"$TREE/modules/core"
    -I"$TREE/modules/loggers" -I"$TREE/modules/session"
    -I"$TREE/server" -I"$TREE/modules/arch/unix"
    -I"$TREE/modules/generators" -I"$TREE/modules/mappers"
    -I"$TREE/modules/filters"
)

if [ ! -x "$TREE/httpd" ]; then
    echo "ERROR: no httpd binary at $TREE/httpd"
    echo "Set HTTPD_TREE to an Apache httpd 2.4.x build tree (see README build steps)."
    exit 1
fi

mkdir -p build
set -e
echo "== [1/2] building modules =="
"${CC[@]}" -std=gnu23 -O2 -fPIC -DLINUX -D_REENTRANT -D_GNU_SOURCE \
    "${INC[@]}" -shared mod_session_vuln.c  -o build/mod_session_vuln.so
"${CC[@]}" -std=gnu23 -O2 -fPIC -DLINUX -D_REENTRANT -D_GNU_SOURCE \
    "${INC[@]}" -shared mod_session_fixed.c -o build/mod_session_fixed.so
"${CC[@]}" -std=gnu23 -O2 -fPIC -DLINUX -D_REENTRANT -D_GNU_SOURCE \
    "${INC[@]}" -shared mod_autoindex.c      -o build/mod_autoindex.so
set +e

echo
echo "== [2/2] running differential =="
HTTPD_TREE="$TREE" python3 driver.py
rc=$?
echo
echo "run.sh exit=$rc"
exit "$rc"
