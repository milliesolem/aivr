#!/usr/bin/env bash
# FtsOverrun — reproduce SQLite FTS5 heap buffer overrun (unreleased fix).
# Compiles the real SQLite 3.54.1 amalgamation twice (vulnerable + fixed) and
# runs the malformed-index query against both. The vulnerable build corrupts
# glibc heap metadata and aborts (SIGABRT under MALLOC_CHECK_=3); the fixed
# build detects the corruption and returns cleanly.
set -u

ZIG=/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig
HERE="$(cd "$(dirname "$0")" && pwd)"
CACHE=/tmp/opencode/sqlite-amalg/sqlite-amalgamation-3540100
BUILD="$HERE/build"

mkdir -p "$BUILD"

# 1. Obtain the amalgamation (cached download, fall back to network).
if [ ! -f "$CACHE/sqlite3.c" ]; then
  mkdir -p "$(dirname "$CACHE")"
  echo "[*] downloading SQLite 3.54.1 amalgamation..."
  timeout 90 curl -sL "https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip" -o "$BUILD/am.zip"
  (cd "$BUILD" && unzip -o am.zip >/dev/null 2>&1)
  cp "$BUILD"/sqlite-amalgamation-3540100/sqlite3.c "$BUILD/sqlite3.c" 2>/dev/null || cp "$CACHE/sqlite3.c" "$BUILD/sqlite3.c"
  cp "$BUILD"/sqlite-amalgamation-3540100/sqlite3.h "$BUILD/sqlite3.h" 2>/dev/null || cp "$CACHE/sqlite3.h" "$BUILD/sqlite3.h"
else
  cp "$CACHE/sqlite3.c" "$BUILD/sqlite3.c"
  cp "$CACHE/sqlite3.h" "$BUILD/sqlite3.h"
fi

# 2. Build the FIXED variant: insert the missing corruption guard into
#    fts5PoslistFilterCallback() (verbatim from upstream commit fce5d43893;
#    the amalgamation names the Fts5Index* parameter `pUnused`).
python3 - "$BUILD/sqlite3.c" "$BUILD/sqlite3_fixed.c" <<'PY'
import sys
vuln, fixed = sys.argv[1], sys.argv[2]
s = open(vuln, encoding='utf-8', errors='surrogateescape').read()
old = ("      while( i<nChunk && pChunk[i]!=0x01 ){\n"
       "        fts5IndexSkipVarint(pChunk, i);\n"
       "      }\n"
       "      if( pCtx->eState ){")
new = ("      while( i<nChunk && pChunk[i]!=0x01 ){\n"
       "        fts5IndexSkipVarint(pChunk, i);\n"
       "      }\n"
       "      if( i>nChunk ){\n"
       "        FTS5_CORRUPT_IDX(pUnused);\n"
       "        break;\n"
       "      }\n"
       "      if( pCtx->eState ){")
if s.count(old) != 1:
    print(f"ERROR: expected 1 occurrence of the vulnerable pattern, found {s.count(old)}", file=sys.stderr)
    sys.exit(2)
s = s.replace(old, new)
open(fixed, 'w', encoding='utf-8', errors='surrogateescape').write(s)
print("patched fixed variant OK")
PY

cp "$BUILD/sqlite3.c" "$BUILD/sqlite3_vuln.c"

# 3. Compile both variants + the driver.
CFLAGS="-O1 -DSQLITE_ENABLE_FTS5 -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION"
echo "[*] compiling vulnerable variant..."
timeout 300 "$ZIG" cc $CFLAGS -c "$BUILD/sqlite3_vuln.c" -o "$BUILD/sqlite3_vuln.o" || exit 1
timeout 120 "$ZIG" cc -O1 -I "$BUILD" "$HERE/poc.c" "$BUILD/sqlite3_vuln.o" -o "$BUILD/fts_vuln" -lpthread -ldl -lm || exit 1

echo "[*] compiling fixed variant..."
timeout 300 "$ZIG" cc $CFLAGS -c "$BUILD/sqlite3_fixed.c" -o "$BUILD/sqlite3_fixed.o" || exit 1
timeout 120 "$ZIG" cc -O1 -I "$BUILD" "$HERE/poc.c" "$BUILD/sqlite3_fixed.o" -o "$BUILD/fts_fixed" -lpthread -ldl -lm || exit 1

# 4. Run. MALLOC_CHECK_=3 makes glibc abort on heap corruption with a clear
#    "malloc(): memory corruption detected" message.
export MALLOC_CHECK_=3

echo
echo "=============================================================="
echo " VULNERABLE build (SQLite 3.54.1, no fix)"
echo "=============================================================="
"$BUILD/fts_vuln"; VULN_RC=$?
echo "  (vulnerable build rc=$VULN_RC)"

echo
echo "=============================================================="
echo " FIXED build (SQLite 3.54.1 + fce5d43893 guard)"
echo "=============================================================="
"$BUILD/fts_fixed"; FIXED_RC=$?
echo "  (fixed build rc=$FIXED_RC)"

echo
echo "=============================================================="
echo " SUMMARY"
echo "=============================================================="
# SIGABRT = 134; SIGSEGV = 139. Either indicates the vulnerable build
# corrupted memory (glibc detects it) vs the fixed build's clean detection.
if [ "$VULN_RC" = "134" ] || [ "$VULN_RC" = "139" ] || [ "$VULN_RC" = "6" ]; then
  echo "PASS: vulnerable build aborted (rc=$VULN_RC) => heap corruption from the out-of-bounds write"
else
  echo "NOTE: vulnerable build rc=$VULN_RC (see output above)"
fi
if [ "$FIXED_RC" = "1" ]; then
  echo "PASS: fixed build detected corruption cleanly (QUERY_RC=11, no crash)"
elif [ "$FIXED_RC" = "134" ] || [ "$FIXED_RC" = "139" ]; then
  echo "UNEXPECTED: fixed build also aborted (rc=$FIXED_RC)"
else
  echo "NOTE: fixed build rc=$FIXED_RC (see output above)"
fi
echo "DONE"
