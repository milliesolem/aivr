#!/usr/bin/env bash
# FtsColsetOverrun -- SQLite 3.55.0 FTS5 fts5IndexExtractColset() heap-buffer-overflow.
#
# Builds the REAL SQLite 3.55.0 amalgamation twice with zig cc:
#   vulnerable = stock 3.55.0 (official sqlite.org amalgamation, Dec 2026)
#   fixed      = 3.55.0 + the exact hunk of upstream commit a15b130777
#                (2026-12-18 trunk, UNRELEASED)
# and runs the crafted FTS5 leaf through the SQLite C API with a guard-page
# allocator (public sqlite3_config(SQLITE_CONFIG_MALLOC) API) so the one-byte
# heap-buffer-overflow write deterministically hits a PROT_NONE guard page.
set -u

ZIG="${ZIG:-/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig}"
[ -x "$ZIG" ] || ZIG="$(command -v zig || true)"
if [ -z "$ZIG" ]; then
  echo "run.sh needs zig (set ZIG=...)" >&2
  exit 1
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="$HERE/build"
CACHE="$BUILD/sqlite-amalgamation-3550000"
mkdir -p "$BUILD"

# 1. Extract the vendored official SQLite 3.55.0 amalgamation (latest release).
if [ ! -f "$CACHE/sqlite3.c" ]; then
  echo "[*] extracting vendored SQLite 3.55.0 amalgamation..."
  tar xJf "$HERE/vendor/sqlite-amalgamation-3550000.tar.xz" -C "$BUILD" || exit 1
fi
[ -f "$CACHE/sqlite3.c" ] || { echo "missing sqlite3.c after extract" >&2; exit 1; }
cp "$CACHE/sqlite3.h" "$BUILD/sqlite3.h"

# 2. Build the fixed amalgamation by applying the exact hunk of upstream commit
#    a15b130777d681d6c5c4667282cc16cc1190ae36:
#      ext/fts5/fts5_index.c: in fts5IndexExtractColset(), reject a column
#      number whose varint runs past the end of the position list.
if [ ! -f "$BUILD/sqlite3_fixed.c" ]; then
  cp "$CACHE/sqlite3.c" "$BUILD/sqlite3_vuln.c"
  python3 - "$BUILD/sqlite3_vuln.c" "$BUILD/sqlite3_fixed.c" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding='utf-8', errors='surrogateescape').read()
old = """      if( iCurrent & 0x80 ){
        p--;
        p += fts5GetVarint32(p, iCurrent);
      }
"""
new = """      if( iCurrent & 0x80 ){
        p--;
        p += fts5GetVarint32(p, iCurrent);
      }
      if( p>pEnd ){
        /* The position list ends part way through a column number */
        FTS5_CORRUPT_IDX(pIter->pIndex);
        return;
      }
"""
assert s.count(old) == 1, ("varint block occurrences", s.count(old))
open(dst, 'w', encoding='utf-8', errors='surrogateescape').write(s.replace(old, new))
print("[*] patched fixed amalgamation with commit a15b130777")
PY
  [ $? -eq 0 ] || exit 1
fi

CFLAGS="-O1 -DSQLITE_ENABLE_FTS5 -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION"

if [ ! -x "$BUILD/poc_vuln" ] || [ "$HERE/poc.c" -nt "$BUILD/poc_vuln" ]; then
  echo "[*] compiling vulnerable SQLite 3.55.0..."
  timeout 180 "$ZIG" cc $CFLAGS -c "$BUILD/sqlite3_vuln.c" -o "$BUILD/sqlite3_vuln.o" || exit 1
  timeout 60 "$ZIG" cc -O1 -I "$BUILD" "$HERE/poc.c" "$BUILD/sqlite3_vuln.o" \
    -o "$BUILD/poc_vuln" -lpthread -ldl -lm || exit 1
fi
if [ ! -x "$BUILD/poc_fixed" ] || [ "$HERE/poc.c" -nt "$BUILD/poc_fixed" ]; then
  echo "[*] compiling fixed SQLite 3.55.0 + a15b130777..."
  timeout 180 "$ZIG" cc $CFLAGS -c "$BUILD/sqlite3_fixed.c" -o "$BUILD/sqlite3_fixed.o" || exit 1
  timeout 60 "$ZIG" cc -O1 -I "$BUILD" "$HERE/poc.c" "$BUILD/sqlite3_fixed.o" \
    -o "$BUILD/poc_fixed" -lpthread -ldl -lm || exit 1
fi

echo
echo "=============================================================="
echo " VULNERABLE: SQLite 3.55.0 release (no fix)"
echo "=============================================================="
timeout 30 "$BUILD/poc_vuln" "$BUILD/vuln.db" > "$BUILD/vuln.out" 2> "$BUILD/vuln.err"
VULN_RC=$?
cat "$BUILD/vuln.out"
cat "$BUILD/vuln.err"
echo "  vulnerable rc=$VULN_RC"

echo
echo "=============================================================="
echo " FIXED: SQLite 3.55.0 + upstream commit a15b130777"
echo "=============================================================="
timeout 30 "$BUILD/poc_fixed" "$BUILD/fixed.db" > "$BUILD/fixed.out" 2> "$BUILD/fixed.err"
FIXED_RC=$?
cat "$BUILD/fixed.out"
cat "$BUILD/fixed.err"
echo "  fixed rc=$FIXED_RC"

echo
echo "=============================================================="
echo " SUMMARY"
echo "=============================================================="
VULN_OK=0
if [ "$VULN_RC" -eq 139 ] && ! grep -q 'CORRUPTION-REPORTED-CLEANLY' "$BUILD/vuln.out"; then
  VULN_OK=1
fi
FIXED_OK=0
if [ "$FIXED_RC" -eq 0 ] \
   && grep -q 'CORRUPTION-REPORTED-CLEANLY' "$BUILD/fixed.out" \
   && grep -q 'fts5: corruption in table "ft"' "$BUILD/fixed.out"; then
  FIXED_OK=1
fi
if [ "$VULN_OK" -eq 1 ] && [ "$FIXED_OK" -eq 1 ]; then
  echo "FTSCOLSET-OVERRUN-CONFIRMED: SQLite 3.55.0 fts5IndexExtractColset() wrote past its heap poslist buffer (SIGSEGV at guard page, rc=139); fixed trunk a15b130777 reports corruption cleanly"
  echo "PASS"
  exit 0
fi
echo "FAIL: vuln_ok=$VULN_OK fixed_ok=$FIXED_OK vuln_rc=$VULN_RC fixed_rc=$FIXED_RC"
exit 1
