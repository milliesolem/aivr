#!/usr/bin/env bash
# FtsMergeOverrun -- SQLite 3.55.0 FTS5 prefix-merge heap buffer overflow.
# Builds the REAL SQLite 3.55.0 amalgamation twice:
#   vulnerable = stock 3.55.0 (amalgamation from sqlite.org)
#   fixed      = 3.55.0 + upstream commit 2e21a28e8d (2026-12-16, UNRELEASED)
# and drives SQLite's own ftfs5secure.test test 12 through the C API.
set -u

ZIG=/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig
HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="$HERE/build"
CACHE="$BUILD/sqlite-amalgamation-3550000"
mkdir -p "$BUILD"

# 1. Extract the vendored SQLite 3.55.0 (latest release, 2026-12-07) amalgamation.
if [ ! -f "$CACHE/sqlite3.c" ]; then
  echo "[*] extracting vendored SQLite 3.55.0 amalgamation..."
  tar xJf "$HERE/vendor/sqlite-amalgamation-3550000.tar.xz" -C "$BUILD" || exit 1
  [ -f "$CACHE/sqlite3.c" ] || { echo "missing sqlite3.c after extract" >&2; exit 1; }
fi
cp "$CACHE/sqlite3.c" "$BUILD/sqlite3_vuln.c"
cp "$CACHE/sqlite3.h" "$BUILD/sqlite3.h"

# 2. Build the FIXED variant by applying the exact hunks of upstream commit
#    2e21a28e8d ("Fix a buffer overflow in fts5 when merging prefix indexes"):
#      - ext/fts5/fts5_buffer.c: reject a column marker whose varints ran past n
#      - ext/fts5/fts5_index.c: clear p->bDelete after sqlite3Fts5HashScanNext()
python3 - "$BUILD/sqlite3_vuln.c" "$BUILD/sqlite3_fixed.c" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding='utf-8', errors='surrogateescape').read()
old = ("      if( iVal<2 ){\n"
       "        /* This is a corrupt record. So stop parsing it here. */\n"
       "        *piOff = -1;\n"
       "        return 1;\n"
       "      }")
new = ("      if( iVal<2 || i>n ){\n"
       "        /* This is a corrupt record. The \"iVal<2\" case is a malformed\n"
       "        ** position. The \"i>n\" case is a column marker that is the last\n"
       "        ** thing in the position list, so that the two varints above were\n"
       "        ** read from the bytes that follow it (the next entry's rowid delta\n"
       "        ** and size, or buffer padding) instead of from this position list.\n"
       "        ** Either way, stop parsing the record here. */\n"
       "        *piOff = -1;\n"
       "        return 1;\n"
       "      }")
assert s.count(old) == 1, ("iVal guard occurrences", s.count(old))
s = s.replace(old, new)
old2 = ("      sqlite3Fts5HashScanNext(p->pHash);\n"
        "      sqlite3Fts5HashScanEntry(p->pHash, &zTerm, &nTerm, &pList, &nList);\n"
        "      if( pList==0 ) goto next_none_eof;")
new2 = ("      sqlite3Fts5HashScanNext(p->pHash);\n"
        "      /* Advancing the scan finalizes the size field of the position list\n"
        "      ** just stepped over (see sqlite3Fts5HashScanEntry()), so it can no\n"
        "      ** longer be appended to. Clear the bDelete flag here for the same\n"
        "      ** reason it is cleared in fts5SegIterHashInit(): to prevent a\n"
        "      ** subsequent write from appending to a finalized posting. */\n"
        "      p->bDelete = 0;\n"
        "      sqlite3Fts5HashScanEntry(p->pHash, &zTerm, &nTerm, &pList, &nList);\n"
        "      if( pList==0 ) goto next_none_eof;")
assert s.count(old2) == 1, ("bDelete occ1", s.count(old2))
s = s.replace(old2, new2)
old3 = ("      sqlite3Fts5HashScanNext(p->pHash);\n"
        "      sqlite3Fts5HashScanEntry(p->pHash, &zTerm, &nTerm, &pList, &nList);\n"
        "    }\n"
        "    if( pList==0 ){")
new3 = ("      sqlite3Fts5HashScanNext(p->pHash);\n"
        "      /* See the comment on the same assignment in fts5SegIterNext_None(). */\n"
        "      p->bDelete = 0;\n"
        "      sqlite3Fts5HashScanEntry(p->pHash, &zTerm, &nTerm, &pList, &nList);\n"
        "    }\n"
        "    if( pList==0 ){")
assert s.count(old3) == 1, ("bDelete occ2", s.count(old3))
s = s.replace(old3, new3)
open(dst, 'w', encoding='utf-8', errors='surrogateescape').write(s)
print("[*] patched fixed amalgamation with commit 2e21a28e8d")
PY
[ $? -eq 0 ] || exit 1

CFLAGS="-O1 -DSQLITE_ENABLE_FTS5 -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION"
echo "[*] compiling vulnerable SQLite 3.55.0..."
timeout 300 "$ZIG" cc $CFLAGS -c "$BUILD/sqlite3_vuln.c" -o "$BUILD/sqlite3_vuln.o" || exit 1
timeout 120 "$ZIG" cc -O1 -I "$BUILD" "$HERE/poc.c" "$BUILD/sqlite3_vuln.o" -o "$BUILD/fts_vuln" -lpthread -ldl -lm || exit 1
echo "[*] compiling fixed SQLite 3.55.0 + 2e21a28e8d..."
timeout 300 "$ZIG" cc $CFLAGS -c "$BUILD/sqlite3_fixed.c" -o "$BUILD/sqlite3_fixed.o" || exit 1
timeout 120 "$ZIG" cc -O1 -I "$BUILD" "$HERE/poc.c" "$BUILD/sqlite3_fixed.o" -o "$BUILD/fts_fixed" -lpthread -ldl -lm || exit 1

export MALLOC_CHECK_=3

echo
echo "=============================================================="
echo " VULNERABLE: SQLite 3.55.0 release (no fix)"
echo "=============================================================="
timeout 60 "$BUILD/fts_vuln" > "$BUILD/vuln.out" 2> "$BUILD/vuln.err"
VULN_RC=$?
echo "  vulnerable rc=$VULN_RC"
tail -8 "$BUILD/vuln.out"
tail -8 "$BUILD/vuln.err"

echo
echo "=============================================================="
echo " FIXED: SQLite 3.55.0 + upstream commit 2e21a28e8d"
echo "=============================================================="
timeout 60 "$BUILD/fts_fixed" > "$BUILD/fixed.out" 2> "$BUILD/fixed.err"
FIXED_RC=$?
echo "  fixed rc=$FIXED_RC"
tail -8 "$BUILD/fixed.out"
tail -8 "$BUILD/fixed.err"

echo
echo "=============================================================="
echo " SUMMARY"
echo "=============================================================="
CORRUPTED=0
if [ "$VULN_RC" -ne 0 ] && grep -qiE 'corrupted|malloc\(\)|free\(\)|abort|Segmentation' "$BUILD/vuln.err"; then
  CORRUPTED=1
fi
FIXED_OK=0
if [ "$FIXED_RC" -eq 0 ] && grep -q 'RESULT_COUNT=219' "$BUILD/fixed.out"; then
  FIXED_OK=1
fi
if [ "$CORRUPTED" -eq 1 ] && [ "$FIXED_OK" -eq 1 ]; then
  echo "FTSMERGE_OVERRUN_MARKER: heap corruption in vulnerable fts5MergePrefixLists (rc=$VULN_RC), clean fixed result count=219"
  echo "PASS"
  exit 0
fi
echo "FAIL: corrupted=$CORRUPTED fixed_ok=$FIXED_OK vuln_rc=$VULN_RC fixed_rc=$FIXED_RC"
exit 1
