#!/usr/bin/env bash
# SqlAutoGhost — SQLite corrupt-schema sqlite_autoindex_* name collision
# (use-after-free / out-of-bounds read in the schema parser).
#
# Compiles the real SQLite 3.54.1 amalgamation twice:
#   vulnerable: 3.54.1 as released (before Fossil trunk fix 79278f57 / GitHub e628951)
#   fixed:      same source with the upstream guard moved so it also covers
#               auto-generated sqlite_autoindex_* names.
set -u
cd "$(dirname "$0")"

ZIG=${ZIG:-/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig}
CACHE=${CACHE:-/tmp/opencode/sqlite-amalg/sqlite-amalgamation-3540100}
BUILD="$PWD/build"
mkdir -p "$BUILD"

# 1. Obtain the 3.54.1 amalgamation (cached; network only on a cold cache).
if [ ! -f "$CACHE/sqlite3.c" ]; then
  mkdir -p "$(dirname "$CACHE")"
  echo "[*] downloading SQLite 3.54.1 amalgamation..."
  timeout 120 curl -sL "https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip" -o "$BUILD/am.zip" || exit 2
  (cd "$BUILD" && unzip -o am.zip >/dev/null 2>&1) || exit 2
  CACHE="$BUILD/sqlite-amalgamation-3540100"
fi
cp "$CACHE/sqlite3.c" "$BUILD/sqlite3_vuln.c"
cp "$CACHE/sqlite3.h" "$BUILD/sqlite3.h"

# 2. Build the FIXED variant by applying the upstream change to src/build.c
#    (verbatim from Fossil check-in 79278f57 / GitHub e628951).
python3 - "$BUILD/sqlite3_vuln.c" "$BUILD/sqlite3_fixed.c" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding='utf-8', errors='surrogateescape').read()

old = """      if( sqlite3FindIndex(db, zName, pDb->zDbSName)!=0 ){
        if( !ifNotExist ){
          sqlite3ErrorMsg(pParse, "index %s already exists", zName);
        }else if( db->init.busy ){
          sqlite3ErrorMsg(pParse,"");  /* corruptSchema() will do the error */
        }else{
          sqlite3CodeVerifySchema(pParse, iDb);
          sqlite3ForceNotReadOnly(pParse);
        }
        goto exit_create_index;
      }
"""
new = ""
if s.count(old) != 1:
    print("ERROR: vulnerable block not found exactly once", file=sys.stderr)
    sys.exit(2)
s = s.replace(old, new)

anchor = """    if( IN_SPECIAL_PARSE ) zName[7]++;
  }

  /* Check for authorization to create an index.
  */"""
guard = """    if( IN_SPECIAL_PARSE ) zName[7]++;
  }

  /* Check that no index of this name exists already. */
  if( !IN_RENAME_OBJECT && sqlite3FindIndex(db, zName, pDb->zDbSName)!=0 ){
    if( !ifNotExist ){
      sqlite3ErrorMsg(pParse, "index %s already exists", zName);
    }else if( db->init.busy ){
      sqlite3ErrorMsg(pParse,"");  /* corruptSchema() will do the error */
    }else{
      sqlite3CodeVerifySchema(pParse, iDb);
      sqlite3ForceNotReadOnly(pParse);
    }
    goto exit_create_index;
  }

  /* Check for authorization to create an index.
  */"""
if s.count(anchor) != 1:
    print("ERROR: insertion anchor not found exactly once", file=sys.stderr)
    sys.exit(2)
s = s.replace(anchor, guard)
open(dst, 'w', encoding='utf-8', errors='surrogateescape').write(s)
print("[*] fixed variant patched (e628951 guard)")
PY
[ $? -eq 0 ] || exit 2

# 3. Compile both variants plus the guard-page driver.
CFLAGS="-O1 -g -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0"
echo "[*] compiling vulnerable SQLite 3.54.1..."
timeout 300 "$ZIG" cc $CFLAGS -I "$BUILD" -c "$BUILD/sqlite3_vuln.c" -o "$BUILD/sqlite3_vuln.o" || exit 2
timeout 120 "$ZIG" cc -O1 -g -I "$BUILD" poc.c "$BUILD/sqlite3_vuln.o" \
  -o "$BUILD/poc_vuln" -lpthread -ldl -lm || exit 2
echo "[*] compiling fixed SQLite..."
timeout 300 "$ZIG" cc $CFLAGS -I "$BUILD" -c "$BUILD/sqlite3_fixed.c" -o "$BUILD/sqlite3_fixed.o" || exit 2
timeout 120 "$ZIG" cc -O1 -g -I "$BUILD" poc.c "$BUILD/sqlite3_fixed.o" \
  -o "$BUILD/poc_fixed" -lpthread -ldl -lm || exit 2

# 4. Run. The vulnerable process should fault on the freed Index; the fixed
#    process must reject the schema cleanly.
echo
echo "=============================================================="
echo " VULNERABLE — SQLite 3.54.1 (pre-e628951)"
echo "=============================================================="
timeout 120 "$BUILD/poc_vuln"
vuln_rc=$?
echo "  (vulnerable exit status: $vuln_rc)"
echo
echo "=============================================================="
echo " FIXED — same source + e628951 name-collision guard"
echo "=============================================================="
fixed_out=$(timeout 120 "$BUILD/poc_fixed" 2>&1)
fixed_rc=$?
echo "$fixed_out"
echo "  (fixed exit status: $fixed_rc)"
echo

if [ "$vuln_rc" -eq 139 ] || [ "$vuln_rc" -eq 134 ] || [ "$vuln_rc" -eq 6 ]; then
  echo "UAF-READ-CONFIRMED: vulnerable SQLite walked a freed Index after the"
  echo "  sqlite_autoindex_* name collision (SIGSEGV via guard-page allocator)."
  vuln_ok=1
else
  echo "VULN-FAILED: vulnerable build did not fault (rc=$vuln_rc)."
  vuln_ok=0
fi
if [ "$fixed_rc" -eq 0 ] && printf '%s' "$fixed_out" | grep -q 'malformed database schema'; then
  echo "FIXED: corrupt schema rejected before the colliding Index is linked"
  fixed_ok=1
else
  echo "FIXED-FAILED: fixed build did not reject the schema (rc=$fixed_rc)."
  fixed_ok=0
fi
if [ "$vuln_ok" -eq 1 ] && [ "$fixed_ok" -eq 1 ]; then
  exit 0
fi
exit 1
