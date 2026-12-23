#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

ZIG="/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig"
[ -x "$ZIG" ] || { echo "zig not at $ZIG" >&2; exit 2; }

mkdir -p build

# vendor/sqlite3-vuln.c  = unmodified SQLite 3.55.0 amalgamation (latest release)
# vendor/sqlite3-fixed.c = same amalgamation + the upstream 1f7aae0fce73 fix
#                          (src/select.c joinColumnExpr + zAuthContext hunks)
if [ ! -x build/poc_vuln ]; then
    echo "[*] Compiling driver against sqlite3-vuln.c (3.55.0, vulnerable)"
    "$ZIG" cc -std=gnu11 -O1 -w -Ivendor build/exploit.c vendor/sqlite3-vuln.c \
        -o build/poc_vuln
fi
if [ ! -x build/poc_fixed ]; then
    echo "[*] Compiling driver against sqlite3-fixed.c (3.55.0 + 1f7aae0fce73)"
    "$ZIG" cc -std=gnu11 -O1 -w -Ivendor build/exploit.c vendor/sqlite3-fixed.c \
        -o build/poc_fixed
fi

echo
echo "=== vulnerable — SQLite 3.55.0 (latest release) ==="
set +e
vuln_out=$(./build/poc_vuln 2>&1)
vuln_rc=$?
echo "$vuln_out"

echo
echo "=== fixed — SQLite 3.55.0 + 1f7aae0fce73 ==="
fixed_out=$(./build/poc_fixed 2>&1)
fixed_rc=$?
echo "$fixed_out"
set -e

echo
echo "=== RESULT ==="
if [ $vuln_rc -eq 0 ] \
   && echo "$vuln_out" | grep -q "SQL-ORACLE-JOIN-AUTHZ-LEAK-CONFIRMED" \
   && [ $fixed_rc -ne 0 ] \
   && echo "$fixed_out" | grep -q "SQL-ORACLE-JOIN-AUTHZ-LEAK-BLOCKED"; then
    echo "[+] 3.55.0 recovered users.pin through USING-join guesses despite DENY policy"
    echo "[+] fixed build rejected the same join with 'access to users.pin is prohibited'"
    echo "SQL-ORACLE-JOIN-AUTHZ-LEAK-CONFIRMED"
    exit 0
fi

echo "[!] Unexpected differential (vuln rc=$vuln_rc, fixed rc=$fixed_rc)"
exit 1
