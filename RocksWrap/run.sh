#!/usr/bin/env bash
# RocksWrap — reproduce the RocksDB wide-column V2 decoder integer-overflow
# -> out-of-bounds read (0-day).  Demonstrates that the vulnerable decoder
# (v11.14.0) SIGSEGVs on a crafted corrupt entity while the fixed decoder
# rejects it cleanly.
set -u

ZIG="${ZIG:-/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig}"
CXX="$ZIG c++"
cd "$(dirname "$0")"

echo "[*] RocksWrap: building the two decoder variants from the same source (poc.cc)"
timeout 120 $CXX -O0 -o poc_vuln poc.cc  || { echo "BUILD FAILED (vuln)"; exit 1; }
timeout 120 $CXX -O0 -DFIXED -o poc_fixed poc.cc || { echo "BUILD FAILED (fixed)"; exit 1; }
echo "[*] build OK"

echo
echo "=== 1) VULNERABLE decoder (RocksDB 11.14.0, size_t sum) ==="
set +e
timeout 20 ./poc_vuln
vuln_rc=$?
set -e
echo "    vulnerable exit code: $vuln_rc"
if [ "$vuln_rc" -eq 139 ]; then
  echo "    => SIGSEGV: out-of-bounds read confirmed (decoder dereferenced a"
  echo "       section pointer ~4 GiB past the 11-byte entity)."
else
  echo "    => UNEXPECTED: vulnerable decoder did not crash (rc=$vuln_rc)."
  exit 1
fi

echo
echo "=== 2) FIXED decoder (commit c81f7fe, uint64_t sum) ==="
set +e
fixed_out=$(timeout 20 ./poc_fixed 2>&1)
fixed_rc=$?
set -e
echo "$fixed_out"
echo "    fixed exit code: $fixed_rc"
if [ "$fixed_rc" -eq 0 ] && echo "$fixed_out" | grep -q "REJECTED the corrupt entity"; then
  echo "    => FIX CONFIRMED: corrupt entity is rejected as Corruption, no OOB read."
else
  echo "    => UNEXPECTED: fixed decoder did not reject cleanly (rc=$fixed_rc)."
  exit 1
fi

echo
echo "RESULT: VULNERABLE crashes (OOB read) / FIXED rejects.  RocksWrap reproduced."
exit 0
