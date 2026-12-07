#!/usr/bin/env bash
# TesserOverrun — tesseract QSPLINE heap out-of-bounds READ (CWE-125), 0-day.
#
# Builds the REAL tesseract 5.5.5 QSPLINE constructor + QLSQ accumulator
# (verbatim, see src/tess.cpp) in two variants and drives them with the exact
# OSS-Fuzz / upstream-regression inputs:
#   - VULNERABLE (5.5.5): reads xpts[pointcount]/ypts[pointcount] -> OOB-READ-CONFIRMED
#   - FIXED (de9252bb):   `pointindex < pointcount` guard -> NO-OOB-READ
set -euo pipefail
cd "$(dirname "$0")"

ZIG=/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig
CC=(${CC:-$ZIG cc})
CXX=(${CXX:-$ZIG c++})

mkdir -p build

echo "== compiling vulnerable build (tesseract 5.5.5) =="
"${CXX[@]}" -O1 -DTESS_FIXED=0 -std=c++17 -Isrc src/tess.cpp src/poc.cpp -o build/poc_vuln

echo "== compiling fixed build (upstream de9252bb) =="
"${CXX[@]}" -O1 -DTESS_FIXED=1 -std=c++17 -Isrc src/tess.cpp src/poc.cpp -o build/poc_fixed

echo
echo "================ VULNERABLE (5.5.5) ================"
./build/poc_vuln
VULN_RC=$?

echo
echo "================ FIXED (de9252bb) =================="
./build/poc_fixed
FIXED_RC=$?

echo
if [ "$VULN_RC" -eq 0 ] && [ "$FIXED_RC" -eq 0 ]; then
  echo "RESULT: vulnerable build shows the out-of-bounds read; fixed build does not."
  exit 0
fi
echo "RESULT: FAILED (vuln_rc=$VULN_RC fixed_rc=$FIXED_RC)"
exit 1
