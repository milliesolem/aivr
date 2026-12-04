#!/usr/bin/env bash
# ArrowOverrun — CWE-125 OOB read in Apache Arrow string-split kernels.
# Runs the faithful port PoC and enforces the exploit marker.
set -e
cd "$(dirname "$0")"
python3 poc.py
