#!/usr/bin/env bash
# GrpcTlsGhost — build + run the PoC for the gRPC SSL_CTX ex_data
# use-after-free (fix 5bf167f6ea, PR #44071, unreleased: not in v1.86.0).
#
# Faithful model: gRPC's full C++ core cannot be built here, so we reproduce
# the exact lifetime graph using the real OpenSSL APIs that gRPC itself uses
# (SSL_CTX_sess_set_new_cb + SSL_CTX_set_ex_data + a NewSessionTicket callback
# that dereferences the ex_data pointer).  The freed factory block is reclaimed
# by a subsequent allocation, so the callback dereferences a bogus pointer and
# the child crashes with SIGSEGV — the parent confirms the crash and prints the
# marker.
set -u
cd "$(dirname "$0")"

ZIG="${ZIG:-/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig}"

mkdir -p build

echo "== [1/3] generate throwaway self-signed cert =="
openssl req -x509 -newkey rsa:2048 -keyout build/key.pem -out build/cert.pem \
  -days 1 -nodes -subj "/CN=localhost" 2>/dev/null || { echo "cert gen FAILED"; exit 1; }

echo "== [2/3] build (zig cc against system libssl/libcrypto) =="
"$ZIG" cc -O1 poc.c -o build/poc -lssl -lcrypto || { echo "BUILD FAILED"; exit 1; }

echo "== [3/3] run =="
echo
./build/poc build/cert.pem build/key.pem
rc=$?
echo
echo "poc exit=$rc"
exit $rc
