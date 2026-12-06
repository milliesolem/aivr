# GrpcTlsGhost — gRPC `SSL_CTX` ex_data use-after-free (CWE-416)

A use-after-free in gRPC's TLS transport security (`ssl_transport_security.cc`).
When a client is configured with a session cache and/or a TLS key logger, gRPC
stashes a **raw** pointer to its `tsi_ssl_client_handshaker_factory` in `SSL_CTX`
ex_data with **no reference and no free callback**. The factory is freed when
certificates rotate, but the `SSL_CTX` — kept alive by the live connection's frame
protector — survives. The next TLS 1.3 `NewSessionTicket` on that connection runs a
callback that dereferences the freed factory.

| | |
|---|---|
| **Product / version** | gRPC (grpc/grpc) — every release through **v1.86.0** (tagged 2026-11-30) |
| **CVSS** | **5.9 MEDIUM** — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| **CWE** | CWE-416 (Use After Free) |

- **Vulnerable file:** `src/core/tsi/ssl_transport_security.cc`
- **Fix commit:** [`5bf167f6ea`](https://github.com/grpc/grpc/commit/5bf167f6ea199b329435c0d8d8ddbc289049ed94) — *"[security] Lifetime adjustments with SSL_CTX and factories"* (PR #44071, merged 2026-12-03).
- **Status:** the fix is **unreleased** — it is not an ancestor of `v1.86.0` (the newest tag), so the bug is live in the latest release. No CVE has been assigned.

## Root cause

`tsi_create_ssl_client_handshaker_factory_with_options()` stores the raw factory
pointer in `SSL_CTX` ex_data whenever a session cache or key logger is configured
(`src/core/tsi/ssl_transport_security.cc` @ v1.86.0):

```c
static int g_ssl_ctx_ex_factory_index = -1;                      // line 577
...
if (options->session_cache != nullptr || options->key_logger != nullptr) {
  // Need to set factory at g_ssl_ctx_ex_factory_index
  SSL_CTX_set_ex_data(ssl_context, g_ssl_ctx_ex_factory_index, impl);  // 3472
}
```

The `NewSessionTicket` callback — registered with `SSL_CTX_sess_set_new_cb` — runs
when a TLS 1.3 *client* receives a `NewSessionTicket`, which the server may send at
**any time after the handshake**. It reads the raw pointer back out of ex_data and
dereferences it:

```c
static int server_handshaker_factory_new_session_callback(          // 3331
    SSL* ssl, SSL_SESSION* session) {
  SSL_CTX* ssl_context = SSL_get_SSL_CTX(ssl);
  if (ssl_context == nullptr) return 0;
  void* arg = SSL_CTX_get_ex_data(ssl_context, g_ssl_ctx_ex_factory_index); // 3337
  tsi_ssl_client_handshaker_factory* factory =
      static_cast<tsi_ssl_client_handshaker_factory*>(arg);
  const char* server_name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  if (server_name == nullptr) return 0;
  factory->session_cache->Put(server_name, tsi::SslSessionPtr(session)); // 3344 (UAF)
  return 1;
}
```

When certificates rotate (`TlsChannelSecurityConnector` / `TlsServerSecurityConnector`),
the old factory is `unref`'d and destroyed while existing connections — and therefore
their `SSL_CTX` — remain alive. The ex_data slot still holds the freed pointer, and the
`factory->session_cache->Put(...)` dereference is a use-after-free.

The fix moves `session_cache` / `key_logger` / `crl_provider` / `spiffe_bundle_map`
into a dedicated `SslCtxExData` struct whose lifetime is bound to the `SSL_CTX` (a single
ex_data index with a proper free callback), so callback state never outlives the context.

## PoC

gRPC's full C++ core cannot be built in this environment (no Bazel/CMake toolchain,
huge dependency graph), so `poc.c` is a **faithful model**: it reproduces the exact
lifetime graph with the same OpenSSL APIs gRPC itself uses — `SSL_CTX_sess_set_new_cb`,
`SSL_CTX_set_ex_data` / `SSL_CTX_get_ex_data`, and a `NewSessionTicket` callback that
dereferences the ex_data pointer. It compiles against the system OpenSSL (`zig cc`).

The program forks a TLS 1.3 server/client over a `socketpair`:

1. **Client** creates an `SSL_CTX` with a session cache + new-session callback, stores a
   raw `factory` pointer in ex_data, and connects (SNI `example.com`).
2. The handshake-flight `NewSessionTicket` fires the callback **with the factory alive**
   (`session_cache` → real cache object, `magic = 0xcafebabe`).
3. **Rotation:** the client `free()`s the factory. `SSL_CTX` ex_data is now dangling.
4. The server sends a **second** (post-handshake) `NewSessionTicket`.
5. The client's next `SSL_read` processes it; the callback dereferences the freed
   factory (`free()` overwrote the freed chunk's first word, so `session_cache` is no
   longer the cache object) → **SIGSEGV**.

The parent detects the child's `SIGSEGV` and emits `GRPCTLSGHOST-UAF-CONFIRMED`.

### Run

```bash
bash run.sh
```

Expected output ends with:

```
[cb] factory=0x… session_cache=0x… magic=0xcafebabe        # first ticket: factory alive
[client] first ticket processed (factory alive)
[client] rotation: factory freed, SSL_CTX ex_data now dangling
[client] dangling factory->session_cache now 0x… (was 0x…)  # freed chunk reclaimed
[cb] factory=0x… session_cache=0x… magic=0x0               # second ticket: dangling
child killed by SIGSEGV (signal 11): the NewSessionTicket callback
dereferenced a freed factory pointer -> use-after-free.
GRPCTLSGHOST-UAF-CONFIRMED
```

## Exploitability assessment (honest)

- **This is a real UAF**, fixed by gRPC maintainers as a `[security]` change. The trigger
  is deterministic — a remote peer sends a legitimate TLS 1.3 post-handshake message —
  but it requires a deployment that (a) enables a session cache/key logger and
  (b) performs certificate rotation on live connections, hence `AC:H`.
- The immediate observable effect is a **crash** (`A:H`). With heap grooming to reclaim
  the freed factory chunk and forge a `session_cache` with a controlled vtable,
  `factory->session_cache->Put(...)` becomes an indirect call through an
  attacker-influenced pointer, which is the classic path to code execution — but that
  is not demonstrated here (no ASan/heap-grooming in this environment).
