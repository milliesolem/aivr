# SslGhost — OpenSSL `SSL_CTX` use-after-free after a servername-callback context switch

| Product + version | CVSS (3.1) | CWE |
|---|---|---|
| OpenSSL 3.5.9 (and earlier 3.x; fix merged 2026-12-02, **unreleased**) | **5.6 MEDIUM** `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L` | CWE-416 (Use After Free) |

**Fix commit:** [8e317e44e103e2d3e2e0bf6e594199189fe0b26b](https://github.com/openssl/openssl/commit/8e317e44e103e2d3e2e0bf6e594199189fe0b26b) (PR #33716, merged 2026-12-02, *not* in any release — a live 0-day).

## Vulnerable code (`ssl/statem/extensions.c`, `final_server_name()`, OpenSSL 3.5.9)

```c
SSL_CTX *sctx = SSL_CONNECTION_GET_CTX(s);        // line 943: saved BEFORE the callback

if (sctx->ext.servername_cb != NULL)
    ret = sctx->ext.servername_cb(ussl, &altmp,   // line 952: may SSL_set_SSL_CTX() -> frees sctx
        sctx->ext.servername_arg);
...
if (SSL_IS_FIRST_HANDSHAKE(s) && sctx != s->session_ctx && ...) {
    ssl_tsan_counter(sctx, &sctx->stats.sess_accept);   // line 985: UAF on dangling sctx
    ssl_tsan_decr(s->session_ctx, &s->session_ctx->stats.sess_accept);
}
```

## Root cause

`final_server_name()` caches the current `SSL_CTX` in `sctx` **before** invoking the
application's SNI callback. That callback may call `SSL_set_SSL_CTX(ssl, new_ctx)`, which
drops the connection's reference to the old context. If the connection held the **last**
reference (the application dropped its own after pointing the connection at the context),
the old `SSL_CTX` is freed mid-handshake, and line 985 writes through the dangling `sctx`.

The fix re-fetches the context after the callbacks (`sctx = SSL_CONNECTION_GET_CTX(s);`) and
holds a reference while the ClientHello is processed.

## Exploit chain / demonstration

1. Create a session context, an "old" context (with a servername callback that switches
   to a target context), and a target context.
2. Point the server connection at the old context, then drop the application's reference —
   the connection is now the sole owner.
3. Run a real TLS handshake. The SNI callback calls `SSL_set_SSL_CTX(ssl, new_ctx)`, freeing
   the old context **mid-handshake** (proven by an `ex_data` free callback that fires).
4. `final_server_name()` then dereferences/writes the freed context (line 985).

The PoC drives the real system `libssl.so.3` (3.5.9) and reports:
`handshake completed: yes … old context freed DURING handshake: YES … UAF CONFIRMED`.

## Exploitability assessment

- **Preconditions:** the application must install a servername (or PSK/session-ticket)
  callback that calls `SSL_set_SSL_CTX()` to switch contexts — a legitimate SNI virtual-hosting
  pattern — and the connection must hold the last reference to the old context.
- **Impact:** a write to freed heap memory (the `sess_accept` counter), i.e. heap corruption /
  potential memory-safety escalation. Honest framing: no reliable remote code execution is
  demonstrated; the finding is a verified use-after-free in core TLS infrastructure.

### Three ways this might not be exploitable (checked)

1. *"The old context is never actually freed."* — In the default case the connection and the
   application both hold references, so `SSL_set_SSL_CTX` only decrements. The UAF requires the
   application to drop its reference first (the `test_ctx_switch_frees_old_ctx` scenario in the
   upstream regression tests). The PoC demonstrates exactly that scenario and proves the free
   via the `ex_data` free callback.
2. *"The stale pointer is only compared, not dereferenced."* — Line 985 (`ssl_tsan_counter`)
   dereferences and **writes** `sctx->stats.sess_accept` after the free (verified in the 3.5.9
   source).
3. *"Requires a non-default callback."* — True (hence `AC:H`); SNI context switching is a
   well-documented, widely used OpenSSL feature, so the preconditions are realistic, but the
   severity is honestly MEDIUM, not CRITICAL.

## Run

```bash
bash run.sh     # zig cc + system OpenSSL 3.5.9; prints "UAF CONFIRMED" and exits 0
```
