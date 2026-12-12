# ApacheGhost — mod_session expired-session pool use-after-free (Apache httpd) {#apacheghost}

**Target:** `apache/httpd` — `modules/session/mod_session.c`
**Class:** CWE-416 use-after-free (worker crash / remote DoS)
**CVSS 3.1:** 5.9 MEDIUM `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H` (AC:H because the vulnerable configuration is non-default)
**Vulnerable revision:** trunk `b08afae60949d4e55eeee6bb390d0e24b84d695b` (`175b2a4^`, 2026-12-09)
**Fix:** `175b2a453757bcbd0ef0b064bf4c7f6813bf128f` — “mod_session: Keep an emptied session in its own pool” (BZ 56052), shipped in the 2.4.72 tarball.

## What happens

`mod_session_cookie` allocates the `session_rec` from the **main request's** pool and
caches the pointer in `m->notes` so later loads (including subrequests) reuse it
(`mod_session_cookie.c:161-168`). In the vulnerable revision, when that session is
*expired* (or fails to decode), `ap_session_load()` empties it **in place** and moves
it to the **current** request's pool:

```c
/* mod_session.c:147 (vulnerable, b08afae6) */
if (zz && zz->expiry && zz->expiry < now) {
    ap_log_rerror(APLOG_MARK, APLOG_TRACE2, 0, r, "session is expired");
    memset(zz, 0, sizeof(session_rec));
    zz->pool = r->pool;                       /* <-- current request, not provider */
    zz->entries = apr_table_make(zz->pool, 10);
}
```

When `r` is a **subrequest**, `r->pool` is destroyed as soon as the subrequest
finishes, but the session struct itself lives on in the main request's notes. The
next load in the same main request returns that cached pointer and walks the freed
`apr_table_t` → use-after-free → SIGSEGV in the worker.

The fix keeps the pool the provider handed out:

```c
static void session_clear(session_rec * z)
{
    apr_pool_t *pool = z->pool;
    memset(z, 0, sizeof(session_rec));
    z->pool = pool;                            /* provider pool survives the subrequest */
    z->entries = apr_table_make(pool, 10);
}
```

This is exactly the upstream regression test
`test/modules/session/test_006_expired_session_subreq.py` (added with the fix):
`mod_autoindex` issues one subrequest per directory entry and `Session On` is set
only for the `*.txt` entries, so the session is first met in a subrequest.

## Affected versions — honest scope

The in-place clear came from SVN r1874673 on the development line and stayed on
trunk (2.5.x-dev). The 2.4.71 release and earlier use `zz = NULL` (they simply drop
the expired session) and are **not** vulnerable; the 2.4.72 tarball was cut with the
175b2a4 fix. Net: this is a **trunk/2.5.x-dev bug only** — no 2.4.x release ships
the vulnerable logic. It is a genuine use-after-free and an unauthenticated remote
crash for anyone running a trunk build, but the affected population is development
snapshots, not releases; the CVSS score is set to MEDIUM/AC:H to reflect that and
the non-default `Session On` configuration requirement.

## Reproduce

`run.sh` compiles the two `mod_session` revisions and `mod_autoindex` from the
verbatim upstream sources in this directory and runs them against a real `httpd`
2.4.71 worker. `mod_session_vuln.c` is `git show b08afae6:modules/session/mod_session.c`
(verified: the only local change is the provenance comment), and `mod_session_fixed.c`
is the same file at `175b2a4`; `mod_autoindex.c` is the stock 2.4.71 tree
(md5 `e8d705137f3e62d1e31d9e79ec6fe9c8`).

Prerequisites (already present on the AIVR host):

* an Apache httpd 2.4.x build tree at
  `/home/millie/.cache/apache-build/httpd-2.4.71` (binary `httpd`) with APR at
  `/home/millie/.cache/apache-build/prefix`, and the standard module set in
  `.../prefix/httpd/modules`;
* `zig` at `/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig` (fallback: `cc`).

Override with `HTTPD_TREE`, `HTTPD_PREFIX`, `HTTPD_MODULES`, `HTTPD_BIN`, `ZIG`.
To rebuild the server from scratch: configure httpd 2.4.71 with `--enable-so`
and install as above.

```console
$ bash run.sh
== [1/2] building modules ==
== [2/2] running differential ==
-- positive: vulnerable module, expired cookie, 20 entries
[VULN] entries=20 response='EXC:Remote end closed connection without response' ... httpd_rc=-11
SESSION-UAF-CRASH: ...
-- control A: vulnerable module, non-expired cookie
[VULN-VALID-COOKIE] entries=20 response=200 ... -> no crash (control passes)
-- control B: vulnerable module, expired cookie, only 1 entry
[VULN-ONE-ENTRY] entries=1 response=200 ... -> no crash (control passes)
-- control C: fixed module, expired cookie, 20 entries
[FIXED] entries=20 response=200 ... -> no crash (control passes)
RESULT: the crash needs (a) the vulnerable clear, (b) an expired cookie,
        and (c) a second entry subrequest; the fixed module is clean
```

`httpd` is started with `-X` (single-process) so the SIGSEGV is captured
deterministically. Under the default event MPM the same access kills one child
process, which the parent respawns — still a remote availability hit, just harder
to observe from the client.

The request is a single `GET /listing/` with `Cookie: session=key1=foo&expiry=1`
(expiry is in microseconds since the epoch, so `1` is long past). The directory
holds 20 `*.txt` entries whose names grow in length, preventing the allocator from
reusing identical pool layout between subrequests.

## Threat model

* Network attacker, no authentication: the cookie is fully attacker-controlled.
* Requires the documented `mod_session` + `SessionCookieName` configuration on a
  file class that `mod_autoindex` resolves through subrequests (common for
  `Session On` scoped by `<Files>`/`<Location>`), plus a directory listing with at
  least two entries.
* Effect: deterministic worker-process SIGSEGV (remote DoS). The freed
  `apr_table_t` is subsequently read through `session_identity_decode` /
  `ap_session_save`; no write primitive is demonstrated here, so this PoC claims
  availability impact only.

## Files

* `mod_session_vuln.c` — verbatim upstream `modules/session/mod_session.c` @ b08afae6.
* `mod_session_fixed.c` — verbatim upstream `modules/session/mod_session.c` @ 175b2a4.
* `mod_autoindex.c` — stock httpd 2.4.71 generator that produces the per-entry subrequests.
* `driver.py` — starts the real worker, sends the expired-cookie request, checks
  for SIGSEGV vs HTTP 200.
* `run.sh` — builds the three modules and runs the differential.
