# FtsOverrun — SQLite FTS5 corrupt-poslist heap buffer overrun (0-day, unreleased fix)

| | |
|---|---|
| **Product + version** | SQLite 3.54.1 (2026-10-16, latest release) — `ext/fts5/fts5_index.c` `fts5PoslistFilterCallback()` |
| **CVSS** | 6.6 MEDIUM `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:H` |
| **CWE** | CWE-787 (out-of-bounds write) — plus an out-of-bounds read of the chunk |

**Fix commit:** [`fce5d43893`](https://github.com/sqlite/sqlite/commit/fce5d43893053024c604670a0d84c45a373bff37)
(2026-12-04, "Fix another buffer overrun when processing corrupt records in fts5.") — **UNRELEASED**
(the latest release, 3.54.1, predates the fix by ~7 weeks; no released version contains it).

## Vulnerability

`fts5PoslistFilterCallback()` walks a column-filtered FTS5 position list in chunks. It advances
the chunk index with `fts5IndexSkipVarint()`, which reads **up to 9 bytes and does not bounds-check
against `nChunk`**:

```c
#define fts5IndexSkipVarint(a, iOff) {            \
  int iEnd = iOff+9;                              \
  while( (a[iOff++] & 0x80) && iOff<iEnd );       \
}
```

```c
do {
  while( i<nChunk && pChunk[i]!=0x01 ){
    fts5IndexSkipVarint(pChunk, i);          /* i can overshoot nChunk by up to 8 */
  }
  /* MISSING GUARD (the fix): if( i>nChunk ){ FTS5_CORRUPT_IDX(p); break; } */
  if( pCtx->eState ){
    fts5BufferSafeAppendBlob(pCtx->pBuf, &pChunk[iStart], i-iStart);  /* memcpy OOB read + write */
  }
  ...
}while( i<nChunk );
```

A corrupt poslist made of all-`0x80` bytes (incomplete varints) makes `i` overshoot `nChunk`, so
`fts5BufferSafeAppendBlob()` `memcpy()`s more bytes than the chunk holds — an **out-of-bounds read
of the chunk and an out-of-bounds write past the output buffer**. SQLite's own regression test
(`ext/fts5/test/fts5corruptC.test`, case 15.x) records the ASan signature:

> *"the fts5PoslistFilterCallback() function used to write past the end of the output buffer
> (ASAN heap-buffer-overflow WRITE of size 2052 in memcpy)."*

## Exploit chain

1. Attacker crafts (or corrupts) a SQLite database whose FTS5 index has a poslist of continuation
   bytes, with a size field claiming 4088 bytes spread over three leaf pages.
2. The victim application opens the file and runs a column-filtered FTS5 query
   (`SELECT rowid FROM t WHERE t MATCH 'c0 : a'`).
3. `fts5PoslistFilterCallback()` overshoots the chunk and the `memcpy` overruns the heap buffer,
   corrupting glibc heap metadata (the vulnerable build aborts `double free or corruption (out)`).
4. The fixed build detects the corruption (`if(i>nChunk){FTS5_CORRUPT_IDX;break;}`) and returns
   `fts5: corruption in table "t"` cleanly.

## Exploitability assessment (honest)

- **Preconditions:** the target opens an attacker-supplied / corrupted database file and runs an
  FTS5 `MATCH` query. FTS5 is compiled in by default (`SQLITE_ENABLE_FTS5`) in virtually every
  distribution and in browser/OS SQLite builds — this is the standard full-text-search engine.
- **Impact demonstrated:** heap out-of-bounds **write** (memory corruption) → crash. The PoC proves
  the corruption deterministically (glibc aborts on the corrupted chunk metadata). A reliable RCE
  would additionally require heap grooming and is **not** demonstrated here — hence MEDIUM, not HIGH.
- **Threat model:** this is the "malicious/corrupt database file" boundary SQLite explicitly commits
  to defending (and the reason it fixes these as bugs/CVEs). It is not a remote pre-auth primitive.

## Run

```sh
bash run.sh
```

Expected output:

```
 VULNERABLE build (SQLite 3.54.1, no fix)
 setup: crafted corrupt FTS5 index injected
 double free or corruption (out)        <- glibc detects the heap overrun, SIGABRT

 FIXED build (SQLite 3.54.1 + fce5d43893 guard)
 setup: crafted corrupt FTS5 index injected
 QUERY_RC=11 (fts5: corruption in table "t")
 DETECTED_CORRUPTION
```

## Self-critique (3 ways this might NOT fire — and how each was checked)

1. **"Corrupt DB is not a security boundary."** SQLite's own policy and CVE history treat
   malicious-database memory-safety bugs as vulnerabilities (they ship fixes like this daily, and
   the fix is committed on the security/trunk line). The bug is a *write* overflow, not just a crash.
2. **"FTS5 isn't compiled in everywhere."** FTS5 is on by default in the amalgamation and distro
   builds; the PoC compiles the *real* amalgamation with `-DSQLITE_ENABLE_FTS5` exactly as distros do.
3. **"The crash could come from something else."** The only change between the two builds is the
   upstream 5-line guard; the fixed build returns cleanly, so the abort is attributable to the
   missing bounds check (confirmed by SQLite's own ASan note).

The PoC compiles the **real** SQLite 3.54.1 amalgamation (not a port); `zig cc` is the only compiler
available in this environment (no system gcc), so no ASan — the glibc heap-corruption abort stands in
for the ASan report quoted above.
