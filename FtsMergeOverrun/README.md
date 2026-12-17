# FtsMergeOverrun — SQLite FTS5 prefix-merge heap buffer overflow (0-day, unreleased fix)

| | |
|---|---|
| **Product + version** | SQLite **3.55.0** (2026-12-07, latest release) — `ext/fts5/fts5_buffer.c` + `ext/fts5/fts5_index.c` (`fts5MergePrefixLists`) |
| **CVSS 3.1** | 6.6 MEDIUM — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:H` |
| **CWE** | CWE-787 (out-of-bounds write) / CWE-125 (out-of-bounds read), heap buffer overflow |

**Fix commit:** [`2e21a28e8d6f579abceae3e995797a866e83356e`](https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e) — *"Fix a buffer overflow in fts5 when merging prefix indexes."* (2026-12-16, report `2026-12-16T02:03:22Z`) — **UNRELEASED**.

Proven unreleased by fetching the source of the newest tag `version-3.55.0`
(commit `65ceee7c97b1ec3db2c2e76a78f3c254abc1d473`, 2026-12-07) and grepping it:
`ext/fts5/fts5_buffer.c:192` still has `if( iVal<2 ){` (no `|| i>n` bounds check), and
`ext/fts5/fts5_index.c:2301,2378` call `sqlite3Fts5HashScanNext()` without clearing
`p->bDelete`. Both fixes exist only in trunk after 2026-12-16.

## Vulnerable code (SQLite 3.55.0 source at tag `version-3.55.0`)

`ext/fts5/fts5_buffer.c:186-195` — the position-list decoder only rejects a malformed
position value, not a varint read that ran past the end of the position list:

```c
      fts5FastGetVarint32(a, i, iVal);
      if( iVal<2 ){
        /* This is a corrupt record. So stop parsing it here. */
        *piOff = -1;
        return 1;
      }
```

`ext/fts5/fts5_index.c:2299-2303` and `2376-2380` — the hash scan advances/finalizes a
pending posting without clearing `p->bDelete`, so a subsequent write can still append to
the already-finalized position list:

```c
      sqlite3Fts5HashScanNext(p->pHash);
      sqlite3Fts5HashScanEntry(p->pHash, &zTerm, &nTerm, &pList, &nList);
```

Fix (commit `2e21a28e8d`): check `i>n` in `sqlite3Fts5PoslistNext64()` and set
`p->bDelete = 0` after each `sqlite3Fts5HashScanNext()`.

## Exploit chain

1. In one SQLite connection, an `fts5` table is scanned through an `fts5vocab(...,'instance')`
   virtual table inside a single `INSERT ... SELECT` that also deletes and re-inserts the
   same rowid (a supported SQLite feature; this is SQLite's own regression test 12 from
   `ext/fts5/test/fts5secure.test`, added with the fix).
2. Because `p->bDelete` is stale after `sqlite3Fts5HashScanNext()`, the insert appends to
   finalized postings and leaves many position lists that end in a bare column marker
   (`0x01`) with no following position.
3. The prefix query `SELECT count(*) FROM ft('a*')` enters `fts5MergePrefixLists()`
   (`ext/fts5/fts5_index.c:6451`). For every row, `sqlite3Fts5PoslistNext64()` decodes the
   trailing column marker and reads the *next* entry's rowid-delta/size varints as an extra
   position. `fts5MergePrefixLists()` sized its output buffer assuming at most
   `(nBuf+1)` extra 10-byte positions for the whole merge, but this expansion happens once
   per row and is cumulative.
4. `fts5BufferSafeAppendVarint(&out, ...)` / `fts5BufferSafeAppendBlob(&out, tmp.p, tmp.n)`
   (`ext/fts5/fts5_index.c:6563-6564`) write past the heap allocation → heap corruption.

## Evidence (real SQLite 3.55.0 amalgamation, vulnerable vs fixed)

`bash run.sh` extracts the vendored official SQLite 3.55.0 amalgamation
(`vendor/sqlite-amalgamation-3550000.tar.xz`), compiles the stock 3.55.0 source and a copy
patched with the exact three hunks of upstream commit `2e21a28e8d` using zig cc, then
executes the same SQL through the real SQLite C API (`poc.c`):

```
VULNERABLE: SQLite 3.55.0 release (no fix)
[+] crafted INSERT + COMMIT ok
[*] running prefix MATCH query: SELECT count(*) FROM ft('a*');
free(): corrupted unsorted chunks
  vulnerable rc=134   (SIGABRT, heap metadata corrupted)

FIXED: SQLite 3.55.0 + upstream commit 2e21a28e8d
[+] crafted INSERT + COMMIT ok
[*] running prefix MATCH query: SELECT count(*) FROM ft('a*');
RESULT_COUNT=219
  fixed rc=0
FTSMERGE_OVERRUN_MARKER: heap corruption in vulnerable fts5MergePrefixLists (rc=134), clean fixed result count=219
```

## Honest threat model

- The demonstrated trigger uses **valid SQL** on valid data (no corrupt database file
  required), so it is reachable wherever an application lets a lower-privileged party
  execute SQL on a shared SQLite connection that can create/use FTS5 virtual tables
  (for example a SQL console/DB browser, plugin/trigger authoring, or SQL injection in an
  app that exposes SQLite SQL). It is memory corruption in the parser/merge path, not
  "just" an application logic error.
- The **same root cause** (`sqlite3Fts5PoslistNext64` lacking the `i>n` guard) is also
  reachable with a malicious/corrupt SQLite database file containing FTS5 poslists that
  end in a bare column marker: any `MATCH 'prefix*'` query over such a table triggers the
  cumulative output-buffer overflow in `fts5MergePrefixLists()`, matching the
  attacker-supplied-database threat model used by SQLite memory-safety fixes.
- Requires FTS5 to be compiled in (`SQLITE_ENABLE_FTS5`, default in most distributions)
  and a prefix query (`term*`) over the affected table. Impact: heap memory corruption in
  the host process (DoS confirmed via SIGABRT; potential code execution depending on
  heap layout). No CVE assigned as of 2026-12-17; fix is unreleased.

## Prominence gate

`python3 drawing_board/prominence.py --wildcard sqlite/sqlite` → **PASS** (exit 0,
tier 0 CORE INFRA — SQLite; C language allowlist; 11,370 stars / 1,761 forks;
score 68.7, passes by core-infrastructure construction).

## Run

```bash
cd poc/FtsMergeOverrun
bash run.sh
```
