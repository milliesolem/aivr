# FtsColsetOverrun — SQLite FTS5 `fts5IndexExtractColset()` heap buffer overflow (0-day, unreleased fix)

| | |
|---|---|
| **Product + version** | SQLite **3.55.0** (2026-12-07, latest release) — `ext/fts5/fts5_index.c` (`fts5IndexExtractColset`) |
| **CVSS 3.1** | 6.6 MEDIUM — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:H` |
| **CWE** | CWE-787 (out-of-bounds write) / CWE-125 (out-of-bounds read), heap buffer overflow |

**Fix commit:** [`a15b130777d681d6c5c4667282cc16cc1190ae36`](https://github.com/sqlite/sqlite/commit/a15b130777d681d6c5c4667282cc16cc1190ae36) — *"In fts5IndexExtractColset(), report corruption if a column number runs past the end of the position list. Bug 34 of anthropic-20261216."* (2026-12-18) — **UNRELEASED**.

Proven unreleased by checking the newest release tag `version-3.55.0` source
(commit `65ceee7c97b1ec3db2c2e76a78f3c254abc1d473`, 2026-12-07): the official
`sqlite-amalgamation-3550000` still contains `p += fts5GetVarint32(p, iCurrent);`
with **no** `if( p>pEnd )` check in `fts5IndexExtractColset()`. The check exists
only in trunk after 2026-12-18.

## Vulnerable code (SQLite 3.55.0)

`ext/fts5/fts5_index.c` — `fts5IndexExtractColset()`. After a position list's
final `0x01` column marker, the decoder reads the next column number varint
without checking that it stayed inside the position list:

```c
      aCopy = p++;
      iCurrent = *p++;
      if( iCurrent & 0x80 ){
        p--;
        p += fts5GetVarint32(p, iCurrent);
      }
      /* missing: if( p>pEnd ){ FTS5_CORRUPT_IDX(pIter->pIndex); return; } */
```

Fix (commit `a15b130777`) adds exactly:

```c
      if( p>pEnd ){
        /* The position list ends part way through a column number */
        FTS5_CORRUPT_IDX(pIter->pIndex);
        return;
      }
```

## Exploit chain

1. A crafted FTS5 `detail=full` segment leaf holds a doclist whose term matches
   the query. Its position list is **120 bytes** long (size varint `81 70`)
   and ends with a `0x01` column marker at index 119.
2. The page's trailing 9-byte varint (`80 80 80 80 80 80 80 80 01`, value 1)
   sits immediately after the position list. When the decoder reads the column
   number after the marker, `p` ends at `pEnd + 9` because there is no
   bounds check.
3. For a multi-column filter (`{c0 c1}: ^a`), `fts5IndexExtractColset()`
   allocates its output buffer with `nByte = nPos + FTS5_DATA_ZERO_PADDING =
   120 + 8 = 128`. `Fts5Buffer` capacity is exactly 128.
4. The first copy writes the 119 bytes before the marker (`poslist.n = 119`).
   The next loop iteration matches column 1 (`iCurrent == 1`) and copies
   `p - aCopy = 10` bytes (`80..01`, already read past the position list) into
   the 128-byte buffer: `119 + 10 = 129` — a one-byte heap-buffer-overflow
   write (plus an out-of-bounds read of the position list).
5. The PoC installs a guard-page allocator via the public SQLite API
   `sqlite3_config(SQLITE_CONFIG_MALLOC)` that places every allocation at the
   end of a page followed by a `PROT_NONE` page. The 129th byte lands in the
   guard page → deterministic **SIGSEGV**. The fixed build sees `p > pEnd` and
   returns `SQLITE_CORRUPT` cleanly instead of copying.

The crafted leaf is the 3.55.0-compatible variant of SQLite's own regression
test 11.0/11.1 in `ext/fts5/test/fts5corruptC.test` (bug 34 of the 2026-12-16
OSS-Scanner report).

## Evidence (real SQLite 3.55.0 amalgamation, vulnerable vs fixed)

`bash run.sh` extracts the vendored official SQLite 3.55.0 amalgamation,
compiles the stock 3.55.0 source and a copy patched with the exact hunk of
upstream commit `a15b130777` using zig cc, and runs the same C driver `poc.c`:

```
VULNERABLE: SQLite 3.55.0 release (no fix)
[+] crafted 120-byte FTS5 poslist ending in 0x01 marker installed
[*] running query: SELECT highlight(ft,0,'[',']') IS NULL FROM ft WHERE ft MATCH '{c0 c1}: ^a';
Segmentation fault
  vulnerable rc=139   (SIGSEGV at the PROT_NONE guard page: OOB heap write)

FIXED: SQLite 3.55.0 + upstream commit a15b130777
[+] crafted 120-byte FTS5 poslist ending in 0x01 marker installed
[*] running query: SELECT highlight(ft,0,'[',']') IS NULL FROM ft WHERE ft MATCH '{c0 c1}: ^a';
step rc=11 err=fts5: corruption in table "ft"
CORRUPTION-REPORTED-CLEANLY
  fixed rc=0
FTSCOLSET-OVERRUN-CONFIRMED: ...
PASS
```

Also compiled with `-DSQLITE_DEBUG`: the vulnerable build hits SQLite's own
assertion in `fts5BufferSafeAppendBlob` (`nSpace >= n + nBlob` fails), while the
fixed build returns `fts5: corruption in table "ft"`.

## Honest threat model / self-critique

- **Requires a crafted/corrupt database file (or direct SQL writes to the
  FTS5 shadow tables).** The input is untrusted SQLite content, so the threat
  model is an application opening an attacker-supplied `.db` file and running
  a multi-column filtered FTS5 query over it. If an application never opens
  untrusted databases and never allows untrusted FTS5 index content, it is not
  exposed. This is the same threat model SQLite memory-safety fixes target
  (defensive handling of corrupt database files).
- **Requires a column-filtered FTS5 query.** `fts5IndexExtractColset()` is only
  called for `detail=full` tables with a column filter over more than one
  column (`nCol > 1`); a plain term query without a column filter uses a
  different output callback. So the impact is not reachable on every FTS5
  query.
- **One-byte overwrite is small in release builds.** Without a guard-page
  allocator / ASAN, the one-byte heap overwrite may silently corrupt adjacent
  metadata or go unnoticed; the PoC uses the supported SQLite allocator API
  solely to make the overflow deterministic, not to simulate it. Debug builds
  trip SQLite's own `fts5BufferSafeAppendBlob` assertion on the same input.
- **No CVE assigned as of 2026-12-18; fix is unreleased.** Severity reflects
  the demonstrated local heap corruption with user interaction (opening a
  crafted database and issuing a filtered query), not remote unauthenticated
  code execution.

## Prominence gate

`python3 drawing_board/prominence.py --wildcard sqlite/sqlite` → **PASS** (exit 0,
tier 0 CORE INFRA — SQLite; C language allowlist; score 68.7 passes by
core-infrastructure construction).

## Run

```bash
cd poc/FtsColsetOverrun
bash run.sh
```
