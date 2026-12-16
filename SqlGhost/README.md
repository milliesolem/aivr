# SqlGhost — use-after-free in SQLite `ext/misc/zipfile.c`

| | |
|---|---|
| **Product / version** | SQLite `ext/misc/zipfile.c` in 3.54.0 and trunk through 2026-12-04 (vulnerable parent commit `3c3247d`) |
| **CVSS 3.1** | 4.5 MEDIUM — `CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L` |
| **CWE** | CWE-416 (use-after-free) |

**Fix commit:** [`0efadf7bafc7f485ac97e7768e26116d0ac8b72d`](https://github.com/sqlite/sqlite/commit/0efadf7bafc7f485ac97e7768e26116d0ac8b72d)
— *"Fix a UAF in the zipfile extension triggered by renaming an entry to overwrite an adjacent
entry"* (2026-12-04). The fix changes a single `if` to a `while` in `zipfileUpdate()`. The fix is
present in SQLite **3.55.0** (released 2026-12-07); the PoC uses the pre-fix extension source and
the 3.55.0 amalgamation core for a faithful vulnerable-vs-fixed differential.

## The bug

When an `UPDATE OR REPLACE` renames an entry onto the name of a duplicate, `zipfileUpdate()`
must move any open cursor that sits on either entry out of the way *before* freeing them:

```c
/* ext/misc/zipfile.c @ 3c3247d (vulnerable) */
if( rc==SQLITE_OK && (pOld || pOld2) ){
  ZipfileCsr *pCsr;
  for(pCsr=pTab->pCsrList; pCsr; pCsr=pCsr->pCsrNext){
    if( pCsr->pCurrent && (pCsr->pCurrent==pOld || pCsr->pCurrent==pOld2) ){
      pCsr->pCurrent = pCsr->pCurrent->pNext;   /* may land on pOld2 */
      pCsr->bNoop = 1;
    }
  }                                             /* single pass only! */

  zipfileRemoveEntryFromList(pTab, pOld);
  zipfileRemoveEntryFromList(pTab, pOld2);      /* pOld2 freed; cursor still points at it */
}
```

`pOld2` is the existing entry whose name collides with the new name. When `pOld2` is
`pOld->pNext` (adjacent entries), the cursors that were parked on `pOld` are advanced exactly once,
landing on `pOld2` — which is then freed. The cursor's `xNext()` is a no-op because `bNoop` is set,
and the next `xColumn()` dereferences the freed `ZipfileEntry`:

```c
pCDS = &pCsr->pCurrent->cds;                            /* line 1124 */
case 0: sqlite3_result_text(ctx, pCDS->zFile, -1, ...); /* line 1129: dangling zFile */
```

The upstream regression test (`test/zipfile.test` 29.1–29.3) reproduces the same state with
`eval()` inside the SELECT so the UPDATE runs while the outer cursor is open.

## Exploit chain (this PoC)

1. Build the pre-fix `ext/misc/zipfile.c` (commit `3c3247d`) and the fixed one (`0efadf7`) against
   the real SQLite 3.55.0 amalgamation.
2. Create a `zipfile` virtual table with two adjacent entries, `old` then `new`; keep the write
   transaction open so the SELECT walks the in-memory `ZipfileEntry` list.
3. `SELECT name, eval('UPDATE OR REPLACE zt SET name=''new'' WHERE name=''old''') FROM zt`
   — row 1 evaluates its name (`old`), then the `eval()` column runs the nested UPDATE, which frees
   **both** `pOld` (`old`) and `pOld2` (`new`) while the outer cursor is parked on `pOld`. The cursor
   is left dangling on the freed `pOld2` (confirmed by the build's debug trace during development).
4. Reclaim the freed entry allocation (`sizeof(ZipfileEntry)+cds.nExtra` = 96+9 = 105 bytes, so the
   96..112 size-class range) with `0xff`. `cds.zFile` becomes `0xffffffffffffffff`.
5. The next `sqlite3_step()` runs `xNext()` (no-op, `bNoop=1`) and `xColumn()` calls
   `strlen(0xffffffffffffffff)` → SIGSEGV. The in-process handler prints the marker and exits 0.
6. The fixed build performs the same SQL; the new `while` loop skips both entries, the cursor reaches
   `SQLITE_DONE`, and no fault occurs.

## Exploitability assessment

Honest scope: this is a **memory-safety bug in the SQLite process**, not a remote unauth primitive.
Reaching it requires (a) the `zipfile` virtual table extension loaded into the connection, and
(b) the ability to run SQL that performs the nested `UPDATE OR REPLACE` while an outer SELECT cursor
is scanning the vtab (natively expressible with `eval()`, a trigger, or an application/user-defined
function that runs a nested statement on the same connection). Applications that expose arbitrary
SQL over a connection with `zipfile` loaded, or that run attacker-influenced SQL through nested
statements, inherit a use-after-free that corrupts the interpreter heap and can be steered toward
code execution with further heap grooming. A local/CLI attacker with SQL execution gets a
denial-of-service at minimum. The upstream fix is a one-word change (`if` → `while`), which is the
classic signature of a real cursor-invalidation bug rather than intended behaviour.

## Run

```bash
bash run.sh
```

`run.sh` builds both extensions with `zig cc` (offline; the SQLite amalgamation is vendored gzipped),
runs the exploit against the vulnerable build (expects `SQLGHOST_MARKER` and a caught SIGSEGV) and
against the fixed build (expects `FIXED_BUILD_NO_UAF`), then exits 0 only if the differential holds.

Output of interest:

```
SQLGHOST_MARKER: use-after-free in zipfileColumn() reached through a freed ZipfileEntry
  (signal 11 while sqlite3_result_text() read the poisoned entry)
```

## Files

- `driver.c` — exploit driver (real SQLite API, real `zipfile` vtab).
- `zipfile_vuln.c`, `zipfile_fixed.c` — upstream `ext/misc/zipfile.c` at `3c3247d` / `0efadf7`.
- `eval_ext.c` — upstream `ext/misc/eval.c` (the same `eval()` used by the upstream regression test).
- `sqlite3.c.gz`, `sqlite3.h`, `sqlite3ext.h` — SQLite 3.55.0 amalgamation (public domain), used as
  the host core; the bug is entirely in the vendored extension.
- `zlib.h`, `zconf.h` — zlib headers (the extension links the system `libz.so.1`).
