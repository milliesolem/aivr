# SqlAutoGhost — SQLite corrupt-schema `sqlite_autoindex_*` collision (UAF / OOB read)

| Product / version | CVSS 3.1 | CWE |
|---|---|---|
| SQLite 3.54.1, 3.55.0 and trunk before 2026-12-08 fix (tested: 3.54.1 and 3.55.0) | **5.5 MEDIUM** — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` | CWE-416 (use after free), CWE-125 (out-of-bounds read) |

- Fix: <https://github.com/sqlite/sqlite/commit/e6289517ea2f2fa2c996db6e85dd4e74ed4b7cb8> — Fossil check-in `79278f57d3b4`, *"Avoid an OOB read that could be triggered by a corrupt schema containing a collision on an 'sqlite_autoindex_*' index name."* (2026-12-08, not yet in a release)
- Vulnerable parent: `38e34e98a838adbdbff5f4a6bf1f0ac20d443670`; released 3.54.1 amalgamation exhibits the bug.

## Root cause

`sqlite3CreateIndex()` names an implicit UNIQUE/PRIMARY-KEY index
`sqlite_autoindex_<table>_<n>`. Before the fix, the "does this index name already
exist?" check lived only in the `if( pName )` branch (an explicitly supplied index name).
For an auto-generated name (`pName == 0`), no collision check was performed:

```c
if( pName ){
    ...
    if( sqlite3FindIndex(db, zName, pDb->zDbSName)!=0 ){  /* only explicit names */
      ... goto exit_create_index;
    }
}else{
    ...
    zName = sqlite3MPrintf(db, "sqlite_autoindex_%s_%d", pTab->zName, n);
    ...
}
```

Later, while loading a schema (`db->init.busy`), the new `Index` is inserted into the
schema hash **first** and linked into the table's index list only afterwards:

```c
p = sqlite3HashInsert(&pIndex->pSchema->idxHash, pIndex->zName, pIndex);
if( p ){
  assert( p==pIndex );        /* Malloc must have failed */
  sqlite3OomFault(db);
  goto exit_create_index;     /* frees pIndex ... */
}
...
pIndex->pNext = pTab->pIndex;
pTab->pIndex = pIndex;        /* linked only after the colliding insert */
```

`sqlite3HashInsert()` is not a plain "insert or fail": on a key collision it stores the
new `pIndex` as `elem->data`/`elem->pKey` and **returns the old data**. The code reads
that non-NULL return as a malloc failure, raises `sqlite3OomFault()` and frees the
just-installed `pIndex`. The `idxHash` entry — not `pTab->pIndex` — is now dangling.

The out-of-bounds read then happens during the **same schema load's error cleanup**.
`deleteTable()` walks the table's (valid) indexes and calls
`sqlite3HashInsert(&idxHash, pIndex->zName, 0)`; `findElementWithHash()` compares the
lookup key against the freed `elem->pKey`, so `sqlite3StrICmp()` reads freed memory.
The core-dump backtrace is
`deleteTable → sqlite3DeleteTable → sqlite3InitCallback → sqlite3InitOne → sqlite3Init → sqlite3Prepare`.

The upstream regression (`test/misc005.sql`, testcase 3540) is exactly the trigger:

```sql
CREATE TABLE t0(x);
CREATE INDEX i0 ON t0(x);
CREATE TABLE comtax(c1 UNIQUE, c2 UNIQUE, c3 UNIQUE, c4 UNIQUE, c5 UNIQUE,
                    c6 UNIQUE, c7 UNIQUE, c8 UNIQUE, c9 UNIQUE, c10 UNIQUE);
PRAGMA writable_schema=ON;
UPDATE sqlite_schema SET name='sqlite_autoindex_comtax_10',
   sql='CREATE INDEX sqlite_autoindex_comtax_10 ON t0(x)' WHERE name='i0';
PRAGMA writable_schema=RESET;
SELECT * FROM comtax;
```

The fix moves the collision check after both name-generation branches, so it applies to
implicit `sqlite_autoindex_*` names too, and the corrupt schema is rejected with
`malformed database schema (comtax) - index sqlite_autoindex_comtax_10 already exists`.

## Exploit chain

1. An attacker supplies a SQLite database whose `sqlite_schema` contains an explicit
   index renamed to collide with a later table's implicit autoindex (easy to forge with
   `PRAGMA writable_schema=ON`, or directly in the file).
2. A victim application opens the database. SQLite loads the schema
   (`sqlite3InitOne` → `sqlite3CreateIndex` with `db->init.busy`).
3. The colliding autoindex name is inserted into `idxHash`; `sqlite3HashInsert()`
   returns the old element's data, which the code mistakes for an allocation failure,
   so the newly installed `Index` is freed while the hash still points at it.
4. During the same schema-load error cleanup, `deleteTable()` looks up an index by name
   in `idxHash`; the hash comparison reads the freed key and `sqlite3StrICmp()` faults —
   UAF / OOB read and process crash (possible info leak or further corruption depending
   on heap reuse).

SQLite is embedded in browsers, mobile apps, mail clients and countless desktop
applications, so "attacker-controlled database file" is a realistic delivery vector.
The supplied file only needs to be opened; no SQL injection is required.

## PoC design

`poc.c` links the **real SQLite 3.54.1 amalgamation** (the released version, before the
fix) and installs a custom allocator with `sqlite3_config(SQLITE_CONFIG_MALLOC)` before
`sqlite3_initialize()`:

- each allocation is placed at the end of a page immediately followed by a
  `PROT_NONE` guard page, so an overrun read faults;
- `xFree()` leaves the mapping reserved and `mprotect(PROT_NONE)`s it, so any read of a
  freed `Index` faults deterministically;
- lookaside is disabled (`SQLITE_CONFIG_LOOKASIDE 0,0`) so schema objects really use this
  allocator.

`run.sh` compiles the same driver twice: once against the unmodified 3.54.1 amalgamation
(vulnerable) and once against the same source with the verbatim upstream guard applied
(fixed). The vulnerable build dies with SIGSEGV (139) while walking the freed `Index`;
the fixed build rejects the schema with `malformed database schema` and survives. A
`-DSQLITE_DEBUG` build of the same harness also reaches the upstream assertion
`p==pIndex` in `sqlite3CreateIndex()`, confirming the exact code path.

## Run

```bash
bash run.sh
```

Expected vulnerable output:

```
[*] building a corrupt schema with an sqlite_autoindex_* collision
[*] reloading the corrupt schema and querying comtax
Segmentation fault
  (vulnerable exit status: 139)
```

Expected fixed output:

```
    [prepare rejected rc=11: malformed database schema (comtax) - index sqlite_autoindex_comtax_10 already exists]
NO-CRASH: process survived
```

and the script prints `UAF-READ-CONFIRMED` / `FIXED` markers and exits 0.

## Honest scope

The demonstrated effect is a use-after-free / out-of-bounds **read** during schema
loading, which reliably crashes the process; the PoC does not turn it into code
execution. Severity is medium: it requires the victim to open an attacker-supplied
database file (`AV:L/UI:R`), and confidentiality/integrity impact beyond the crash is
not demonstrated, so the honest vector is `C:N/I:N/A:H` = **5.5** (the initial 6.6
`C:L/I:L` was an overstatement). The fix is on SQLite trunk as of 2026-12-08 and is not
in a numbered release yet; both 3.54.1 and the current release 3.55.0 are affected.
