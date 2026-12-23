# SqlOracle — SQLite `USING` / `NATURAL JOIN` authorizer-blind guessing oracle

| Product (version) | CVSS | CWE |
|---|---|---|
| SQLite 3.55.0 (latest release, 2026-12-07) | 6.5 MEDIUM — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | CWE-203 Information Exposure Through Discrepancy, CWE-863 Incorrect Authorization |

**Fix:** [1f7aae0fce73](https://github.com/sqlite/sqlite/commit/1f7aae0fce73958fcd6392681c720fc0dcd56466) (2026-12-20) — *"Invoke the authorizer for the columns compared by the join constraint of a USING clause or NATURAL JOIN, so that such a join cannot be used to test guesses at the values of a column that the authorizer denies. Bug 09 of anthropic-20261216."*

**Status:** UNRELEASED. SQLite **3.55.0** is the newest release (official `sqlite-amalgamation-3550000.zip`, `SQLITE_SOURCE_ID` `2026-12-07 14:18:39 c63252be...`) and still contains the vulnerable join code (verified against the unmodified 3.55.0 amalgamation). The fix is trunk-only, adding regression tests `auth-9.12`–`auth-9.20` in `test/auth.test`.

---

## Root cause

`sqlite3ProcessJoin()` in `src/select.c` turns each `USING(col)` (and each synthesized `NATURAL JOIN` column) into an equality term `pE1 = pE2` in the `WHERE` clause. To build that equality it reads both join columns directly with `sqlite3CreateColumnExpr()`:

```c
/* src/select.c @ b95bb0a82c50 (parent of fix), lines 631-632 and 675-676 */
pE1 = sqlite3CreateColumnExpr(db, pSrc, iLeft, iLeftCol);
sqlite3SrcItemColumnUsed(&pSrc->a[iLeft], iLeftCol);
...
pE2 = sqlite3CreateColumnExpr(db, pSrc, i+1, iRightCol);
sqlite3SrcItemColumnUsed(pRight, iRightCol);
pEq = sqlite3PExpr(pParse, TK_EQ, pE1, pE2);
```

Unlike ordinary projected/`WHERE` column references processed through name resolution, these join-constraint column reads **never call `sqlite3AuthRead()`**, so the host's `sqlite3_set_authorizer()` callback is never asked whether the query may `SQLITE_READ` those columns. (The same commit also fixes a related CTE/view `zAuthContext` propagation issue.)

The host can therefore install a column-level deny policy that correctly blocks direct reads:

```sql
SELECT pin FROM users LIMIT 1;  -- rejected: access to users.pin is prohibited
```

yet the join constraint still compares the protected column and exposes a boolean membership oracle:

```sql
SELECT count(*) FROM users JOIN (SELECT ? AS pin) AS g USING(pin);
-- returns 1 iff the guessed value equals some row's users.pin
```

Because the equality is evaluated by the engine during the join, the result count reveals whether the guess matched without ever returning the column value. Scanning a small domain (`0000`–`9999`) recovers the protected PINs.

## Fix

Commit `1f7aae0fce73` routes both sides of every `USING`/`NATURAL JOIN` constraint through a new helper that calls the authorizer before building the equality:

```c
/* src/select.c @ 1f7aae0fce73 */
static Expr *joinColumnExpr(Parse *pParse, SrcList *pSrc, int iSrc, int iCol){
  Expr *pE = sqlite3CreateColumnExpr(pParse->db, pSrc, iSrc, iCol);
  sqlite3SrcItemColumnUsed(&pSrc->a[iSrc], iCol);
#ifndef SQLITE_OMIT_AUTHORIZATION
  if( pE && pParse->db->xAuth ){
    sqlite3AuthRead(pParse, pE, pE->y.pTab->pSchema, pSrc);
  }
#endif
  return pE;
}
```

After the fix, preparing the oracle query invokes the authorizer for `users.pin` and fails with `access to users.pin is prohibited` (or, under `SQLITE_IGNORE`, the denied term becomes `NULL` so the count returns `0`, per upstream `auth-9.20`).

## Exploit chain (PoC)

`build/exploit.c` installs a host policy that returns `SQLITE_DENY` for `SQLITE_READ users.pin`, then:

1. Confirms the control: `SELECT pin FROM users LIMIT 1` is blocked.
2. Runs the oracle query `SELECT count(*) FROM users JOIN (SELECT ?1 AS pin) AS g USING(pin)` for guesses `0000`–`9999`, checking the returned count.
3. Prints every hit and recovers both seeded secrets (`4242`, `9137`) with **zero authorizer deny calls during the scan**.
4. The fixed build rejects the first oracle prepare with `access to users.pin is prohibited`.

`run.sh` links the same driver twice — against the unmodified **SQLite 3.55.0** release amalgamation (`vendor/sqlite3-vuln.c`) and against the same amalgamation with the upstream `1f7aae0fce73` hunks applied (`vendor/sqlite3-fixed.c`) — and runs both.

```
vulnerable (3.55.0):
  control: direct SELECT pin BLOCKED (access to users.pin is prohibited)
  [oracle hit] guess 4242 -> count=1
  [oracle hit] guess 9137 -> count=1
  scan: 10000 join queries, authorizer deny calls during scan=0
  recovered 2 protected PIN(s): 4242 9137
  SQL-ORACLE-JOIN-AUTHZ-LEAK-CONFIRMED

fixed (3.55.0 + 1f7aae0fce73):
  result: join query BLOCKED by authorizer (access to users.pin is prohibited)
  SQL-ORACLE-JOIN-AUTHZ-LEAK-BLOCKED
```

## Exploitability assessment (honest scope)

- **Security boundary:** applications use `sqlite3_set_authorizer()` to constrain untrusted or semi-trusted SQL (query consoles, tenant-specific views, embedded policy layers). The upstream project treats the missing check as a bug: the commit message explicitly says the join must not be usable "to test guesses at the values of a column that the authorizer denies", and adds denial tests for `USING` (`auth-9.13`–`9.18`) and `SQLITE_IGNORE` (`auth-9.20`).
- **Preconditions:** the host must expose SQL compilation under an authorizer policy that denies `SQLITE_READ` on a column, and the attacker must be able to submit SQL referencing the protected table/column in a `USING`/`NATURAL JOIN`. Direct reads remain blocked; this is a **blind boolean oracle**, not a direct dump. Recovering a low-entropy value requires one query per guess (10,000 queries for a 4-digit PIN; reversible per session/stateless prepare in the driver).
- **Impact:** confidentiality — recovery of values in a denied column (and, for non-low-entropy values, confirmation/side-channel leakage of equality guesses). No write, memory-corruption, or authorization bypass outside the authorizer policy is claimed.
- **Not affected:** applications that do not rely on `sqlite3_set_authorizer()` as an access-control boundary, or that reject attacker-supplied `USING`/`NATURAL` joins before compiling SQL. SQLite's authorizer is a best-effort SQL policy layer, not an OS sandbox; the severity is scoped accordingly (6.5 MEDIUM).

## Self-critique (three strongest objections)

1. **"SQLite says the authorizer is not a security mechanism, so this is expected behaviour."** SQLite's documentation is conservative about authorizers as a general sandbox, but the project itself accepted and fixed this as a concrete bug and added regression tests asserting `SQLITE_DENY` returns `access to t2.x is prohibited` for these joins. The PoC demonstrates a policy mismatch that violates the host's explicit column deny: direct reads are blocked while join constraints leak the same column. We therefore report it only for hosts that use the authorizer as a policy boundary and keep severity at MEDIUM, matching yesterday's sibling SQLite authorizer finding.
2. **"It only leaks a boolean; an attacker cannot read arbitrary high-entropy data."** Correct: the primitive is a membership oracle, not a direct read. The demonstrated recovery is of low-entropy secrets (4-digit PINs) via 10,000 guesses; for high-entropy values it enables confirmation attacks / side channels and is rate-limited by query cost and application monitoring. The CVSS claim reflects confidentiality exposure under a specific policy configuration, not a generic unauthenticated dump.
3. **"The attack requires the host to allow untrusted SQL and deny the placement in the first place."** The precondition is real and stated above. Without an authorizer policy denying the column, the query is simply an ordinary join; with it, the deny is bypassed for join constraints alone. The PoC shows the direct-read control blocked in both builds, so the differential isolates the missing join-constraint authorization rather than a setup error.

## Files / run

- `build/exploit.c` — driver (host authorizer policy, direct-read control, 10,000-guess USING-join oracle).
- `run.sh` — builds vuln and fixed binaries with `zig cc` and verifies the differential; exits 0 only on `SQL-ORACLE-JOIN-AUTHZ-LEAK-CONFIRMED`.
- `vendor/sqlite3-vuln.c`, `vendor/sqlite3-fixed.c`, `vendor/sqlite3.h` — official SQLite 3.55.0 amalgamation (`sqlite-amalgamation-3550000.zip`) and the upstream `1f7aae0fce73` fix applied.
- `finding.json` — evidence contract for `validate_finding.py`.

```sh
bash run.sh
```
