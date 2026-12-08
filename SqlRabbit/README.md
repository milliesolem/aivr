# SqlRabbit — PostgreSQL `exprLocation()` uncontrolled-recursion stack overflow

| | |
|---|---|
| **Product / version** | PostgreSQL `REL_15` – `REL_19_0` (all supported releases; fix unreleased) |
| **CVSS** | 7.7 HIGH (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:N/A:H`) |
| **CWE** | CWE-674 (uncontrolled recursion) → stack exhaustion / crash |

## Root cause

`exprLocation()` in `src/backend/nodes/nodeFuncs.c` recurses down the leftmost
argument chain of an expression **without** calling `check_stack_depth()`:

```c
exprLocation(const Node *expr)
{
    int loc;
    if (expr == NULL)
        return -1;
    switch (nodeTag(expr)) {
        ...
        case T_OpExpr:
            loc = leftmostLoc(opexpr->location,
                              exprLocation((Node *) opexpr->args));  // <-- unbounded recursion
            break;
        ...
    }
}
```

A statement with a very long left-deep expression chain (`1+1+1+...+1`, ~10⁶ terms)
makes the backend overflow its stack while computing the error position for
"multiple ORDER BY clauses not allowed", killing the process with SIGSEGV. When any
PostgreSQL backend crashes, the postmaster performs crash recovery and restarts **all**
backends, so one malicious query drops every connection on the instance.

## Fix

`b4548161b94567d8e57bf0efdb8005623e1639da` (2026-11-26, backpatched through REL_15)
adds a `check_stack_depth()` guard at the top of `exprLocation()`, which aborts with
`ERRCODE_STATEMENT_TOO_COMPLEX` ("stack depth limit exceeded") before the hardware
limit. The fix is on master/back-branches but **not yet in a release** (the next minor
release is Feb 2027).

## Exploit chain

1. Authenticated DB user submits `(SELECT 1 ORDER BY 1) ORDER BY 1+1+...+1` (many terms).
2. Parse analysis reports "multiple ORDER BY clauses not allowed" and calls
   `exprLocation()` to locate the error.
3. `exprLocation()` recurses ~N deep with no stack guard → SIGSEGV.
4. Postmaster crash-recovery restarts all backends (server-wide DoS).

## Run

```
bash run.sh      # builds with zig cc and runs both the vulnerable and fixed transcriptions
```

## Exploitability assessment

- **Preconditions**: a valid database login (any privilege), and the ability to submit
  a multi-MB statement. No unauthenticated vector.
- **Threat model**: a low-privileged user (or a compromised application account) can
  crash the shared PostgreSQL instance and drop all other connections/tenants — a
  cross-tenant availability impact.
- **Honest scope**: this is a **server-side DoS** (CWE-674), not code execution. The
  PoC transcribes the exact `exprLocation` recursion and the `check_stack_depth()` guard
  from `stack_depth.c`, compiled and run against a 2 MB stack (matching
  `max_stack_depth`), showing the vulnerable path SIGSEGVs and the fixed path raises the
  statement-too-complex error and survives.
