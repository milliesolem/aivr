# SqliteOverrun — SQLite3 CLI heredoc off-by-one buffer overrun

| | |
|---|---|
| **Product** | SQLite — the `sqlite3` command-line shell (`src/shell.c.in`) |
| **Version** | 3.54.1 and earlier (latest release; fix unreleased) |
| **CVSS** | 3.3 LOW (CVSS:3.1) |
| **CWE** | CWE-120 / CWE-787 (buffer overrun, off-by-one write) |

## Summary

The `sqlite3` CLI's heredoc line reader (`shell_fgets`, used by `.read <<END` and the
other heredoc dot-commands) has a one-byte off-by-one. When a heredoc line is at least
`nOut-1` bytes long, the `if( zIn[j] ){ i++; }` branch increments the length counter to
`nOut`, and the trailing `zOut[i] = 0` writes the NUL terminator one byte past the output
buffer. A heredoc line of 99 bytes into a 100-byte buffer is the documented minimal
trigger (SQLite bug `2026-12-05T12:57:03Z`).

## Root cause

`src/shell.c.in` (before the fix):

```c
zIn = p->zInput;
for(i=0, j=p->nInputUsed; i<nOut-1 && zIn[j] && zIn[j]!='\n'; i++, j++){}
if( zIn[j] ){ i++; }        /* i can reach nOut when the line fills the buffer */
memcpy(zOut, &zIn[p->nInputUsed], i);
zOut[i] = 0;                /* 1-byte write past zOut[nOut] */
```

## Fix

Commit [`258e9f7527`](https://github.com/sqlite/sqlite/commit/258e9f75272f61946eb0d80fcf7d01491b9876d7)
("Defend against buffer overrun in the heredoc mechanism of the CLI.", drh, 2026-12-05):

```c
if( zIn[j]=='\n' && i<nOut-1 ){
    i++;  /* Include the newline, if it fits, as fgets() would */
}
```

## Exploit chain

1. Craft a `.sql` script with a `.read <<END` heredoc block whose line is >= 99 bytes.
2. The victim runs `sqlite3` against the script.
3. `shell_fgets` overruns the line buffer by one byte (a NUL written past the end),
   potentially corrupting adjacent stack memory or crashing the shell.

## Run

```bash
bash run.sh
```

Expected output:
- `VULNERABLE` + a 99/100-byte heredoc line → `canary CLOBBERED` (1-byte overrun)
- `FIXED` → `canary intact`
- short line (control) → `canary intact` on both

The PoC compiles the verbatim `shell_fgets` loop (vulnerable and fixed) with a 0xAA
canary placed immediately after the output buffer — the same ASan-less detection
technique used for the Ruby and GIMP off-by-one PoCs.

## Exploitability assessment

- **Precondition:** the sqlite3 CLI is run against an untrusted `.sql` script (e.g. a
  downloaded migration file). No privilege boundary is crossed.
- **Impact:** a single NUL byte written one position past a stack line buffer —
  availability (crash) at most; no attacker-controlled value and no RCE.
- **Honest scoping:** this is a genuine, fixed-by-upstream memory-safety bug in a
  CORE_INFRA project, honestly rated LOW (3.3). It is a 0-day only in the sense that the
  fix is on trunk and no release carries it yet.
