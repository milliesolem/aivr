/*
 * SqliteOverrun — SQLite3 CLI heredoc off-by-one buffer overrun (CWE-120/787).
 *
 * Fix: sqlite/sqlite commit 258e9f75272f61946eb0d80fcf7d01491b9876d7
 *      "Defend against buffer overrun in the heredoc mechanism of the CLI."
 *      (drh, 2026-12-05) — UNRELEASED (latest release 3.54.1 is 2026-10-16).
 *
 * Vulnerable code (src/shell.c.in, shell_fgets):
 *      for(i=0, j=p->nInputUsed; i<nOut-1 && zIn[j] && zIn[j]!='\n'; i++, j++){}
 *      if( zIn[j] ){ i++; }              // <-- i can become nOut
 *      memcpy(zOut, &zIn[p->nInputUsed], i);
 *      zOut[i] = 0;                      // <-- 1-byte write past zOut[nOut]
 *
 * When a heredoc line is at least nOut-1 bytes (with the newline included by the
 * `if( zIn[j] ) i++` branch), `i` reaches nOut and the NUL terminator is written
 * one byte past the output buffer. A line of 99 bytes into a 100-byte buffer is
 * the documented minimal trigger.
 *
 * This harness reproduces the exact loop (verbatim) and places a 0xAA canary
 * immediately after the output buffer to prove the off-by-one deterministically
 * (the same technique used for the ASan-less Ruby/GIMP off-by-one PoCs).
 */
#include <stdio.h>
#include <string.h>

#define N 100

/* ---- VULNERABLE shell_fgets core (verbatim loop from shell.c.in) ---- */
static size_t shell_fgets_vuln(const char *zIn, int nInputUsed, char *zOut, int nOut) {
    int i, j;
    j = nInputUsed;
    for (i = 0; i < nOut - 1 && zIn[j] && zIn[j] != '\n'; i++, j++) {}
    if (zIn[j]) { i++; }
    memcpy(zOut, &zIn[nInputUsed], (size_t)i);
    zOut[i] = 0;
    return (size_t)i;
}

/* ---- FIXED shell_fgets core (verbatim from commit 258e9f7527) ---- */
static size_t shell_fgets_fixed(const char *zIn, int nInputUsed, char *zOut, int nOut) {
    int i, j;
    j = nInputUsed;
    for (i = 0; i < nOut - 1 && zIn[j] && zIn[j] != '\n'; i++, j++) {}
    if (zIn[j] == '\n' && i < nOut - 1) {
        i++; /* Include the newline, if it fits, as fgets() would */
    }
    memcpy(zOut, &zIn[nInputUsed], (size_t)i);
    zOut[i] = 0;
    return (size_t)i;
}

/* Build a heredoc line of `len` bytes followed by '\n' and a NUL. */
static void build_line(char *line, int len) {
    memset(line, 'x', (size_t)len);
    line[len] = '\n';
    line[len + 1] = '\0';
}

static void run_case(const char *label, size_t (*f)(const char *, int, char *, int), int linelen) {
    char line[256];
    build_line(line, linelen);

    /* buffer + canary + guard-canary */
    struct { char buf[N]; unsigned char canary[16]; } s;
    memset(&s, 0xAA, sizeof(s));

    size_t n = f(line, 0, s.buf, N);
    int clobbered = 0;
    for (int k = 0; k < 16; k++) {
        if (s.canary[k] != 0xAA) { clobbered = 1; break; }
    }
    printf("%-28s line=%3d bytes -> wrote %2zu bytes, canary %s\n",
           label, linelen, n, clobbered ? "CLOBBERED" : "intact");
    if (clobbered) {
        printf("    canary[0] = 0x%02x (was 0xAA) -- 1-byte overrun CONFIRMED\n", s.canary[0]);
    }
}

int main(void) {
    printf("=== SqliteOverrun — SQLite3 CLI heredoc off-by-one (shell_fgets) ===\n\n");

    /* The documented minimal trigger: a heredoc line of 99 bytes into a 100-byte buffer. */
    printf("heredoc line of 99 bytes + newline, into a %d-byte buffer:\n", N);
    run_case("  VULNERABLE (3.54.1)", shell_fgets_vuln, 99);
    run_case("  FIXED (258e9f7527)", shell_fgets_fixed, 99);

    printf("\nheredoc line of 100 bytes + newline:\n");
    run_case("  VULNERABLE (3.54.1)", shell_fgets_vuln, 100);
    run_case("  FIXED (258e9f7527)", shell_fgets_fixed, 100);

    printf("\nshort heredoc line of 40 bytes + newline (control, no overrun expected):\n");
    run_case("  VULNERABLE (3.54.1)", shell_fgets_vuln, 40);
    run_case("  FIXED (258e9f7527)", shell_fgets_fixed, 40);

    printf("\nRESULT: sqlite3 CLI shell_fgets writes 1 byte past the buffer on heredoc\n"
           "lines >= 99 bytes (CWE-120/787), fixed by 258e9f7527.\n");
    return 0;
}
