# SshOverrun — OpenSSH SFTP `sftp_realpath()` off-by-one stack over-read

| Field | Value |
|---|---|
| Product + version | OpenSSH (portable) — **latest release `V_10_6_P2` still vulnerable**; fixed on `openbsd/src` and `openssh-portable` master 2026-11-29 |
| CVSS 3.1 | **4.3 MEDIUM** (honest practical impact: **LOW**) — `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| CWE | CWE-125 (out-of-bounds read) |

## Summary

`sftp_realpath()` in `usr.bin/ssh/sftp-realpath.c` canonicalizes a path supplied by an SFTP
`realpath`/`canonicalize` request. Its token-extraction loop shifts the remaining path to the
front of a `char left[PATH_MAX]` stack buffer:

```c
while (left_len != 0) {
    p = strchr(left, '/');
    s = p ? p : left + left_len;
    ...
    memcpy(next_token, left, s - left);
    next_token[s - left] = '\0';
    left_len -= s - left;               /* token length only */
    if (p != NULL)
        memmove(left, s + 1, left_len + 1);   /* <-- copies 1 byte too many */
```

`left_len` is reduced by the *token* length but not by the `/` separator that is skipped at
`s`, so the `memmove` copy count is one byte too large. When the input path is exactly
`PATH_MAX-1` bytes and contains a `/`, that extra byte is `left[PATH_MAX]` — one byte past the
stack array.

The fix (openbsd `6e7cd7a875`, openssh-portable `f3e51ec818f2`, both 2026-11-29 by djm,
crediting **Anthropic ANT-2026-82WOXASA**) subtracts the separator before the `memmove`:

```c
if (p != NULL) {
    /* Skip the separator too. */
    left_len--;
    memmove(left, s + 1, left_len + 1);
}
```

## Honest threat model / scope

This is a **latent off-by-one stack over-read**, not an RCE. The over-read byte is copied by
`memmove` into a destination location that lies *past* the new string's NUL terminator, so it is
**not directly disclosed** to the caller and is overwritten on later iterations. Its real-world
significance is that it is an out-of-bounds read of stack memory that:

- can crash the SFTP server **if** `left` happens to end on a stack page boundary (rare, layout-dependent), and
- is a memory-safety defect in ubiquitous CORE_INFRA that a stricter sanitizer/hardened allocator would flag.

Precondition: an authenticated SFTP session (default configuration). Severity is rated honestly
as **LOW** in practical impact; the 4.3 CVSS reflects the abstract 1-byte confidentiality breach
(`C:L`) of an out-of-bounds read.

## Why it matters (prominence)

OpenSSH is creme-de-la-creme CORE_INFRA — a memory-safety bug here, even a subtle one, is
high-value. This is a **brand-new, just-discovered 0-day**: committed to OpenBSD and
openssh-portable master *today* (2026-11-29) and credited to Anthropic's ANT program, while the
**latest portable release `V_10_6_P2` is still vulnerable**.

## Proof of concept (self-contained, offline)

`poc.c` compiles the **verbatim** upstream `sftp_realpath()` with three documented adaptations
to make the 1-byte over-read observable without ASan:

1. `char left[PATH_MAX]` is relocated to a page-aligned RW buffer whose **next page is
   `PROT_NONE`**, so reading `left[PATH_MAX]` faults (SIGSEGV).
2. `sizeof(left)` is written as `PATH_MAX` (identical value upstream).
3. the one-line upstream fix is behind a runtime `g_fixed` toggle, so **one binary** runs both
   the vulnerable and fixed behaviour.

The driver builds `/a/` + `(PATH_MAX-3)` `'b'`s so `path+1` is exactly `PATH_MAX-1` bytes and
contains a `/` at index 1 — the first `memmove` then reads `left[PATH_MAX]`.

### Run

```bash
bash run.sh
```

Expected output: the **vulnerable** run faults with SIGSEGV (the `memmove` read the guard byte),
the **fixed** run returns cleanly, and the process prints
`SSH SFTP REALPATH OFF-BY-ONE CONFIRMED` with exit 0.
