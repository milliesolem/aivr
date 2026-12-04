# ArrowOverrun — CWE-125 out-of-bounds read in Apache Arrow string-split kernels

| | |
|---|---|
| **Product / version** | Apache Arrow C++ — `utf8_split_whitespace` / `ascii_split_whitespace` compute kernels (also reachable via PyArrow `pc.utf8_split_whitespace` / `pc.ascii_split_whitespace`). Vulnerable: `apache-arrow-26.0.1` (released 2026-11-03). |
| **CVSS** | 5.3 Medium — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **CWE** | CWE-125 (Out-of-bounds Read) |

## Summary

`SplitWhitespaceUtf8Finder::Find` / `::FindReverse` (and the ASCII variants) decode the next
code point **before** checking the buffer bounds. When a run of whitespace reaches the end of
a string (forward) or the start (reverse), the loop calls `arrow::util::UTF8Decode` with
`i == end` (or `i == begin - 1`) and reads 1–4 bytes past the string buffer. For the **last
value of an Arrow array** the string-data buffer is exactly sized, so those bytes are
uninitialized heap memory: the read is a genuine out-of-bounds read whose result feeds back
into the split output (extra `""`, a stray `" "`, or a full finder failure depending on the
heap byte). Under ASan the over-read is an immediate abort.

The bug is **unreleased**: the fix (`3223556686`, PR #55771, "Fix out-of-bounds read in
utf8_split_whitespace") merged 2026-12-01, three days before this write-up, and is **not** in
the latest release `apache-arrow-26.0.1`.

## Vulnerable code (`cpp/src/arrow/compute/kernels/scalar_string_utf8.cc`, 26.0.1)

```c
bool Find(const uint8_t* begin, const uint8_t* end, ...) {
  const uint8_t* i = begin;
  while (i < end) {
    uint32_t codepoint = 0;
    *separator_begin = i;
    if (ARROW_PREDICT_FALSE(!arrow::util::UTF8Decode(&i, &codepoint))) return false;
    if (IsSpaceCharacterUnicode(codepoint)) {
      do {
        *separator_end = i;
        if (ARROW_PREDICT_FALSE(!arrow::util::UTF8Decode(&i, &codepoint)))  // <-- i may == end
          return false;
      } while (IsSpaceCharacterUnicode(codepoint) && i < end);              // check AFTER decode
      return true;
    }
  }
  return false;
}
```

The fix (commit `3223556686`) moves the bounds check ahead of the decode:

```c
      *separator_end = i;
      while (i < end) {                                  // bounds check FIRST
        if (ARROW_PREDICT_FALSE(!arrow::util::UTF8Decode(&i, &codepoint))) return false;
        if (!IsSpaceCharacterUnicode(codepoint)) break;
        *separator_end = i;
      }
      return true;
```

(`FindReverse`, and `SplitWhitespaceAsciiFinder::Find`/`FindReverse`, are fixed identically.)

## Exploit chain

1. An application calls `utf8_split_whitespace` / `ascii_split_whitespace` (directly, or via
   PyArrow/R data bindings) on attacker-influenced string data.
2. The attacker supplies a value that **ends** (forward) or **begins** (reverse) with whitespace.
3. The finder's do-while loop advances `i` past the whitespace run and calls `UTF8Decode` with
   `i == end` (forward) or `i == begin - 1` (reverse) — an out-of-bounds read of 1–4 bytes.
4. For the last value of the array the over-read hits uninitialized heap memory; the decoded
   byte(s) decide whether the split emits an extra empty string, a stray space, or aborts the
   finder, making the result non-deterministic and a coarse information channel on adjacent
   heap contents. Under bounds-checking allocators (ASan, hardened malloc) the same access
   is a crash (DoS).

## Exploitability assessment

- **Reachability:** high — the kernels are public, widely used string-compute functions with no
  required privilege and no user interaction beyond supplying the input string.
- **Confidentiality impact:** low — the leak is a coarse function of 1–4 adjacent heap bytes
  (reflected only as the presence/shape of split parts), not a direct byte read.
- **Availability impact:** low/conditional — a crash is reliable only under ASan or a strict
  allocator; with the default allocator the over-read usually lands in slack/padding.
- **Overall:** a genuine, remotely-triggerable memory-safety defect in a ubiquitous library,
  honestly rated Medium rather than a sandbox escape or RCE. It is the exact class the Arrow
  test suite now pins with `MakeArrayInExactBuffer` (the PR's new test "fails under ASAN
  without the fix").

## Run

```bash
bash run.sh        # or: python3 poc.py
```

The PoC is a line-for-line Python port of the exact 26.0.1 C++ (`SplitWhitespaceUtf8Finder`,
`SplitWhitespaceAsciiFinder`, `arrow::util::UTF8Decode`/`UTF8DecodeReverse`, and the
`StringSplitExec` split loop) driven against an instrumented buffer that records every
out-of-bounds byte read. It shows the vulnerable code reading at `index == length` (forward)
and `index == -1` (reverse) while the fixed code reads zero bytes out of bounds, and that the
utf8 split output changes with the simulated uninitialized heap byte.

Expected output ends with:

```
total OOB reads across corpus:  VULN=5  FIXED=0
OOB-READ-CONFIRMED: apache-arrow-26.0.1 utf8/ascii split-whitespace reads
past the string buffer; the Dec-1-2026 fix (3223556686) reads zero bytes OOB.
```

## References

- Fix commit: https://github.com/apache/arrow/commit/3223556686b586e54823110f625e70aea33d277c
- PR #55771 (GH-37757): "GH-37757: [C++][Compute] Fix out-of-bounds read in utf8_split_whitespace"
- Vulnerable tag: `apache-arrow-26.0.1` (commit `9e5d6978e9acf372cc989aaaf94e863fe8582c90`)
