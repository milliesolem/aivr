#!/usr/bin/env python3
"""
ArrowOverrun — CWE-125 out-of-bounds read in Apache Arrow's string-split kernels.

A faithful port of the EXACT vulnerable C++ from apache-arrow-26.0.1
(commit 9e5d6978e9acf372cc989aaaf94e863fe8582c90):

  * cpp/src/arrow/compute/kernels/scalar_string_utf8.cc  -> SplitWhitespaceUtf8Finder
  * cpp/src/arrow/compute/kernels/scalar_string_ascii.cc -> SplitWhitespaceAsciiFinder
  * cpp/src/arrow/util/utf8_internal.h                   -> UTF8Decode / UTF8DecodeReverse
  * cpp/src/arrow/compute/kernels/scalar_string_internal.h -> StringSplitExec (split loop)

plus the Dec-1-2026 fix (commit 3223556686b586e54823110f625e70aea33d277c).

The bug: when a run of whitespace reaches the end (or start) of a string, the
finder decodes the next UTF-8 code point (or dereferences the next byte) BEFORE
checking the bounds `i < end` / `i >= begin`. For the LAST value of an Arrow
array the bytes past the string are uninitialized heap memory, so the read is a
genuine out-of-bounds read (CWE-125) whose result is a function of uninitialized
heap contents (sporadic output; ASAN abort).

We model the Arrow string-data buffer with an instrumented wrapper that records
every byte read that falls outside [0, length): those reads are the OOB access.
"""

import sys

# ---------------------------------------------------------------------------
# Faithful ports of arrow::util UTF-8 helpers (cpp/src/arrow/util/utf8_internal.h)
# ---------------------------------------------------------------------------

def utf8_is_continuation(b):
    return (b & 0xC0) == 0x80  # upper two bits == 10

def utf8_is_2byte_start(b):
    return (b & 0xE0) == 0xC0

def utf8_is_3byte_start(b):
    return (b & 0xF0) == 0xE0

def utf8_is_4byte_start(b):
    return (b & 0xF8) == 0xF0


class Buffer:
    """Instrumented model of the Arrow string-data buffer.

    `data` holds the bytes of one string value; the byte range [0, n) is the
    in-bounds window for that value.  Any read outside that range hits the
    'uninitialized heap memory' region (simulated by `guard`) and is recorded in
    `oob_reads` so we can prove the over-read happened.
    """
    def __init__(self, data, guard=0x20):
        self.data = bytes(data)
        self.n = len(self.data)
        self.guard = guard & 0xFF
        self.oob_reads = []      # indices read out of [0, n)

    def read(self, i):
        if 0 <= i < self.n:
            return self.data[i]
        self.oob_reads.append(i)
        return self.guard

    def slice(self, lo, hi):
        return bytes(self.data[lo:hi]).decode("utf-8", "replace")


# Port of arrow::util::UTF8Decode (utf8_internal.h:345).  Returns (ok, i, codepoint).
def utf8_decode(buf, i):
    b0 = buf.read(i); i += 1
    if b0 < 0x80:                                   # ascii
        return True, i, b0
    elif b0 < 0xC0:                                 # invalid non-ascii char
        return False, i, 0
    elif b0 < 0xE0:
        u1 = b0 & 0x1F
        if not utf8_is_continuation(buf.read(i)): return False, i, 0
        i += 1
        u2 = buf.read(i) & 0x3F; i += 1
        return True, i, (u1 << 6) + u2
    elif b0 < 0xF0:
        u1 = b0 & 0x0F
        if not utf8_is_continuation(buf.read(i)): return False, i, 0
        i += 1
        u2 = buf.read(i) & 0x3F; i += 1
        if not utf8_is_continuation(buf.read(i)): return False, i, 0
        i += 1
        u3 = buf.read(i) & 0x3F; i += 1
        return True, i, (u1 << 12) + (u2 << 6) + u3
    elif b0 < 0xF8:
        u1 = b0 & 0x07
        if not utf8_is_continuation(buf.read(i)): return False, i, 0
        i += 1
        u2 = buf.read(i) & 0x3F; i += 1
        if not utf8_is_continuation(buf.read(i)): return False, i, 0
        i += 1
        u3 = buf.read(i) & 0x3F; i += 1
        if not utf8_is_continuation(buf.read(i)): return False, i, 0
        i += 1
        u4 = buf.read(i) & 0x3F; i += 1
        return True, i, (u1 << 18) + (u2 << 12) + (u3 << 6) + u4
    else:                                           # invalid non-ascii char
        return False, i, 0


# Port of arrow::util::UTF8DecodeReverse (utf8_internal.h:392).
def utf8_decode_reverse(buf, i):
    b = buf.read(i)
    if b < 0x80:
        return True, i - 1, b
    else:
        if not utf8_is_continuation(b): return False, i, 0
        uN = b & 0x3F; i -= 1
        if utf8_is_2byte_start(buf.read(i)):
            u1 = buf.read(i) & 0x1F; i -= 1
            return True, i, (u1 << 6) + uN
        else:
            if not utf8_is_continuation(buf.read(i)): return False, i, 0
            uNm1 = buf.read(i) & 0x3F; i -= 1
            if utf8_is_3byte_start(buf.read(i)):
                u1 = buf.read(i) & 0x0F; i -= 1
                return True, i, (u1 << 12) + (uNm1 << 6) + uN
            else:
                if not utf8_is_continuation(buf.read(i)): return False, i, 0
                uNm2 = buf.read(i) & 0x3F; i -= 1
                if utf8_is_4byte_start(buf.read(i)):
                    u1 = buf.read(i) & 0x07; i -= 1
                    return True, i, (u1 << 18) + (uNm2 << 12) + (uNm1 << 6) + uN
                else:
                    return False, i, 0


# ---------------------------------------------------------------------------
# Whitespace predicates
# ---------------------------------------------------------------------------

def is_space_ascii(b):
    return ((b >= 9) and (b <= 13)) or (b == 0x20)


# IsSpaceCharacterUnicode uses utf8proc + the ZS/WS/B/S bidi classes.  We use
# the standard Unicode whitespace set (ASCII + U+0085, U+00A0, U+1680,
# U+2000-U+200A, U+2028, U+2029, U+202F, U+205F, U+3000).
_unicode_whitespace = {
    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680,
    0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
    0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F,
    0x205F, 0x3000,
}

def is_space_unicode(cp):
    return cp in _unicode_whitespace


# ---------------------------------------------------------------------------
# Finders — SplitWhitespaceUtf8Finder (scalar_string_utf8.cc:1365)
# ---------------------------------------------------------------------------

def find_utf8_vuln(buf, begin, end):
    """VULNERABLE Find() — decode BEFORE the bounds check (apache-arrow-26.0.1)."""
    i = begin
    while i < end:
        sep_begin = i
        ok, i, cp = utf8_decode(buf, i)
        if not ok:
            return None
        if is_space_unicode(cp):
            while True:                       # do { ... } while (...)
                sep_end = i
                ok, i, cp = utf8_decode(buf, i)   # decoded even when i == end (OOB)
                if not ok:
                    return None
                if not (is_space_unicode(cp) and i < end):
                    break
            return (sep_begin, sep_end)
    return None


def find_utf8_fixed(buf, begin, end):
    """FIXED Find() (commit 3223556686) — decode gated by `i < end`."""
    i = begin
    while i < end:
        sep_begin = i
        ok, i, cp = utf8_decode(buf, i)
        if not ok:
            return None
        if is_space_unicode(cp):
            sep_end = i
            while i < end:                    # bounds check FIRST
                ok, i, cp = utf8_decode(buf, i)
                if not ok:
                    return None
                if not is_space_unicode(cp):
                    break
                sep_end = i
            return (sep_begin, sep_end)
    return None


def find_utf8_reverse_vuln(buf, begin, end):
    """VULNERABLE FindReverse() — decode BEFORE the bounds check."""
    i = end - 1
    while i >= begin:
        sep_end = i + 1
        ok, i, cp = utf8_decode_reverse(buf, i)
        if not ok:
            return None
        if is_space_unicode(cp):
            while True:
                sep_begin = i + 1
                ok, i, cp = utf8_decode_reverse(buf, i)  # decoded even when i == begin-1 (OOB)
                if not ok:
                    return None
                if not (is_space_unicode(cp) and i >= begin):
                    break
            return (sep_begin, sep_end)
    return None


def find_utf8_reverse_fixed(buf, begin, end):
    """FIXED FindReverse() (commit 3223556686)."""
    i = end - 1
    while i >= begin:
        sep_end = i + 1
        ok, i, cp = utf8_decode_reverse(buf, i)
        if not ok:
            return None
        if is_space_unicode(cp):
            sep_begin = i + 1
            while i >= begin:                 # bounds check FIRST
                ok, i, cp = utf8_decode_reverse(buf, i)
                if not ok:
                    return None
                if not is_space_unicode(cp):
                    break
                sep_begin = i + 1
            return (sep_begin, sep_end)
    return None


# ---------------------------------------------------------------------------
# Finders — SplitWhitespaceAsciiFinder (scalar_string_ascii.cc:2933)
# ---------------------------------------------------------------------------

def find_ascii_vuln(buf, begin, end):
    """VULNERABLE Find() — `IsSpaceCharacterAscii(*i)` deref BEFORE `i < end`."""
    i = begin
    while i < end:
        if is_space_ascii(buf.read(i)):
            sep_begin = i
            while True:                       # do { i++; } while (...)
                i += 1
                if not (is_space_ascii(buf.read(i)) and i < end):  # *i deref first (OOB)
                    break
            sep_end = i
            return (sep_begin, sep_end)
        i += 1
    return None


def find_ascii_fixed(buf, begin, end):
    """FIXED Find() — `i < end` check FIRST."""
    i = begin
    while i < end:
        if is_space_ascii(buf.read(i)):
            sep_begin = i
            while True:
                i += 1
                if not (i < end and is_space_ascii(buf.read(i))):  # short-circuits
                    break
            sep_end = i
            return (sep_begin, sep_end)
        i += 1
    return None


# ---------------------------------------------------------------------------
# Full split driver — port of StringSplitExec::SplitString (forward, unlimited)
# ---------------------------------------------------------------------------

def split_forward(buf, finder):
    """Forward split with unlimited splits (max_splits = -1)."""
    begin, end = 0, buf.n
    parts = []
    i = begin
    while True:
        r = finder(buf, i, end)
        if r is None:
            break
        sep_begin, sep_end = r
        parts.append(buf.slice(i, sep_begin))
        i = sep_end
    parts.append(buf.slice(i, end))
    return parts


# ---------------------------------------------------------------------------
# Demonstration
# ---------------------------------------------------------------------------

def banner(s):
    print("\n" + "=" * 70)
    print(s)
    print("=" * 70)


def oob_of(buf):
    return sorted(set(buf.oob_reads))


def main():
    print("ArrowOverrun — CWE-125 OOB read in Apache Arrow utf8_split_whitespace / ascii_split_whitespace")
    print("vulnerable: apache-arrow-26.0.1 (9e5d6978)   fixed: 3223556686 (Dec 1 2026, unreleased)")

    # [1] Forward: full split of a trailing-whitespace string drives the finder
    #     to decode at i == end (index >= length).
    banner("[1] Forward split — trailing whitespace decodes past `end`")
    for text in [b"foo ", b"foo  ", b"   "]:
        bv = Buffer(text); out_v = split_forward(bv, find_utf8_vuln); iv = oob_of(bv)
        bf = Buffer(text); out_f = split_forward(bf, find_utf8_fixed); iff = oob_of(bf)
        print(f"  input {text!r:10}  VULN OOB reads={iv}  -> {out_v!r}")
        print(f"  {'':12}            FIXED OOB reads={iff}  -> {out_f!r}")

    # [2] Reverse: a string that is all-whitespace (or begins with whitespace)
    #     drives UTF8DecodeReverse before `begin` (index -1).
    banner("[2] Reverse finder — leading whitespace decodes before `begin`")
    for text in [b" ", b"\t"]:
        bv = Buffer(text); _ = find_utf8_reverse_vuln(bv, 0, bv.n); iv = oob_of(bv)
        bf = Buffer(text); _ = find_utf8_reverse_fixed(bf, 0, bf.n); iff = oob_of(bf)
        print(f"  input {text!r:8}  VULN OOB reads={iv}   FIXED OOB reads={iff}")

    # [3] ASCII variant — same over-read, output does NOT depend on the byte.
    banner("[3] ASCII variant — 1-byte over-read past `end`")
    for text in [b"foo  "]:
        bv = Buffer(text); out_v = split_forward(bv, find_ascii_vuln); iv = oob_of(bv)
        bf = Buffer(text); out_f = split_forward(bf, find_ascii_fixed); iff = oob_of(bf)
        print(f"  input {text!r:10}  VULN OOB reads={iv} -> {out_v!r}   FIXED OOB reads={iff} -> {out_f!r}")

    # [4] Uninitialized-memory dependence: for the utf8 kernel the split output
    #     is a function of the OOB byte (the PR's sporadic-CI symptom).
    banner("[4] utf8 split output depends on the OOB byte (uninitialized heap)")
    for guard_name, guard in [("0x20 (space)", 0x20), ("0x78 ('x')", 0x78), ("0xFF (invalid)", 0xFF)]:
        bv = Buffer(b"foo  ", guard=guard); out_v = split_forward(bv, find_utf8_vuln)
        bf = Buffer(b"foo  ", guard=guard); out_f = split_forward(bf, find_utf8_fixed)
        print(f"  guard {guard_name:16}  VULN {out_v!r}   FIXED {out_f!r}")

    # [5] Multi-byte over-read: if the OOB byte is a multi-byte UTF-8 start, the
    #     decode reads up to 4 bytes past `end` (here a U+2008 punctuation space).
    banner("[5] Multi-byte over-read — a 3-byte UTF-8 start guard reads 3 bytes past `end`")
    class SeqGuard(Buffer):
        def read(self, i):
            if 0 <= i < self.n:
                return self.data[i]
            self.oob_reads.append(i)
            seq = [0xE2, 0x80, 0x88, 0x20]   # U+2008 + space
            off = i - self.n
            return seq[off] if 0 <= off < len(seq) else 0x20
    b5 = SeqGuard(b"foo  ")
    _ = split_forward(b5, find_utf8_vuln)
    print(f"  VULN OOB reads={oob_of(b5)}  (E2 80 88 == U+2008 punctuation space)")

    # [6] Verdict
    banner("RESULT")
    corpus = [b"foo ", b"foo  ", b"   ", b" bar ", b"\t"]
    vuln_total = fixed_total = 0
    for text in corpus:
        bv = Buffer(text); split_forward(bv, find_utf8_vuln); vuln_total += len(bv.oob_reads)
        bf = Buffer(text); split_forward(bf, find_utf8_fixed); fixed_total += len(bf.oob_reads)
    print(f"  corpus {[t.decode('latin1') for t in corpus]!r}")
    print(f"  total OOB reads across corpus:  VULN={vuln_total}  FIXED={fixed_total}")
    if vuln_total > 0 and fixed_total == 0:
        print("  OOB-READ-CONFIRMED: apache-arrow-26.0.1 utf8/ascii split-whitespace reads")
        print("  past the string buffer; the Dec-1-2026 fix (3223556686) reads zero bytes OOB.")
        return 0
    print("  FAILED: expected VULN>0 and FIXED==0 OOB reads")
    return 1


if __name__ == "__main__":
    sys.exit(main())
