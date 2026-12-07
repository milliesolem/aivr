# TesserOverrun — tesseract QSPLINE heap out-of-bounds read (0-day, unreleased fix)

| | |
|---|---|
| **Product + version** | tesseract 5.5.5 (2026-11-26, latest release) — `src/ccstruct/quspline.cpp` `QSPLINE::QSPLINE()` |
| **CVSS** | 5.3 MEDIUM `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L` |
| **CWE** | CWE-125 (out-of-bounds read) |

**Fix commit:** [`de9252bb59a803c7f01d7a4ffa5b99235bfe17dd`](https://github.com/tesseract-ocr/tesseract/commit/de9252bb59a803c7f01d7a4ffa5b99235bfe17dd)
(2026-12-01, *"Fix heap buffer overflow in the QSPLINE constructor"*) — **UNRELEASED**. The latest
release tag `5.5.5` (2026-11-26) predates the fix; no released version contains it (verified by
grepping the `5.5.5` tag source, which still lacks the `pointindex < pointcount` guard).

Discovered by **OSS-Fuzz** (issue 591595917, `fuzzer-raw-image`). Reported by Xint.io-class fuzzing.

## Vulnerability

`QSPLINE::QSPLINE()` fits a quadratic spline to the points of a detected text line. It partitions
the points into segments using a cumulative count `ptcounts[]`, then for each segment it optionally
adds an *interpolated* point at the segment boundary. For a segment that starts **after** the last
point, `pointindex = ptcounts[segment]` equals `pointcount`, and the first interpolation guard reads
`xpts[pointindex]` / `ypts[pointindex]` — **one element past the end of the caller's arrays**:

```c
for (segment = 0; segment < segcount; segment++) {
    qlsq.clear();
    pointindex = ptcounts[segment];
    // VULNERABLE: missing `pointindex < pointcount` bound.
    if (pointindex > 0 && xpts[pointindex] != xpts[pointindex - 1] &&
        xpts[pointindex] != xstarts[segment]) {
      qlsq.add(xstarts[segment],
               ypts[pointindex - 1] + (ypts[pointindex] - ypts[pointindex - 1]) *
                                          (xstarts[segment] - xpts[pointindex - 1]) /
                                          (xpts[pointindex] - xpts[pointindex - 1]));
    }
    ...
```

The fix adds the guard:
```c
    if (pointindex > 0 && pointindex < pointcount &&
        xpts[pointindex] != xpts[pointindex - 1] && ...)
```

The trigger is mundane: `segment_spline()` rounds the mean of **negative** x coordinates *up*,
so a line whose last two points sit at `x = -22` produces a final segment from `x = -21` to
`x = -21` — a segment with no points. OSS-Fuzz hit this with a raw image.

## Exploit chain

1. An application runs tesseract (legacy engine, the default build) on an attacker-supplied image.
2. Layout analysis `Textord::find_textlines()` → `make_first_baseline()` / `partition_line()` →
   `segment_spline()` produces `xstarts`/`segments` whose last segment is empty (starts after the
   last point).
3. `row->baseline = QSPLINE(xstarts, segments, &xcoords[0], &ycoords[0], pointcount, degree)`
   (`src/textord/oldbasel.cpp:385`).
4. In the constructor, `xpts[pointcount]`/`ypts[pointcount]` are read out of bounds and folded into
   the least-squares fit → corrupted baseline / wrong OCR output, plus a genuine heap over-read
   (ASan reports `heap-buffer-overflow READ of size 4`).

## PoC

`src/tess.cpp` contains the **real** tesseract 5.5.5 `QSPLINE` constructor and `QLSQ` accumulator,
copied verbatim (provenance per function). `src/poc.cpp` drives it with the exact OSS-Fuzz /
upstream-regression inputs. A "canary" occupies the slot one past `pointcount`; the PoC shows the
spline value at `x=-21` **depends on that canary** in the vulnerable build (out-of-bounds read) but
not in the fixed build.

```
bash run.sh
```

Expected:
- **VULNERABLE (5.5.5):** `canary=+1000 -> y(-21) = -154.0`, `canary=-1000 -> y(-21) = -155.0` → `OOB-READ-CONFIRMED`.
- **FIXED (de9252bb):** `y(-21) = 0.0` for both → `NO-OOB-READ`.

## Exploitability assessment (honest threat model)

- **Preconditions:** the target must run tesseract with the legacy engine on a *crafted* image.
  Legacy is compiled in by default (`--disable-legacy` is an opt-out); LSTM-only builds are unaffected.
- **Impact is a read, not a write.** 4 bytes of adjacent heap are read and folded into a spline
  coefficient. Consequences: (a) wrong OCR output for the affected line (integrity), (b) a narrow
  information disclosure — the out-of-bounds bytes influence the spline and can, in principle, be
  inferred from OCR output, and (c) a crash only if the read lands on an unmapped page (requires
  heap grooming; ASan proves the OOB read, not a deterministically-remote crash). This is not a
  remote code-execution primitive.
- **Severity is honestly bounded at MEDIUM** (5.3). If a deployment exposes OCR to untrusted users
  as a service (`AV:N/UI:N`), the same vector scores 5.9.

### Self-critique (three ways this might NOT fire — each checked against source)

1. **The legacy path isn't reached by default.** *Checked:* OSS-Fuzz found it with the default
   `fuzzer-raw-image` harness, and the stack trace reaches `Textord::find_textlines()`
   (`src/textord/oldbasel.cpp`), so a stock build reaches it. LSTM-only builds (`DISABLED_LEGACY_ENGINE`)
   would not — noted above.
2. **The guard's `pointindex < pointcount` only changes output, not memory safety.** *Checked:*
   it is a genuine CWE-125 — ASan reports `heap-buffer-overflow READ of size 4` at
   `quspline.cpp:106`, i.e. a real out-of-bounds heap access, not merely an arithmetic quirk.
3. **The "canary" trick reads an in-bounds element of my test array, not real heap.** *Checked:*
   the canary occupies the exact index the constructor treats as out-of-bounds (`pointcount`); the
   logical array the function consumes has `pointcount` elements. The PoC proves the constructor
   reads index `pointcount` (one past the caller's data) by showing its output tracks that slot —
   the same differential the upstream regression test (`quspline_test.cc`, `SegmentAfterLastPoint`)
   uses. Under a real `pointcount`-sized allocation + ASan this is the reported heap overflow.
