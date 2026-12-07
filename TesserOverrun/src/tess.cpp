// tess.cpp — the REAL vulnerable/fixed tesseract code, compiled verbatim.
//
// Every function body below is copied UNCHANGED from the tesseract 5.5.5
// (2026-11-26) source tree; provenance is given per function. The single
// vulnerable line carries a compile-time switch so we can build the exact
// VULNERABLE 5.5.5 code and the FIXED (upstream commit de9252bb) code from
// one file:
//
//   zig c++ ... -DTESS_FIXED=0   -> vulnerable  (5.5.5, as shipped)
//   zig c++ ... -DTESS_FIXED=1   -> fixed      (de9252bb "Fix heap buffer
//                                    overflow in the QSPLINE constructor")
//
// The bug: in QSPLINE::QSPLINE(), for a segment that starts AFTER the last
// point, `pointindex = ptcounts[segment]` equals `pointcount`, and the first
// interpolation guard reads xpts[pointindex] / ypts[pointindex] — one element
// past the end of the caller's arrays (a heap out-of-bounds READ). Upstream
// fix adds `pointindex < pointcount` to that guard.
#include "tess.h"

namespace tesseract {

// ============================================================================
// QLSQ (src/ccstruct/quadlsq.cpp, verbatim)
// ============================================================================

// Minimum variance in least squares before backing off to a lower degree.
const long double kMinVariance = 1.0L / 1024;

// ---- QLSQ::clear (quadlsq.cpp:40-53, verbatim) ----
void QLSQ::clear() { // initialize
  a = 0.0;
  b = 0.0;
  c = 0.0;
  n = 0;      // No elements.
  sigx = 0.0; // Zero accumulators.
  sigy = 0.0;
  sigxx = 0.0;
  sigxy = 0.0;
  sigyy = 0.0;
  sigxxx = 0.0;
  sigxxy = 0.0;
  sigxxxx = 0.0;
}

// ---- QLSQ::add (quadlsq.cpp:58-70, verbatim) ----
void QLSQ::add(double x, double y) {
  n++;       // Count elements.
  sigx += x; // Update accumulators.
  sigy += y;
  sigxx += x * x;
  sigxy += x * y;
  sigyy += y * y;
  sigxxx += static_cast<long double>(x) * x * x;
  sigxxy += static_cast<long double>(x) * x * y;
  sigxxxx += static_cast<long double>(x) * x * x * x;
}

// ---- QLSQ::fit (quadlsq.cpp:86-133, verbatim) ----
void QLSQ::fit(int degree) {
  long double x_variance =
      static_cast<long double>(sigxx) * n - static_cast<long double>(sigx) * sigx;

  if (x_variance < kMinVariance * n * n || degree < 1 || n < 2) {
    // We cannot calculate b reliably so forget a and b, and just work on c.
    a = b = 0.0;
    if (n >= 1 && degree >= 0) {
      c = sigy / n;
    } else {
      c = 0.0;
    }
    return;
  }
  long double top96 = 0.0;    // Accurate top.
  long double bottom96 = 0.0; // Accurate bottom.
  long double cubevar = sigxxx * n - static_cast<long double>(sigxx) * sigx;
  long double covariance =
      static_cast<long double>(sigxy) * n - static_cast<long double>(sigx) * sigy;

  if (n >= 4 && degree >= 2) {
    top96 = cubevar * covariance;
    top96 += x_variance * (static_cast<long double>(sigxx) * sigy - sigxxy * n);

    bottom96 = cubevar * cubevar;
    bottom96 -= x_variance * (sigxxxx * n - static_cast<long double>(sigxx) * sigxx);
  }
  if (bottom96 >= kMinVariance * n * n * n * n) {
    // Denominators looking good
    a = top96 / bottom96;
    top96 = covariance - cubevar * a;
    b = top96 / x_variance;
  } else {
    // Forget a, and concentrate on b.
    a = 0.0;
    b = covariance / x_variance;
  }
  c = (sigy - a * sigxx - b * sigx) / n;
}

// ============================================================================
// QSPLINE (src/ccstruct/quspline.cpp, verbatim)
// ============================================================================

// ---- QSPLINE::QSPLINE (the VULNERABLE constructor, quspline.cpp:93-140) ----
QSPLINE::QSPLINE(               // constructor
    int xstarts[],              // spline boundaries
    int segcount,               // no of segments
    int xpts[],                 // points to fit
    int ypts[], int pointcount, // no of pts
    int degree                  // fit required
) {
  int pointindex;    /*no along text line */
  int segment;       /*segment no */
  int32_t *ptcounts; // no in each segment
  QLSQ qlsq;         /*accumulator */

  segments = segcount;
  xcoords = new int32_t[segcount + 1];
  ptcounts = new int32_t[segcount + 1];
  quadratics = new QUAD_COEFFS[segcount];
  memmove(xcoords, xstarts, (segcount + 1) * sizeof(int32_t));
  ptcounts[0] = 0; /*none in any yet */
  for (segment = 0, pointindex = 0; pointindex < pointcount; pointindex++) {
    while (segment < segcount && xpts[pointindex] >= xstarts[segment]) {
      segment++; /*try next segment */
                 /*cumulative counts */
      ptcounts[segment] = ptcounts[segment - 1];
    }
    ptcounts[segment]++; /*no in previous partition */
  }
  while (segment < segcount) {
    segment++;
    /*zero the rest */
    ptcounts[segment] = ptcounts[segment - 1];
  }

  for (segment = 0; segment < segcount; segment++) {
    qlsq.clear();
    /*first blob */
    pointindex = ptcounts[segment];
#if TESS_FIXED
    // A segment which starts after the last point has no point to
    // interpolate with.  (upstream fix, commit de9252bb)
    if (pointindex > 0 && pointindex < pointcount &&
#else
    // VULNERABLE 5.5.5: no `pointindex < pointcount` bound -> OOB read.
    if (pointindex > 0 &&
#endif
        xpts[pointindex] != xpts[pointindex - 1] &&
        xpts[pointindex] != xstarts[segment]) {
      qlsq.add(xstarts[segment],
               ypts[pointindex - 1] + (ypts[pointindex] - ypts[pointindex - 1]) *
                                          (xstarts[segment] - xpts[pointindex - 1]) /
                                          (xpts[pointindex] - xpts[pointindex - 1]));
    }
    for (; pointindex < ptcounts[segment + 1]; pointindex++) {
      qlsq.add(xpts[pointindex], ypts[pointindex]);
    }
    if (pointindex > 0 && pointindex < pointcount && xpts[pointindex] != xstarts[segment + 1]) {
      qlsq.add(xstarts[segment + 1],
               ypts[pointindex - 1] + (ypts[pointindex] - ypts[pointindex - 1]) *
                                          (xstarts[segment + 1] - xpts[pointindex - 1]) /
                                          (xpts[pointindex] - xpts[pointindex - 1]));
    }
    qlsq.fit(degree);
    quadratics[segment].a = qlsq.get_a();
    quadratics[segment].b = qlsq.get_b();
    quadratics[segment].c = qlsq.get_c();
  }
  delete[] ptcounts;
}

// ---- QSPLINE::~QSPLINE (quspline.cpp:161-164, verbatim) ----
QSPLINE::~QSPLINE() {
  delete[] xcoords;
  delete[] quadratics;
}

// ---- QSPLINE::y (quspline.cpp:238-245, verbatim) ----
double QSPLINE::y( // evaluate
    double x       // coord to evaluate at
    ) const {
  int32_t index; // segment index

  index = spline_index(x);
  return quadratics[index].y(x); // in correct segment
}

// ---- QSPLINE::spline_index (quspline.cpp:253-275, verbatim) ----
int32_t QSPLINE::spline_index( // evaluate
    double x                   // coord to evaluate at
    ) const {
  int32_t index;  // segment index
  int32_t bottom; // bottom of range
  int32_t top;    // top of range

  bottom = 0;
  top = segments;
  while (top - bottom > 1) {
    index = (top + bottom) / 2; // centre of range
    if (x >= xcoords[index]) {
      bottom = index; // new min
    } else {
      top = index; // new max
    }
  }
  return bottom;
}

} // namespace tesseract
