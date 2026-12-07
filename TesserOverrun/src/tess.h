// tess.h — minimal faithful declarations of the tesseract classes needed to
// compile the REAL vulnerable QSPLINE constructor and QLSQ accumulator.
//
// These class declarations mirror (structurally, field-for-field) the real
// tesseract 5.5.5 headers:
//   src/ccstruct/quspline.h     (QSPLINE)
//   src/ccstruct/quadlsq.h      (QLSQ)
//   src/ccstruct/quadratc.h     (QUAD_COEFFS)
// The METHOD BODIES in tess.cpp are copied VERBATIM from the 5.5.5 source
// (see per-function provenance comments). Only the drawing/plot methods
// (ScrollView/leptonica) are omitted — they are irrelevant to the bug and
// would pull in the whole leptonica/scrollview dependency tree.
#ifndef TESS_H
#define TESS_H

#include <cstdint>
#include <cstring>

namespace tesseract {

// ---- QUAD_COEFFS (src/ccstruct/quadratc.h) ----
class QUAD_COEFFS {
public:
  QUAD_COEFFS() = default;
  QUAD_COEFFS(    // constructor
      double xsq, // coefficients
      float x, float constant) {
    a = xsq;
    b = x;
    c = constant;
  }

  float y(             // evaluate
      float x) const { // at x
    return static_cast<float>((a * x + b) * x + c);
  }

  double a; // x squared
  float b;  // x
  float c;  // constant
};

// ---- QLSQ (src/ccstruct/quadlsq.h + quadlsq.cpp) ----
class QLSQ {
public:
  QLSQ() {   // constructor
    clear(); // set to zeros
  }
  void clear(); // initialize
  void add(     // add element
      double x, // coords to add
      double y);
  void fit(        // fit the given
      int degree); // return actual
  double get_a() const {
    return a;
  }
  double get_b() const {
    return b;
  }
  double get_c() const {
    return c;
  }

private:
  int32_t n;           // no of elements
  double a, b, c;      // result
  double sigx;         // sum of x
  double sigy;         // sum of y
  double sigxx;        // sum x squared
  double sigxy;        // sum of xy
  double sigyy;        // sum y squared
  long double sigxxx;  // sum x cubed
  long double sigxxy;  // sum xsquared y
  long double sigxxxx; // sum x fourth
};

// ---- QSPLINE (src/ccstruct/quspline.h) ----
class QSPLINE {
public:
  QSPLINE() { // empty constructor
    segments = 0;
    xcoords = nullptr; // everything empty
    quadratics = nullptr;
  }
  ~QSPLINE(); // destructor

  QSPLINE(                          // least squares fit (VULNERABLE ctor)
      int xstarts[],                // spline boundaries
      int segcount,                 // no of segments
      int xpts[],                   // points to fit
      int ypts[], int pointcount,   // no of pts
      int degree);                  // function

  double y(            // evaluate
      double x) const; // at x

private:
  int32_t spline_index( // evaluate
      double x          // coord to evaluate at
      ) const;

  int32_t segments;          // no of segments
  int32_t *xcoords;          // segment start coords
  QUAD_COEFFS *quadratics;   // segment quadratics
};

} // namespace tesseract

#endif // TESS_H
