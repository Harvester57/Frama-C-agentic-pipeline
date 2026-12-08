/*@ requires 340282346638528859811704183484516925440.0 < (real)d;
    requires (real)d < 340282356779733661637539395458142568448.0;
    assigns \nothing;
    ensures \false;
*/
float overflow_gap_false(double d) {
  float r = (float)d;
  /*@ assert \is_finite(r); */
  /*@ assert \is_plus_infinity(r); */
  return r;
}

/*@ requires x == 0.0f && \sign(x) == \Negative;
    requires y == 0.0f && \sign(y) == \Positive;
    assigns \nothing;
    ensures \false;
*/
void neg_zero_cast_false(float x, float y) {
  double dx = (double)x;
  double dy = (double)y;
  /*@ assert (real)x == (real)y; */
  /*@ assert \sign(dx) == \Negative && \sign(dy) == \Positive; */
}

/*@ requires \is_NaN(x);
    assigns \nothing;
    ensures !\is_NaN(\result);
*/
double nan_cast_not_nan(float x) {
  return (double)x;
}
