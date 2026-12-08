/*@ requires x == 0.0f && \sign(x) == \Negative;
    assigns \nothing;
    ensures \result == 0;
*/
int cond_if(float x) {
  if (x) return 1;
  return 0;
}

/*@ requires x == 0.0f && \sign(x) == \Negative;
    assigns \nothing;
    ensures \result == 1;
*/
int unop_lnot(float x) {
  int b = !x;
  return b;
}

/*@ requires x == 0.0f && \sign(x) == \Negative;
    assigns \nothing;
    ensures \result == 0;
*/
int binop_land(float x, float y) {
  return x && y;
}
