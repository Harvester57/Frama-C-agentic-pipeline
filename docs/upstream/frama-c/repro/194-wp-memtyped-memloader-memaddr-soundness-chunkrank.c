/*@ requires \valid(p) && \valid(q) && \separated(p, q);
    requires *p == 1 && *q == 2.0f;
    assigns *p, *q;
    ensures *p == 1 && *q == 2.0f;
*/
void f(unsigned __int128 *p, float *q) {
  *p = 1;
  *q = 2.0f;
}
