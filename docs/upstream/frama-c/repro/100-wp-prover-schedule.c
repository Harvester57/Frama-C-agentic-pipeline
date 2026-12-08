/* Minimal self-contained C/ACSL demo for -wp-prover-schedule. */

/*@ axiomatic Hard {
      logic integer f(integer x);
      axiom ax_add:
        \forall integer x, y; f(x + y) == f(x) + f(y) + x * y;
    }
*/

/*@ requires 0 <= a <= 100 && 0 <= b <= 100;
    ensures \result == a * a + 2 * a * b + b * b;
*/
int provable_quad(int a, int b) {
  int s = a + b;
  return s * s;
}

/*@ ensures x >= 0 && y < 0 ==> (x / y) <= 0;
    ensures x <= 0 && y < 0 ==> (x / y) >= 0;
*/
void provable_div_sign(int x, int y) {
  (void)x;
  (void)y;
}

/*@ requires x >= 0;
    ensures \result == 42;
*/
int unprovable_const(int x) {
  return x;
}

/*@ requires x > 0 && y > 0;
    ensures f(x * y) == f(x) * f(y);
*/
int hard_axiom_timeout(int x, int y) {
  return x + y;
}
