volatile int nd = 1;
double w, t, r;

int main(void) {
  double a = nd ? 1.0 : -1.0;
  w = a * -0.0;
  t = a * -(-0.0);
  if (a > 0) {
    r = 1.0 / t;
    /*@ assert pos_inf: r > 0; */
  }
  return 0;
}
