volatile int v;
int dummy;
int out_d;

void f(int n, int a, int b, int *p) {
  if (a == b) {
    if (n > 0) {
      f(n - 1, a, b, &a);
      out_d = a - b;
      /*@ assert d_ge_97: out_d >= 97; */
    } else {
      *p = 99;
    }
  }
}

int main(void) {
  int t = v ? 1 : 2;
  f(1, t, t, &dummy);
  return out_d < 97;
}
