volatile int v;
int out_diff;

void f(int n, int *p) {
  int x = v ? 1 : 2;
  int y = x;
  if (n > 0) {
    f(n - 1, &x);
    out_diff = x - y;
    /*@ check out_diff != 0; */
  } else {
    *p = 99;
  }
}

int main(void) {
  int dummy = 0;
  f(1, &dummy);
  return out_diff == 0;
}
