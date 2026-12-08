volatile int selector;

int test_bound_wrap(void) {
  int a[10] = {0};
  unsigned i = 1;
  a[i + 4294967295u] = 7;
  /*@ check a[0] == 7; */
  return a[0];
}

int test_incr_wrap(void) {
  int a[10] = {0};
  unsigned i = 0;
  a[i] = 7;
  i--;
  /*@ check a[0] == 7; */
  return a[0];
}

int main(void) {
  int r1 = 7, r2 = 7;
  if (selector != 1) {
    r1 = test_bound_wrap();
  }
  if (selector != 2) {
    r2 = test_incr_wrap();
  }
  return (r1 == 7 && r2 == 7) ? 0 : 1;
}
