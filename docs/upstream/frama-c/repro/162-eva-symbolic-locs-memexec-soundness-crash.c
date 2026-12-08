volatile int nd;
int *t[2];
int *g;
int i;

void f(void) {
  *g = 1;
}

int test_stale_reuse(void) {
  int x = 0, y = 0;
  i = nd ? 0 : 1;
  g = &x;
  t[0] = 0;
  t[1] = 0;
  t[i] = &x;
  f();
  t[0] = &y;
  t[1] = &y;
  f();
  int *r = t[i];
  int ok = (r == &y);
  /*@ check ok == 1; */
  return ok;
}

int test_merge_crash(void) {
  int x = 0, y = 0;
  i = nd ? 0 : 1;
  g = &x;
  t[0] = 0;
  t[1] = 0;
  t[i] = &x;
  f();
  t[i] = &y;
  f();
  int *r = t[i];
  int ok = (r == &y);
  /*@ check ok == 1; */
  return ok;
}

int main(void) {
  if (nd) return !test_stale_reuse();
  return !test_merge_crash();
}
