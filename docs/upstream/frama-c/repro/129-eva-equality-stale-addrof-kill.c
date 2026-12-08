struct S { int x; int y; };
volatile int v;

int test_addr_index(void) {
  int a[4] = {10, 20, 30, 40};
  int i = v ? 0 : 1;
  int *p = &a[i];
  i = i + 1;
  int *q = &a[i];
  int eq = (p == q);
  /*@ check eq == 0; */
  return eq;
}

int test_addr_field(void) {
  struct S s1 = {1, 2}, s2 = {3, 4}, s3 = {5, 6};
  struct S *ptr = v ? &s1 : &s2;
  int *p = &ptr->y;
  ptr = &s3;
  int *q = &ptr->y;
  int eq = (p == q);
  /*@ check eq == 0; */
  return eq;
}

int test_startof(void) {
  int m[3][2] = {{1, 2}, {3, 4}, {5, 6}};
  int i = v ? 0 : 1;
  int *p = m[i];
  i = i + 1;
  int *q = m[i];
  int eq = (p == q);
  /*@ check eq == 0; */
  return eq;
}

int main(void) {
  if (v == 0) return test_addr_index();
  if (v == 1) return test_addr_field();
  return test_startof();
}
