struct S { int n; int a[0]; };

int f(int i) {
  struct S s;
  s.n = 0;
  s.a[i] = 1;
  return s.a[i];
}

int g(int i) {
  int a[0];
  return a[i];
}

int ctrl(struct S *p, int i) { return p->a[i]; }
