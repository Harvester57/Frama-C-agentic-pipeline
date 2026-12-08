struct S {
  int a[10];
};

int g_a[10];
int g;
volatile int nd;
volatile int sel = 1;

void inc(void) {
  g++;
}

int test_copy(void) {
  struct S s = {{0}}, t;
  int i = 3;
  s.a[i] = 7;
  t = s;
  i = 5;
  int r = t.a[3];
  /*@ check r == 7; */
  return r;
}

int test_scope(void) {
  int a[10] = {0};
  int i = 3;
  a[i] = 7;
  /*@ eva_domain_scope multidim, a; */
  i = 5;
  int r = a[3];
  /*@ check r == 7; */
  return r;
}

int test_memexec(void) {
  g = 3;
  g_a[g] = 7;
  if (nd) {
    inc();
  } else {
    inc();
    int r = g_a[3];
    /*@ check r == 7; */
    return r;
  }
  return 7;
}

int main(void) {
  int ok = 1;
  if (sel) {
    if (test_copy() != 7) ok = 0;
  }
  if (sel) {
    if (test_scope() != 7) ok = 0;
  }
  if (sel) {
    if (test_memexec() != 7) ok = 0;
  }
  return ok ? 0 : 1;
}
