volatile int nondet = 1;
int outer_val = 0;

int helper(int n) {
  int v[n];
  v[0] = 99;
  return v[0];
}

int main(void) {
  int n = nondet ? 2 : 4;
  int v[n];
  v[0] = 42;
  int h = helper(n);
  outer_val = v[0] + h;
  return 0;
}
