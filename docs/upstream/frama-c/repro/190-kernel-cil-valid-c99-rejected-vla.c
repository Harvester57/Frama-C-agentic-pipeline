int calls;

int f(void) { calls++; return 3; }

int main(void) {
  unsigned long s = sizeof(int[f()]);
  return (s == 3 * sizeof(int) && calls == 1) ? 0 : 1;
}
