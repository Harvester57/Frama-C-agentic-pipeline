int G;

int f(int a, int *p) {
  *p = a;
  return a + 1;
}

int main(void) {
  int r = f(4, &G);
  /*@ assert reach: r == 5 && G == 4; */
  return 0;
}
