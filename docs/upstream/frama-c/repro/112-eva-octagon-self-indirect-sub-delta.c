volatile int cond;

int main(void) {
  int a[4] = {0, 2, 0, 0};
  if (cond) {
    a[0] = 1;
  }
  int z = a[a[0]];
  a[a[0]] = a[a[0]] + 1;
  int diff = a[a[0]] - z;
  /*@ assert diff == 1; */
  return (diff == 2) ? 0 : 1;
}
