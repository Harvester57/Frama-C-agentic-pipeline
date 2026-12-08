int b[10];

int main(void) {
  int a[10] = {0};
  int *p = &b[3];
  int i = 2;
  a[i + (p - b)] = 7;
  i = 1;
  return a[5] == 7 ? 0 : 1;
}
