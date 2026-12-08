int a[10];
int b[10];

int main(void) {
  int j = 2;
  a[&b[j] - &b[0]] = 7;
  j = 5;
  int x = a[&b[j] - &b[0]];
  /*@ check x == 0; */
  return x;
}
