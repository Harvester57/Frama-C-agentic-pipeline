int main(void) {
  unsigned char m[2][4] = {{0}};
  unsigned char *p = (unsigned char *)&m;
  p[5] = 7;
  if (m[1][1] == 7) {
    return 0;
  }
  return 1;
}
