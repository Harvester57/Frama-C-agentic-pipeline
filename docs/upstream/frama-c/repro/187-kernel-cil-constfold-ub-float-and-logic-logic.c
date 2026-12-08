int y = 9;

int main(void) {
  int a = ((y * 0 + 5) && 7) & 3;
  int b = (y * 0 || 80) * 1;
  int c = ((y & 0) + 2 && 4) == 1;
  /*@ check ok: a == 1 && b == 1 && c == 1; */
  return (a == 1 && b == 1 && c == 1) ? 0 : 1;
}
