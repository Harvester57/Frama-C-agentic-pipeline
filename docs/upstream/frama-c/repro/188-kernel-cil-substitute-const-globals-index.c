const int tab[3] = { 10, 20, 30 };
const int m2[2][2] = { { 1, 2 }, { 3, 4 } };
volatile int nd;

int oob(void) { return tab[5]; }

int main(void) {
  int j = 1;
  int a = tab[j];
  int c = m2[1][j];
  /*@ check ok: a == 20 && c == 4; */
  if (nd) return oob();
  return (a == 20 && c == 4) ? 0 : 1;
}
