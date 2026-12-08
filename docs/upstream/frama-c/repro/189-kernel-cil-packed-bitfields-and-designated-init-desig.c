struct I { int a; int b[3]; };
struct P { int x; int y; };
struct Q { struct P p; int z; };

struct I g1 = { .b[1] = 5, .b = { 7 } };
struct Q g2 = { .p.y = 4, .p = { 1 } };
int g3[2][2] = { [0][1] = 6, [0] = { 2 } };

int main(void) {
  struct I l1 = { .b[1] = 5, .b = { 7 } };
  int g1b0 = g1.b[0];
  int g1b1 = g1.b[1];
  int g2py = g2.p.y;
  int g3_01 = g3[0][1];
  int l1b1 = l1.b[1];
  /*@ check ok: g1b0 == 7 && g1b1 == 0 && g2py == 0 && g3_01 == 0 && l1b1 == 0; */
  return (g1b0 == 7 && g1b1 == 0 && g2py == 0 && g3_01 == 0 && l1b1 == 0) ? 0 : 1;
}
