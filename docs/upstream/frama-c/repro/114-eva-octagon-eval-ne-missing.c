volatile int vx;

int main(void) {
  int x = vx;
  if (x < 0 || x > 10) return 0;
  int y = x + 1;
  int z = x;
  int ne_true = (x != y);
  int ne_false = (x != z);
  /*@ check ne_true == 1; */
  /*@ check ne_false == 0; */
  return ne_true + ne_false;
}
