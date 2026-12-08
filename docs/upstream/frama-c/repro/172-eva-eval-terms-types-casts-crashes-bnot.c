volatile unsigned nd;
int reached;

int main(void) {
  unsigned u = nd;
  /*@ check ctl: -(u + 0) - 1 < 0; */
  /*@ assert neg: ~(u + 0) < 0; */
  reached = 1;
  return reached + (u == 0);
}
