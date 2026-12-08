volatile int nd;

int f_mul(int y) { return 0 * (y / 0); }
int f_shl(int y) { return 0 << (y - 1); }
int f_and(int y) { return 0 & (y % 0); }
int f_land(int y) { return (y / 0) && 0; }
int f_lor(int y) { return (y / 0) || 1; }

int main(void) {
  int r = 0;
  if (nd) r = f_mul(nd);
  if (nd) r = f_shl(0);
  if (nd) r = f_and(nd);
  if (nd) r = f_land(nd);
  if (nd) r = f_lor(nd);
  return r;
}
