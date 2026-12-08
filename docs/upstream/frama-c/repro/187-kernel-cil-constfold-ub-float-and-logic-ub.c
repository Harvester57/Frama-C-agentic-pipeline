#include <limits.h>

volatile int nd;

int f_add(void) { return INT_MAX + 1; }
int f_div(void) { return INT_MIN / -1; }
int f_mod(void) { return INT_MIN % -1; }
int f_shl(void) { return 1 << 31; }
int f_neg(void) { return -INT_MIN; }
int f_shl_neg(void) { return -1 << 1; }

int main(void) {
  int r = 0;
  if (nd) r = f_add();
  if (nd) r = f_div();
  if (nd) r = f_mod();
  if (nd) r = f_shl();
  if (nd) r = f_neg();
  if (nd) r = f_shl_neg();
  return r;
}
