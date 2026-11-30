#include "__fc_builtin.h"

int main(void) {
  int n = Frama_C_interval(0, 31);
  int r = 1 << n;
  Frama_C_show_each_shift_count(n, r);
  //@ check n <= 30;

  int x = Frama_C_interval(0, 100);
  if ((x << 2) == 12) {
    Frama_C_show_each_signed_eq(x);
    //@ check x == 3;
  }

  int y = Frama_C_interval(1, 100);
  int k = Frama_C_interval(0, 3);
  if ((y << k) == 5) {
    Frama_C_show_each_non_divisible(y, k);
    //@ check y == 5 && k == 0;
  }

  unsigned int u = Frama_C_unsigned_int_interval(0, 100);
  if ((u << 2) <= 20u) {
    Frama_C_show_each_unsigned_no_wrap(u);
    //@ check u <= 5;
  }

  unsigned int w = Frama_C_unsigned_int_interval(0, 0x80000001u);
  if ((w << 1) == 2u) {
    Frama_C_show_each_unsigned_wrap(w);
    //@ check w == 1 || w == 0x80000001u;
  }

  return 0;
}
