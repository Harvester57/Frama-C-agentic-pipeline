#include "__fc_builtin.h"

int main(void) {
  int count = Frama_C_interval(0, 1000);
  if (count * 4 <= 100) {
    Frama_C_show_each_bounds(count);
    //@ check count <= 25;
  }

  int a = Frama_C_interval(-100, 100);
  int b = Frama_C_interval(-3, 3);
  if (a * b == 12) {
    Frama_C_show_each_straddle(a, b);
    //@ check -12 <= a && a <= 12;
  }

  int p = Frama_C_interval(0, 1000000);
  int q = Frama_C_interval(10000, 20000);
  int r = p * q;
  Frama_C_show_each_post_alarm(p, q, r);
  //@ check p <= 214748;

  unsigned int u = Frama_C_unsigned_int_interval(0, 1000);
  if (u * 4u <= 100u) {
    Frama_C_show_each_unsigned_bounded(u);
    //@ check u <= 25u;
  }

  return 0;
}
