#include "__fc_builtin.h"

extern void Frama_C_builtin_split(long long v, long long card);

int main(void) {
  int x = Frama_C_interval(0, 3);
  Frama_C_builtin_split(x, 0x4000000000000000LL);
  Frama_C_show_each_x(x);
  return 0;
}
