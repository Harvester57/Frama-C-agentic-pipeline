#include <__fc_builtin.h>

int Frama_C_is_base_aligned(const void *p, size_t align);

int main(void) {
  int x = 1;
  size_t a = Frama_C_size_t_interval(0, 4);
  int r_zero = Frama_C_is_base_aligned(&x, 0);
  int r_itv = Frama_C_is_base_aligned(&x, a);
  int r_four = Frama_C_is_base_aligned(&x, 4);
  return r_zero + r_itv + r_four;
}
