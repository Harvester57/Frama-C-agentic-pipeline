#include "__fc_builtin.h"

int main(void) {
  int x = 3;
  Frama_C_watch_value(&x, Frama_C_size_t_interval(1, 4), 3, 2);
  x = 4;
  return 0;
}
