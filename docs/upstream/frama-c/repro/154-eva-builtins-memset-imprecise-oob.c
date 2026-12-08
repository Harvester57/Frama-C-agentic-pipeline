#include <string.h>
#include <__fc_builtin.h>

int reached_a = 0;
int reached_b = 0;

int test_partial_oob(void) {
  char b[2] = {1, 2};
  size_t n = Frama_C_size_t_interval(2, 4);
  memset(b, 0, n);
  reached_a = 1;
  return b[0] + reached_a;
}

int test_zero_len_end(void) {
  char b[2] = {1, 2};
  size_t n = Frama_C_size_t_interval(0, 4);
  memset(b + 2, 0, n);
  reached_b = 1;
  return reached_b;
}

volatile int v;

int main(void) {
  if (v) return test_partial_oob();
  return test_zero_len_end();
}
