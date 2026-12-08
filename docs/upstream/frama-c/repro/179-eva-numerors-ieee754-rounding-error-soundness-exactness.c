#include "__fc_builtin.h"

int main(void) {
  double a = 0.1;
  float f = 0.1f;
  double b = (double)f;
  double r = a - b;
  double s = 1e10 + r;
  Frama_C_domain_show_each(r, s);
  return 0;
}
