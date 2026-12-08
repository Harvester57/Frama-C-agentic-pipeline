#include <math.h>
#include "__fc_builtin.h"

int main(void) {
  double x = NAN;
  double y = Frama_C_double_interval(0.0, 1.0);
  double r1 = pow(x, y);
  Frama_C_show_each_pow_nan_y(r1);
  if (r1 == 1.0) {
    Frama_C_show_each_one1(r1);
  }
  double base = Frama_C_double_interval(0.5, 1.0);
  double r2 = pow(base, x);
  Frama_C_show_each_pow_x_nan(r2);
  if (r2 == 1.0) {
    Frama_C_show_each_one2(r2);
  }
  return 0;
}
