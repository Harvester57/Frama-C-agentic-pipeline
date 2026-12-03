#include <math.h>

volatile int v;

int main(void) {
  double d1 = v ? -INFINITY : 0.0;
  if ((float)d1 <= -1.0f) {
    /*@ check d1 != -INFINITY; */
    if (d1 == -INFINITY) {
      int *p = 0;
      *p = 1;
    }
  }

  double d2 = v ? INFINITY : 0.0;
  if ((float)d2 >= 1.0f) {
    /*@ check d2 != INFINITY; */
    if (d2 == INFINITY) {
      int *q = 0;
      *q = 1;
    }
  }

  return 0;
}
