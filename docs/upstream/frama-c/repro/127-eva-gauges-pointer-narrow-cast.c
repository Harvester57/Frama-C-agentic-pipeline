#include <stdint.h>

char a[16];

int main(void) {
  char *p = a + 3;
  unsigned char e = (unsigned char)(uintptr_t)p;
  unsigned long u = e;
  int eq = (u == (uintptr_t)p);
  /*@ check eq == 1; */
  if (eq) {
    return 1;
  } else {
    return 0;
  }
}
