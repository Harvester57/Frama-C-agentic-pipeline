#include <stdint.h>

int main(void) {
  char *p = (char *)16;
  for (int i = 0; i < 300; i++) {
    p -= 1;
  }
  if ((uintptr_t)p > 100) {
    return 0;
  } else {
    return 1;
  }
}
