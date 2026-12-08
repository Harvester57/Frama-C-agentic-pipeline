#include <stdlib.h>
#include <stdint.h>

volatile int nondet;
void *p;
void *orig;
int is_null = -1;

int main(void) {
  if (nondet) {
    p = calloc(SIZE_MAX / 2 + 1, 2);
  } else {
    void *b = malloc(4);
    if (!b) return 0;
    orig = b;
    p = reallocarray(b, SIZE_MAX / 2 + 1, 2);
  }
  is_null = (p == 0);
  return 0;
}
