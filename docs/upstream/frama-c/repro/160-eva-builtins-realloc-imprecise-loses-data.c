#include <stdlib.h>

int res = 0;
int reached = 0;

int main(void) {
  int *p = malloc(sizeof(int));
  if (!p) return 0;
  *p = 42;
  //@ eva_allocate imprecise;
  int *q = realloc(p, 2 * sizeof(int));
  if (!q) {
    free(p);
    return 0;
  }
  res = *q;
  reached = 1;
  free(q);
  return 0;
}
