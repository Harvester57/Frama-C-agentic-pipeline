#include <errno.h>
#include <stdlib.h>

void *aligned_alloc(size_t alignment, size_t size) {
  return (void *)1;
}

void *call_invalid_align(void) {
  return aligned_alloc(3, 16);
}
