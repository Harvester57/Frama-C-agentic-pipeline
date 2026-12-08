#include <stdio.h>

int main(void) {
  char buf[16] = {0};
  fgets(buf, 16, stdin);
  char c0 = buf[0];
  char c1 = buf[1];
  /*@ check !\tainted(auto:c0); */
  /*@ check !\tainted(auto:c1); */
  return 0;
}
