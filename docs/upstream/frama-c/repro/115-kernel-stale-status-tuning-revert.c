#ifdef REPRO_CONCRETE
#include <stdio.h>
static int nondet = 3;
#else
volatile int nondet;
#endif
int g;

void f(int x) {
  int i = x;
#ifdef REPRO_CONCRETE
  if (!(i != 3)) printf("concrete: assertion i != 3 fails in f for x = %d\n", x);
#endif
  /*@ assert i != 3; */
  g = i;
}

void m1(void) {
  g = 1;
}

void m2(void) {
  int v = nondet;
  if (v >= 0 && v <= 5)
    f(v);
}

#ifdef REPRO_CONCRETE
int main(void) { m2(); return 0; }
#endif
