#include <mthread.h>
volatile int cond;
int g = 0;

void *w1(void *arg) {
  (void)arg;
  g = 42;
  return 0;
}

void *w2(void *arg) {
  (void)arg;
  return 0;
}

int main(void) {
  void *(*fn)(void *) = cond ? w1 : w2;
  int t = Frama_C_thread_create("w", fn, (void *)0);
  Frama_C_thread_start(t);
  int r = g;
  /*@ assert r == 0; */
  return r;
}
