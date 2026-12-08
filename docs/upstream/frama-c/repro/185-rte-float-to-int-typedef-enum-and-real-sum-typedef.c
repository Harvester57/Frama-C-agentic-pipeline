#include <stdint.h>

typedef int myint;

myint f1(double d) { return (myint)d; }
int32_t f2(double d) { int32_t x = d; return x; }
uint8_t f3(float d) { return (uint8_t)d; }
int ctrl(double d) { return (int)d; }
