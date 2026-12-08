#include <stdint.h>

struct S8 {
  unsigned int a : 4;
  unsigned int b : 8;
  unsigned int c : 4;
};

struct S7 {
  unsigned int a : 4;
  unsigned int b : 7;
  unsigned int c : 5;
};

volatile unsigned int k;

int main(void) {
  union {
    struct S8 s;
    uint8_t bytes[512];
  } u8 = { .bytes = {0} };
  u8.s.b = 0xffu;
  unsigned int idx = k;
  if (idx <= 250u) {
    u8.bytes[2u * idx] = 0;
  }
  unsigned int v8 = u8.s.b;
  /*@ assert v8 == 0u || v8 == 255u; */

  union {
    struct S7 s;
    uint8_t bytes[512];
  } u7 = { .bytes = {0} };
  u7.s.b = 0x7fu;
  if (idx <= 250u) {
    u7.bytes[2u * idx] = 0;
  }
  unsigned int v7 = u7.s.b;
  /*@ assert v7 == 0u || v7 == 127u; */

  return (v8 == 240u && v7 == 112u) ? 0 : 1;
}
