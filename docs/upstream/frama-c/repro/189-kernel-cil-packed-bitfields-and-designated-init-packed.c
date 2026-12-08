#include <stddef.h>

struct __attribute__((packed)) P1 { char a; int : 0; char b; };
struct __attribute__((packed)) P2 { char a : 3; long long : 0; char b; };
struct __attribute__((packed)) P3 { unsigned char a : 7; unsigned b : 31; unsigned char c : 2; };

struct P1 g1;
struct P3 g3;

int main(void) {
  g1.b = 7;
  g3.c = 3;
  size_t sz1 = sizeof(struct P1);
  size_t ob1 = offsetof(struct P1, b);
  size_t sz2 = sizeof(struct P2);
  size_t ob2 = offsetof(struct P2, b);
  size_t sz3 = sizeof(struct P3);
  unsigned char byte1 = ((unsigned char *)&g1)[1];
  unsigned char c3 = ((unsigned char *)&g3)[4] >> 6;
  /*@ check ok: sz1 == 5 && ob1 == 4 && sz2 == 9 && ob2 == 8 && sz3 == 5 && byte1 == 0 && c3 == 3; */
  return (sz1 == 5 && ob1 == 4 && sz2 == 9 && ob2 == 8 && sz3 == 5 && byte1 == 0 && c3 == 3) ? 0 : 1;
}
