volatile unsigned int nondet;

int main(void) {
  unsigned int s1 = (nondet & 0x00FF00FFu) | 0xAA005500u;
  unsigned int s2 = s1 >> 8;
  /*@ assert s2 % 256 == 0x55u; */
  unsigned char s3 = (unsigned char)s2;
  /*@ assert s3 == 0x55; */

  unsigned int a1 = (nondet & 0xFF0000FFu) | 0x00550000u;
  unsigned int a2 = a1 << 8;
  unsigned int a3 = a2 >> 24;
  /*@ assert a3 == 0x55u; */

  return (s3 == 0x55 && a3 == 0x55u && s2 % 256u == 0x55u) ? 0 : 1;
}
