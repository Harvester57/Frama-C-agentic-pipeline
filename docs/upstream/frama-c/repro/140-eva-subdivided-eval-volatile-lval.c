volatile unsigned char v_uc;
volatile int v_int;
volatile double v_dbl;

int main(void) {
  int r0 = v_uc - v_uc;
  /*@ check r0 == 0; */
  int r1 = v_int - v_int;
  int r3 = v_int * (1 - v_int);
  double d1 = v_dbl - v_dbl;
  return r0 + (r1 == 0) + (r3 == 0) + (d1 == 0.0) - 3;
}
