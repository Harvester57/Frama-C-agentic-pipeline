volatile int vi = 5;
volatile int vj = 4;

int main(void) {
  int i = vi;
  int j = vj;
  if (i < 0 || i > 10 || j < 0 || j > 10) return 2;
  int *p = (int *)0 + i;
  int *q = (int *)0 + j;
  int reached = 0;
  if (p - q == 1) {
    if (i == 5) {
      reached = 1;
    }
  }
  /*@ assert reached == 0; */
  return (reached == 1) ? 0 : 1;
}
