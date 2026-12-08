volatile int v;
int secret, x, y;

int main(void) {
  secret = v;
  /*@ taint secret; */
  x = 0;
  y = 0;
  int *p = &x;
  if (secret) {
    p = &y;
  }
  *p = 42;
  /*@ check c_x: !\tainted(x); */
  /*@ check c_y: !\tainted(y); */
  return 0;
}
