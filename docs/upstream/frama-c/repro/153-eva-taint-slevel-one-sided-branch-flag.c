volatile int v;
int secret, x;

int main(void) {
  secret = v;
  /*@ taint secret; */
  x = 0;
  int flag = 0;
  if (secret) {
    flag = 1;
  }
  if (flag == 0) {
    x = 42;
  }
  /*@ check c_x: !\tainted(x); */
  return 0;
}
