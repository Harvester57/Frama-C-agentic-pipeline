volatile int v;
int secret, out1, out2;

void f1(void) { out1 = 1; }
void f2(void) { out1 = 2; }
int g1(void) { return 1; }
int g2(void) { return 2; }

int main(void) {
  void (*fp1)(void);
  int (*fp2)(void);

  secret = v;
  /*@ taint secret; */

  fp1 = secret ? f1 : f2;
  out1 = 0;
  fp1();
  /*@ check !\tainted(out1); */

  fp2 = secret ? g1 : g2;
  out2 = fp2();
  /*@ check !\tainted(out2); */

  return out1 + out2;
}
