enum { Q1 = (long long)(float)18014399583223809LL == 18014400656965632LL };
float g = (float)18014399583223809LL;

int main(void) {
  int q = Q1;
  float f = g;
  /*@ check q_ok: q == 1; */
  /*@ check f_ok: f == 0x1.000002p+54f; */
  return (q == 1 && f == 0x1.000002p+54f) ? 0 : 1;
}
