volatile int v;
int secret, out;

int main(void) {
  secret = v;
  /*@ taint secret; */
  out = v ? 0 : 1;
  while (v) {
    if (v) {
      out = 1;
    }
    if (secret) {
      break;
    }
  }
  /*@ check !\tainted(out); */
  return out;
}
