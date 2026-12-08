volatile int v;
int secret, clean, mid, out_ctrl, out_ind, a[4];

/*@ assigns out_ctrl \from clean; */
void spec_ctrl(void);

/*@ assigns a[k] \from \nothing; */
void spec_lhs(int k);

/*@ assigns out_ind \from mid; */
void spec_ind(void);

int main(void) {
  secret = v;
  /*@ taint secret; */
  clean = 1;
  out_ctrl = 0;
  if (secret) {
    spec_ctrl();
  }
  /*@ check !\tainted(out_ctrl); */

  int idx = secret ? 1 : 2;
  spec_lhs(idx);
  /*@ check !\tainted(a[1]); */

  mid = 0;
  if (secret) {
    mid = 1;
  }
  spec_ind();
  /*@ check !\tainted_indirectly(out_ind); */
  /*@ check !\tainted_directly(out_ind); */

  return 0;
}
