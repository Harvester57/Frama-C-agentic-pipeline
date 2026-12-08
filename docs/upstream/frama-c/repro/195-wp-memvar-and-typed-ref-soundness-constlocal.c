/*@ assigns \nothing; */
void f(void) {
  const int x = 1;
  const int *p = &x;
  /*@ check writable_x: \valid(&x); */
  /*@ check readonly_p: !\valid(p); */
}
