struct S { int a[2][3]; };

/*@ requires \valid(p);
    requires p->a[0][1] == 1 && p->a[1][0] == 2;
    assigns \nothing;
    ensures \result == 2;
*/
int f(struct S *p) {
  struct S s = *p;
  /*@ assert s.a[0][1] == 2; */
  return s.a[0][1];
}
