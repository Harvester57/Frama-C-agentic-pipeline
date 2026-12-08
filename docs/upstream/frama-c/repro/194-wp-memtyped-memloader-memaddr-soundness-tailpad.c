struct Inner { int a; char b; };
struct O1 { struct Inner in1; char c; };
struct O2 { int a; char b; char c; };

/*@ assigns \nothing;
    ensures \result == 4;
*/
char f(void) {
  struct O1 o1;
  o1.in1.a = 1;
  o1.in1.b = 2;
  o1.c = 7;
  ((struct O2 *)&o1)->c = 4;
  return o1.c;
}
