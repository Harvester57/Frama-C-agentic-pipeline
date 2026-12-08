/*@ assigns \nothing;
    ensures \result == 1;
*/
int f(void) {
  int x = 1;
  *(unsigned int *)&x = 2;
  return x;
}
