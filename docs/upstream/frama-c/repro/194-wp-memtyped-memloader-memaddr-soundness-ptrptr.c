/*@ assigns \nothing;
    ensures \result == 1;
*/
int f(void) {
  int x = 1;
  int *p = &x;
  char **qq = (char **)&p;
  **qq = 0;
  return x;
}
