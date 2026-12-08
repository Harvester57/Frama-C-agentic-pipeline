int a[3][4];

/*@ assigns a[0][0];
    ensures \valid(a[2] + (0..11));
*/
void f(void) {
  a[0][0] = 0;
}
