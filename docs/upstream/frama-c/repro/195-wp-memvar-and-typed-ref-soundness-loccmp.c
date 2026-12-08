int x, y;

/*@ assigns x, y;
    ensures &x < &y && &y < &x;
*/
void f(void) {
  x = 1;
  y = 2;
}
