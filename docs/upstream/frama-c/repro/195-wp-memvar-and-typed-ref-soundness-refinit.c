/*@ requires \valid(p) && !\initialized(p);
    assigns *p;
    ensures \false;
*/
void f(int *p) {
  *p = 1;
}
