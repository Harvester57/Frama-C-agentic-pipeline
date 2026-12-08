/*@ requires \valid(p);
    assigns *p;
    ensures \object_pointer(p + (0..1000));
*/
void f(int *p) {
  *p = 1;
}
