/*@ requires \is_NaN(x);
    assigns \nothing;
    ensures \false;
*/
void f(float x) {
  /*@ assert \sign(x) == \Positive || \sign(x) == \Negative; */
}
