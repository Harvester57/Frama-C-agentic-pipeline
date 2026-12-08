/*@ assigns \nothing;
    ensures \is_plus_infinity(\result);
*/
float div_neg_zero(void) {
  return 1.0f / (-0.0f);
}

/*@ assigns \nothing;
    ensures \is_plus_infinity(\result);
*/
float mul_neg_zero(void) {
  return 1.0f / ((-1.0f) * 0.0f);
}
