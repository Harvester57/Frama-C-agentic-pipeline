int main(void) {
  double d_pinf = __builtin_inf();
  double d_ninf = -__builtin_inf();
  double d_nan = __builtin_nan("");
  float f_pinf = __builtin_inff();
  float f_ninf = -__builtin_inff();
  float f_nan = __builtin_nanf("");
#ifdef CASE_d_pinf
  /*@ assert d_pinf > 0.1; */
#endif
#ifdef CASE_d_ninf
  /*@ assert d_ninf < 0.1; */
#endif
#ifdef CASE_d_nan
  /*@ assert !(d_nan > 0.1); */
#endif
#ifdef CASE_f_pinf
  /*@ assert f_pinf > 0.1; */
#endif
#ifdef CASE_f_ninf
  /*@ assert f_ninf < 0.1; */
#endif
#ifdef CASE_f_nan
  /*@ assert !(f_nan > 0.1); */
#endif
#ifdef CASE_short_circuit
  /*@ assert \true || d_pinf > 0.1; */
#endif
#ifdef CASE_finite
  double ok = 2.5;
  /*@ assert ok > 0.1; */
#endif
  return 0;
}
