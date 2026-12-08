double g;

int main(double x) {
  /*@ assert \is_finite(x); */
  /*@ assert \is_finite(g); */
  /*@ assert !\is_NaN(x); */
  /*@ assert !\is_infinite(x); */
  /*@ assert !\is_NaN(g); */
  /*@ assert !\is_infinite(g); */
  return 0;
}
