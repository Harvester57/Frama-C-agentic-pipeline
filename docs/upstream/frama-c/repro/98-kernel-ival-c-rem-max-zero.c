int main(void) {
  int x = 1000000000;
  /*@ assert \exists integer y; -1000000 <= y < 0 && (x % y) * 3000000 < 0; */
  return 0;
}
