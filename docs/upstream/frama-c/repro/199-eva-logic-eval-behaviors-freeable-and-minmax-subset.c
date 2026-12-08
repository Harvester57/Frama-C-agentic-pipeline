int ia[16] = {7, 7};

int main(void) {
  ((unsigned char *)ia)[6] = 1;
  /*@ check p1: \subset(ia[0], ia[1 .. 9]); */
  /*@ check p0: \subset(ia[0], ia[0 .. 9]); */
  return 0;
}
