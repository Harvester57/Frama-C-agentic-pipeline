volatile int nd;
int *p;
int *g;
int res;

void rec_start(int n) {
  int x, y;
  if (n == 0) {
    int *q = p;
    *q = 7;
    res = *p;
    return;
  }
  x = 1;
  y = 1;
  p = nd ? &x : &y;
  *p = 5;
  rec_start(n - 1);
}

void rec_finalize(int n) {
  int x, y;
  x = 1;
  y = 1;
  if (n == 0) {
    g = p;
    *g = 7;
    return;
  }
  p = nd ? &x : &y;
  rec_finalize(n - 1);
  x = 9;
  y = 9;
  res = *g;
}

int main(void) {
  rec_start(1);
  /*@ check res == 7; */
  int ok1 = (res == 7);
  rec_finalize(1);
  /*@ check res == 9; */
  int ok2 = (res == 9);
  return (ok1 + ok2) != 2;
}
