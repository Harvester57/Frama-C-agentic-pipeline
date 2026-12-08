volatile int nd;
int x;

int main(void) {
  int *p, *q;
  {
    int y = 1;
    p = nd ? &y : &x;
    q = p;
  }
  int *r = q;
  return (r == p);
}
