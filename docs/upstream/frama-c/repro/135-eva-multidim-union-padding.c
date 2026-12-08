volatile int v = 1;

union U {
  char c;
  int i;
};

int main(void) {
  union U u;
  u.i = v ? 0x01020300 : 0x01020301;
  if (u.c == 0) {
    int x = u.i;
    return x != 0x01020300;
  }
  return 1;
}
