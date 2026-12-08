const volatile int hw = 5;

int read_hw(void) { return hw; }

int main(void) {
  int h = read_hw();
  return h;
}
