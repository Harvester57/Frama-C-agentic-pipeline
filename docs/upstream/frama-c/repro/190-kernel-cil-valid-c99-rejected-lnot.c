enum { E = !1 || 0 };
int g = !0 && 1;
int a[!0 || 0];

int main(void) {
  int c = 0;
  switch (g) {
  case !0 && 1: c = 1; break;
  default: break;
  }
  return (E == 0 && g == 1 && sizeof(a) == sizeof(int) && c == 1) ? 0 : 1;
}
