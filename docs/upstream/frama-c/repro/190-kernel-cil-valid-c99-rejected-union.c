union U { int i; char c; };
union U g = { .i = 0x01020304, .c = 9 };

int main(void) {
  union U u = { .c = 1, .i = 0x01020304 };
  return (u.i == 0x01020304 && g.c == 9) ? 0 : 1;
}
