typedef struct { int x; } TS;
TS ts_glob;
const int cx_glob = 1;

int main(void) {
  return ts_glob.x + cx_glob;
}
