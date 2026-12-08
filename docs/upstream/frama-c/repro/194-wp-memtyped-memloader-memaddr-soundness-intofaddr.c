/*@ assigns \nothing;
    ensures \result == 4294967296ULL;
*/
unsigned long long f(void) {
  unsigned long long a = 4294967296ULL;
  void *p = (void *)a;
  return (unsigned long long)p;
}
