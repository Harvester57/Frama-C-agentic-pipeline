#include <string.h>
#include <__fc_builtin.h>

size_t res_strlen_a;
size_t res_strnlen_a;
char *res_strchr_a;
void *res_memchr_a;

size_t res_strlen_b;
size_t res_strnlen_b;

size_t res_strlen_c;

#ifdef TEST_INT128
size_t res_strlen_128;
size_t res_strnlen_128;
char *res_strchr_128;
#endif

volatile int v;

int main(void) {
  int a[5] = {0x01020300, 0x01020300, 0x01020300, 0x01020300, 0x01020300};
  size_t i = Frama_C_size_t_interval(0, 10);
  res_strlen_a = strlen((char *)a + i);
  res_strnlen_a = strnlen((char *)a + i, 10);
  res_strchr_a = strchr((char *)a + i, 0);
  res_memchr_a = memchr((char *)a + i, 0, 10);

  size_t j = Frama_C_size_t_interval(8, 11);
  res_strlen_b = strlen((char *)a + j);
  res_strnlen_b = strnlen((char *)a + j, 10);
  /*@ check strlen((char *)a + j) <= 3; */
  /*@ check strlen((char *)a + j) == 0; */

  int c[5] = {0x01020304, 0x01020304, 0x01020300, 0x01020300, 0x01020300};
  size_t k = Frama_C_size_t_interval(0, 13);
  res_strlen_c = strlen((char *)c + k);

#ifdef TEST_INT128
  unsigned __int128 w =
    ((unsigned __int128)0x0102030405060708ULL << 64) | 0x0102030405060700ULL;
  unsigned __int128 d[4] = {w, w, w, w};
  size_t m = Frama_C_size_t_interval(16, 25);
  res_strlen_128 = strlen((char *)d + m);
  res_strnlen_128 = strnlen((char *)d + m, 20);
  res_strchr_128 = strchr((char *)d + m, 0);
#endif

  return v ? (int)res_strlen_a : (int)res_strlen_c;
}
