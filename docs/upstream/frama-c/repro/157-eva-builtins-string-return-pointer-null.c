#include <string.h>
#include <wchar.h>
#include <stdint.h>
#include <__fc_builtin.h>

char *res_strchr;
void *res_memchr;
wchar_t *res_wcschr;
wchar_t *res_wmemchr;

int main(void) {
  char *p = (char *)(uintptr_t)0x100;
  p[0] = (char)Frama_C_interval('a', 'b');
  p[1] = '\0';
  res_strchr = strchr(p, 'a');
  res_memchr = memchr(p, 'a', 2);

  wchar_t *wp = (wchar_t *)(uintptr_t)0x200;
  wp[0] = (wchar_t)Frama_C_interval('a', 'b');
  wp[1] = L'\0';
  res_wcschr = wcschr(wp, L'a');
  res_wmemchr = wmemchr(wp, L'a', 2);

  return (res_strchr != 0) + (res_memchr != 0) + (res_wcschr != 0) + (res_wmemchr != 0);
}
