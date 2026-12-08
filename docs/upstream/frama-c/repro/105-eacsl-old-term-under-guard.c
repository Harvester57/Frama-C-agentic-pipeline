#include <stddef.h>

struct s {
  int pad;
  int debug;
};

/*@ ensures keep: \old(p) == \null || p->debug == \old(p->debug); */
int guard_or(struct s *p)
{
  if (p == NULL)
    return -1;
  return 0;
}

/*@ ensures p != \null ==> *p == \old(*p) + 1; */
int guard_implies(int *p)
{
  if (p == NULL)
    return -1;
  *p += 1;
  return 0;
}

/*@ ensures !(\old(p) != \null && *p == \old(*p)); */
int guard_and(int *p)
{
  if (p == NULL)
    return -1;
  *p += 1;
  return 0;
}

/*@ ensures \old(p) == \null ? \result == -1 : *p == \old(*p); */
int guard_cond(int *p)
{
  if (p == NULL)
    return -1;
  return 0;
}

/*@ behavior ok:
      assumes p != \null;
      ensures *p == \old(*p);
*/
int guard_behavior(int *p)
{
  if (p == NULL)
    return -1;
  return 0;
}

/*@ ensures quot: \old(d) == 0 || \result == \old(100 / d); */
int guard_div(int d)
{
  if (d == 0)
    return 0;
  return 100 / d;
}

int guard_at(int *q)
{
  int r = 0;
L:
  if (q != NULL)
    r = *q;
  /*@ assert same: q == \null || r == \at(*q, L); */
  return r;
}

int main(int argc, char **argv)
{
  (void)argv;
  switch (argc) {
  case 1: return guard_or(NULL) == -1 ? 0 : 1;
  case 2: return guard_implies(NULL) == -1 ? 0 : 1;
  case 3: return guard_and(NULL) == -1 ? 0 : 1;
  case 4: return guard_cond(NULL) == -1 ? 0 : 1;
  case 5: return guard_behavior(NULL) == -1 ? 0 : 1;
  case 6: return guard_div(0) == 0 ? 0 : 1;
  default: return guard_at(NULL) == 0 ? 0 : 1;
  }
}
