# [libc] pwd.h/utmp.h: assign reentrant result pointer from caller struct

- Source branch: `fix/libc-reentrant-result-pointer-assigns` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/74-libc-reentrant-result-pointer-assigns.patch`](../patches/74-libc-reentrant-result-pointer-assigns.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `share/libc/pwd.h:68,85` (`getpwnam_r`, `getpwuid_r`) and `share/libc/utmp.h:124,131,139`
(`getutent_r`, `getutid_r`, `getutline_r`), the output pointer parameter (`*result` / `*ubufp`)
was assigned `\from &__fc_pwd` / `\from &__fc_utmp` instead of the caller-supplied struct pointer
(`pwd` / `ubuf`). In Eva, this forced `*result` to `{0}` (killing every `getpwnam_r`/`getpwuid_r`
success branch) and turned `*ubufp` into a garbled mix of `&__fc_utmp` (raising spurious alignment
and pointer-comparison alarms and killing `res == &ub`).

## Reproducer

`repro.c` and `repro_utmp.c` (reproduce identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
#include <pwd.h>

int main(void) {
  struct passwd pw, *res1 = 0, *res2 = 0;
  char buf[256];
  int r1 = getpwnam_r("root", &pw, buf, sizeof(buf), &res1);
  if (r1 == 0 && res1 != 0) { /*@ assert found_nam: res1 == &pw; */ }
  int r2 = getpwuid_r(0, &pw, buf, sizeof(buf), &res2);
  if (r2 == 0 && res2 != 0) { /*@ assert found_uid: res2 == &pw; */ }
  return 0;
}
```

```c
#include <utmp.h>

int main(void) {
  struct utmp ub, *res = 0;
  int r = getutent_r(&ub, &res);
  if (r == 0 && res == &ub) { /*@ assert utmp_reached: \true; */ }
  return 0;
}
```

```sh
frama-c -eva repro.c
frama-c -eva repro_utmp.c
```

- **Before:** Eva forces `res1` and `res2` to `{0}` (killing both `getpwnam_r`/`getpwuid_r` success branches) and sets `res` to a garbled mix of `&__fc_utmp` (killing `res == &ub` with spurious pointer alarms).
- **Expected / after:** `res1`, `res2 ∈ {{ NULL ; &pw }}` and `res ∈ {{ NULL ; &ub }}` with zero alarms and all success branches reached and valid.

## Change

- **`share/libc/pwd.h` (lines 68 and 85):** split `assigns *pwd, *result \from &__fc_pwd;` into
  `assigns *pwd \from __fc_pwd, buf, indirect:buflen;` and
  `assigns *result \from pwd, indirect:__fc_pwd;` (matching `grp.h:46,57` and `dirent.h:90`).
- **`share/libc/utmp.h` (lines 124, 131, and 139):** change `assigns *ubufp` to depend on `ubuf`
  (plus `indirect:*ut` for `getutid_r` / `getutline_r`) and add
  `ensures result_null_or_ubuf: *ubufp == \null || *ubufp == ubuf;`.
- **New test `tests/libc/reentrant_result_ptr.c` + oracle:** exercises all five functions in Eva
  and checks that all five success branches are reached and valid with zero alarms.

## Testing

Validated on a fresh build of `master` `28dbd8c23b` (originally drafted on `189053d4a2`; Debian 13, OCaml 5.5 switch, gcc 14.2.0, glibc 2.41):

- **ptests on `master` `28dbd8c23b`:** `./dev/test.sh -p tests/libc` passes cleanly with zero existing oracle diffs.

- **Reproducer (`74-libc-reentrant-result-pointer-assigns.sh`):** fails before on both `189053d4a2`
  and `34.0~beta` (`RESULT: bug present (1 of 1 checks fail)`); passes after installing the patch
  (`RESULT: fixed`).
- **New test on unpatched `master`:** `tests/libc/reentrant_result_ptr.c` fails on unpatched
  `master` and passes with the patch.
- **ptests, default configuration:** `tests/libc` (including `fc_libc`, `pwd_h`, `pwd_c`, `utmp_h`,
  and all `check_*` checks) passes with zero existing oracle diffs.
- **`./dev/check-files.sh -p HEAD~1`:** clean (`exit=0`).
- **Not run:** unrelated plugin test suites outside `tests/libc`.

The analysis and fix were prepared with LLM assistance (Antigravity / Gemini); I reviewed them and
ran the reproducer and tests described above.
