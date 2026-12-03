# [Libc] `freopen` and `fdopen` assign `FILE` structs from `&__fc_fopen` (garbled mix), and `freopen` return contract contradicts ISO C

<!-- Everything below this line is the issue description. -->

### Summary

In Frama-C's libc header `share/libc/stdio.h`, the contracts of `freopen` and `fdopen` assign
non-pointer `FILE` structs (`*stream` and `__fc_fopen[fd]`, which contain only two unsigned integer
fields) from the array address `&__fc_fopen`. In Eva, calling `freopen` on a stream opened with
`fopen`, or calling `fdopen`, triggers `[eva:garbled-mix:assigns]`, taints `__fc_fopen` with a
garbled mix of `&__fc_fopen`, and propagates it into subsequent `getc` calls. In addition,
`freopen` specifies its return value as NULL or an element of `&__fc_fopen` instead of `stream`
(contradicting ISO C11 7.21.5.4p4 and POSIX), so checking `f == stdin` after redirecting `stdin`
evaluates to invalid in Eva and turns `if (f == stdin)` into unreachable dead code.

### Steps to reproduce the issue

`repro.c`:

```c
#include <stdio.h>

int test_freopen_fopen(void) {
  FILE *f = fopen("/dev/null", "r");
  if (!f) return 1;
  FILE *g = freopen("/dev/null", "r", f);
  if (!g) return 2;
  int c = getc(g);
  fclose(g);
  return c;
}

int test_freopen_stdin(void) {
  FILE *f = freopen("/dev/null", "r", stdin);
  if (f != NULL) {
    //@ check eq_stdin: f == stdin;
    if (f == stdin) {
      //@ check branch_reached: \true;
      return getc(f);
    }
  }
  return 1;
}

int test_fdopen(void) {
  FILE *f = fdopen(3, "r");
  if (!f) return 1;
  int c = getc(f);
  fclose(f);
  return c;
}

volatile int nondet;

int main(void) {
  if (nondet) return test_freopen_fopen();
  if (nondet) return test_freopen_stdin();
  return test_fdopen();
}
```

```sh
frama-c -eva repro.c
```

Running with `share/libc/stdio.c` included produces the same three defects (and marks the
`valid_stream` precondition on `stdin` valid while still marking `eq_stdin` invalid and leaving
`branch_reached` unreachable). Under WP, a wrapper returning `freopen(path, mode, s)` cannot prove
that its result is NULL or `s`.

### Expected behaviour

Neither `freopen` nor `fdopen` generates a garbled mix in `__fc_fopen` or in subsequent `getc`
results. Per ISO C11 7.21.5.4p4 and POSIX, `freopen` returns either NULL or its `stream` argument,
so `eq_stdin` and `branch_reached` are both reached and valid, and all 47 statements of `repro.c`
are covered.

### Actual behaviour

```text
[kernel] Parsing repro.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet ∈ [--..--]
[eva] using specification for function fopen
[eva] using specification for function freopen
[eva:garbled-mix:assigns] repro.c:6: 
  The specification of function freopen
  has generated a garbled mix of addresses for assigns clause *stream.
[eva] using specification for function getc
[eva] using specification for function fclose
[eva:alarm] repro.c:14: Warning: 
  function freopen: precondition 'valid_stream' got status unknown.
[eva:alarm] repro.c:16: Warning: check 'eq_stdin' got status invalid.
[eva] using specification for function fdopen
[eva:garbled-mix:assigns] repro.c:26: 
  The specification of function fdopen has generated a garbled mix of addresses
  for assigns clause __fc_fopen[fd].
[eva:garbled-mix:summary] 
  Origins of garbled mix generated during analysis:
    repro.c:6: assigns clause on addresses
      (read in 5 statements, propagated through 6 statements)
      garbled mix of &{__fc_fopen}
    repro.c:26: assigns clause on addresses
      (read in 4 statements, propagated through 5 statements)
      garbled mix of &{__fc_fopen}
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function test_fdopen:
  __fc_fopen[0..15] ∈
            {{ garbled mix of &{__fc_fopen}
             (origin: Library function {repro.c:26}) }}
  f ∈ {{ NULL ; &__fc_fopen + [0..120],0%8 }}
  c ∈
   {{ garbled mix of &{__fc_fopen}
    (origin: Library function {repro.c:26}) }} or UNINITIALIZED
  __retres ∈
          {{ garbled mix of &{__fc_fopen}
           (origin: Library function {repro.c:26}) }}
[eva:final-states] Values at end of function test_freopen_fopen:
  __fc_fopen[0..15] ∈
            {{ garbled mix of &{__fc_fopen}
             (origin: Library function {repro.c:6}) }}
  f ∈ {{ NULL ; &__fc_fopen + [0..120],0%8 }}
  g ∈ {{ NULL ; &__fc_fopen + [0..120],0%8 }} or UNINITIALIZED
  c ∈
   {{ garbled mix of &{__fc_fopen}
    (origin: Library function {repro.c:6}) }} or UNINITIALIZED
  __retres ∈
          {{ garbled mix of &{__fc_fopen}
           (origin: Library function {repro.c:6}) }}
[eva:final-states] Values at end of function test_freopen_stdin:
  f ∈ {{ NULL ; &__fc_fopen + [0..120],0%8 }}
  __retres ∈ {1}
  S___fc_stdin[0..1] ∈ [--..--]
[eva:final-states] Values at end of function main:
  __fc_fopen[0..15] ∈
            {{ garbled mix of &{__fc_fopen}
             (origin: Library function {repro.c:6}) }}
  __retres ∈
          {{ garbled mix of &{__fc_fopen}
           (origin: Library function {repro.c:6}) }}
  S___fc_stdin[0..1] ∈ [--..--]
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  4 functions analyzed (out of 4): 100% coverage.
  In these functions, 42 statements reached (out of 47): 89% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     1 invalid      1 total
    Preconditions    12 valid     1 unknown     0 invalid     13 total
  85% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
```

Exit status: 0. `34.0~beta` produces the exact same output.

### Contextual information

- Frama-C installation mode: from source (master) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), master at `382121def1`; also 34.0~beta (Selenium), same output
- Plug-in used: Eva, WP, kernel (Frama-C libc)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** `share/libc/stdio.h:187-209` on `382121def1`:

```c
/*@
  requires valid_mode: valid_read_string(mode);
  assigns \result, __fc_fopen[fd] \from indirect:fd,
                                        indirect:mode[0..strlen(mode)],
                                        indirect:__fc_fopen[fd], &__fc_fopen;
  ensures result_null_or_valid_fd:
    \result == \null || (\subset(\result,&__fc_fopen[0 .. __FC_FOPEN_MAX-1])) ;
 */
extern FILE *fdopen(int fd, const char *mode);

/*@
  requires valid_filename: valid_read_string(filename);
  requires valid_mode: valid_read_string(mode);
  requires valid_stream: \valid(stream);
  assigns \result \from indirect:filename[..], indirect:mode[..], &__fc_fopen,
                        indirect:stream;
  assigns *stream \from indirect:filename[..], indirect:mode[..], &__fc_fopen,
                        indirect:stream;
  ensures result_null_or_valid_fd:
    \result==\null || \result \in &__fc_fopen[0 .. __FC_FOPEN_MAX-1];
  ensures stream_opened:
    *stream \in __fc_fopen[0 .. __FC_FOPEN_MAX-1];
*/
extern FILE *freopen(const char * restrict filename,
              const char * restrict mode,
              FILE * restrict stream);
```

1. In `fdopen`, a single `assigns` clause combines the returned pointer and the `FILE` struct
   `__fc_fopen[fd]` with `&__fc_fopen` in the dependency list. Because `FILE` holds only two
   unsigned integer fields (`share/libc/__fc_define_file.h:19-23`), assigning `&__fc_fopen` to
   `__fc_fopen[fd]` produces a garbled mix of addresses.
2. In `freopen`, assigning `*stream` from `&__fc_fopen` produces the same garbled mix whenever
   `stream` points into `__fc_fopen` (the `stream_opened` postcondition cannot clear it because
   `__fc_fopen` was just overwritten with that garbled mix).
3. In `freopen`, both the return `assigns` clause and `result_null_or_valid_fd` treat the return
   value like `fopen` (returning an element of `&__fc_fopen`) rather than `stream`. Because
   `stdin`, `stdout`, and `stderr` point to separate globals (`__fc_initial_stdin`,
   `__fc_initial_stdout`, `__fc_initial_stderr` in `share/libc/__fc_file.c:21-30`), the returned
   pointer is disjoint from `stream` in Eva.

**Fix.** Split `fdopen`'s `assigns` clause so only the return pointer depends on `&__fc_fopen`
(matching `popen` in the same file). For `freopen`, assign the return value from `stream` (with
indirect dependencies on `filename` and `mode`) and ensure it is NULL or `stream` (matching `fgets`
in the same file), assign `*stream` indirectly from `filename`, `mode`, `*stream`, and `stream`,
and remove the `stream_opened` postcondition. A merge request with a regression test and the
tightened `stdio_h` oracle follows.

The analysis and fix were prepared with LLM assistance (Antigravity / Gemini); I reviewed them and
ran the reproducer and tests described above.
