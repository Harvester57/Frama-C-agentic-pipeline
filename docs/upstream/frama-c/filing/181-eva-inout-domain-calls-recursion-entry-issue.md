# [Eva] Inout domain drops call argument/callee reads, leaks recursive \copy bases, and counts global initializers as entry outputs

<!-- Everything below this line is the issue description. -->

### Summary

Three soundness defects affect Eva's `inout` domain (`plugins/eva/src/domains/inout_domain.ml`):

1. **Missing call-argument and function-pointer reads:** `start_call` returns `LatticeInout.empty` without inspecting `call` or `valuation`, and `finalize_call` simply catenates `pre` and `post`. Consequently, locations read while evaluating actual call arguments and indirect callee function pointers are omitted from both `Over inputs` and `Operational inputs`.
2. **Leaked recursive `\copy` bases in sure outputs:** `finalize_call` ignores its `recursion` substitution argument, leaving recursive copy bases (`\copy<l>[1]`, `\copy<l>[2]`) in `Over outputs` and `Sure outputs`. They survive the caller's `leave_scope` and appear as sure outputs of `main`. (Note that the `-inout` plug-in also reports these `\copy` bases in `Sure outputs`.)
3. **Global initializers counted as entry-point sure outputs:** Non-constant global initializers (such as `int src = -1;`) go through `Transfer_stmt.assign`, which `Inout_domain` records as effects, and nothing resets the domain state before entering `main`. Globals never written by `main` therefore appear in `main`'s `Sure outputs` (and `Over outputs`).

### Steps to reproduce the issue

`inout_call_args.c` (call argument and function-pointer reads dropped):

```c
#include "__fc_builtin.h"

int g, h, sink;

void f(int a) {
  sink = a;
}

int main(void) {
  void (*fp)(int) = f;
  f(g);
  fp(h);
  Frama_C_dump_each();
  return sink;
}
```

```sh
frama-c -no-unicode -eva -eva-domains inout -eva-msg-key=d-inout inout_call_args.c
```

`inout_rec_copies.c` (recursive `\copy` bases leaked into `main`'s sure outputs):

```c
#include "__fc_builtin.h"

int g;

void rec(int n, int *p) {
  int l;
  if (n > 0) {
    rec(n - 1, &l);
    *p = l;
  } else {
    *p = -7;
  }
}

int main(void) {
  int m;
  rec(2, &m);
  g = m;
  Frama_C_dump_each();
  return g;
}
```

```sh
frama-c -no-unicode -eva -eva-domains inout -eva-msg-key=d-inout -eva-unroll-recursive-calls 4 inout_rec_copies.c
```

`inout_entry_init.c` (global initializer `src = -1` counted as sure output of `main`):

```c
#include "__fc_builtin.h"

int src = -1;
int k;

int main(void) {
  k = 1;
  Frama_C_dump_each();
  return k + src;
}
```

```sh
frama-c -no-unicode -eva -eva-domains inout -eva-msg-key=d-inout inout_entry_init.c
```

### Expected behaviour

1. For `inout_call_args.c`, `Over inputs` must include `g`, `h`, and `fp`, and `Operational inputs` must include `g` and `h` (matching `-inout`, which reports `Operational inputs: g; h`).
2. For `inout_rec_copies.c`, `Sure outputs` and `Over outputs` at the end of `main` must not contain non-existent recursive copy bases `\copy<l>[1]` and `\copy<l>[2]`.
3. For `inout_entry_init.c`, `main` never writes `src`, so `Sure outputs` and `Over outputs` at `Frama_C_dump_each()` must contain `k` only (matching `-inout`, which reports `Sure outputs: k; __retres`).

### Actual behaviour

All three defects reproduce identically on `master` (`438c6df4`) and 34.0~beta.

For `inout_call_args.c` (exit code 0; `Over inputs` and `Operational inputs` are both `\nothing`):

```text
[kernel] Parsing inout_call_args.c (with preprocessing)
[eva:experimental] Warning: The inout domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g IN {0}
  h IN {0}
  sink IN {0}
[eva:show] inout_call_args.c:13: 
  Frama_C_dump_each:
  # cvalue:
  __fc_heap_status IN [--..--]
  Frama_C_entropy_source IN [--..--]
  g IN {0}
  h IN {0}
  sink IN {0}
  fp IN {{ &f }}
  # inout:
  Over outputs:
    sink; fp
  Over inputs:
    \nothing
  Sure outputs:
    sink; fp
  Operational inputs:
    \nothing
  ==END OF DUMP==
```

For `inout_rec_copies.c` (exit code 0; `\copy<l>[1]` and `\copy<l>[2]` appear in `Sure outputs` and `Over outputs`; running `-eva -inout -eva-unroll-recursive-calls 4` also lists `Sure outputs: g; m; \copy<l>[1]; \copy<l>[2]`):

```text
[kernel] Parsing inout_rec_copies.c (with preprocessing)
[eva:experimental] Warning: The inout domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g IN {0}
[eva:recursion] inout_rec_copies.c:8: detected recursive call of function rec.
[eva:show] inout_rec_copies.c:19: 
  Frama_C_dump_each:
  # cvalue:
  __fc_heap_status IN [--..--]
  Frama_C_entropy_source IN [--..--]
  g IN {-7}
  m IN {-7}
  # inout:
  Over outputs:
    g; m; \copy<l>[1]; \copy<l>[2]
  Over inputs:
    m
  Sure outputs:
    g; m; \copy<l>[1]; \copy<l>[2]
  Operational inputs:
    \nothing
  ==END OF DUMP==
```

For `inout_entry_init.c` (exit code 0; `src` appears in `Over outputs` and `Sure outputs` of `main`):

```text
[kernel] Parsing inout_entry_init.c (with preprocessing)
[eva:experimental] Warning: The inout domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  src IN {-1}
  k IN {0}
[eva:show] inout_entry_init.c:8: 
  Frama_C_dump_each:
  # cvalue:
  __fc_heap_status IN [--..--]
  Frama_C_entropy_source IN [--..--]
  src IN {-1}
  k IN {1}
  __retres IN UNINITIALIZED
  # inout:
  Over outputs:
    src; k
  Over inputs:
    \nothing
  Sure outputs:
    src; k
  Operational inputs:
    \nothing
  ==END OF DUMP==
```

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`-eva-domains inout`, `Inout_domain`) and Inout (`-inout` on recursive calls)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.**

1. In `plugins/eva/src/domains/inout_domain.ml` (lines 232 to 236), `start_call` ignores `call` and `valuation` and returns `LatticeInout.empty`, while `finalize_call` ignores `call` and `recursion` and returns `Transfer.catenate pre post`. By contrast, `Transfer_inout.call_args_access` (`plugins/eva/src/engine/transfer_inout.ml`, lines 89 to 108) registers the read zones of call arguments and indirect callee expressions for the engine, but `Inout_domain` never incorporates those reads.
2. Because `Inout_domain.finalize_call` (lines 235 to 236) ignores `recursion`, it never reverts the recursive variable-copy substitution (`recursion.substitution`) on the four zones of `post`, so `\copy<l>[depth]` bases escape into the caller and survive `leave_scope`.
3. Global initialization in `plugins/eva/src/engine/initialization.ml` (`compute_global_state`, lines 392 to 397; `apply_eva_single_initializer`, lines 107 to 114) runs `Transfer_stmt.assign` for non-constant global initializers. `Inout_domain.assign` records those writes into the initial state, and `Inout_domain` has no reset hook when entering the entry point (its comment at line 243 assumes initializers do not update it).

**Fix.**

1. Record the zones read by `call.arguments` (and `call.rest` plus any indirect callee expression) in `Inout_domain` at call boundaries, catenating those read effects between `pre` and `post` (or via `start_call`/`finalize_call` and the call's valuation).
2. In `Inout_domain.finalize_call`, apply the reverted `recursion` base substitution to all four zones (`over_outputs`, `over_inputs`, `sure_outputs`, `operational_inputs`) of `post` (and similarly sanitize/revert recursive copies when exporting accesses to `-inout`).
3. Reset `Inout_domain` to `LatticeInout.empty` at entry-point start (or ignore `Position.is_global` assignments inside `Inout_domain.assign`).

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
