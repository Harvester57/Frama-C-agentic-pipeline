# [Eva] Mthread lockset register, unlock error fallback, CFG call context, and imprecise thread hooks are unsound

<!-- Everything below this line is the issue description. -->

### Summary

Four soundness defects in Eva's Mthread lockset register, CFG protection context, and concurrency
builtin hooks cause `-eva -mthread` to drop concurrent interferences, hide data races, and prove
false assertions valid:

1. `Mt_register.Make.update` applies a strong update to every candidate key when locking an
   imprecise mutex set or suspending an imprecise thread set, marking all candidate mutexes
   definitely locked.
2. When `Frama_C_mutex_unlock` receives an imprecise or partially invalid mutex id,
   `Mt_domain.Transfer.finalize_call` and `Mt_analysis_hooks.aux_mutex` fall back to the unchanged
   post-state, keeping previously locked mutexes marked locked.
3. `Mt_cfg.update_cfg_contexts` derives a statement's locked mutexes from its post-state rather
   than its pre-state, hiding unprotected call-argument reads when the callee acquires the mutex.
4. `Mt_analysis_hooks` requires singleton function pointers and thread ids in
   `Frama_C_thread_create` and `Frama_C_thread_start`, ignoring imprecise calls and leaving
   candidate threads unanalyzed.

### Steps to reproduce the issue

1. Imprecise mutex lock (`imprecise_lock.c`):

```c
#include <mthread.h>
volatile int cond;
int g = 0;
int m1, m2;

void *worker(void *arg) {
  (void)arg;
  Frama_C_mutex_lock(m1);
  g = 42;
  Frama_C_mutex_unlock(m1);
  return 0;
}

int main(void) {
  m1 = Frama_C_mutex_init("m1");
  m2 = Frama_C_mutex_init("m2");
  int t = Frama_C_thread_create("w", worker, (void *)0);
  Frama_C_thread_start(t);
  int m = cond ? m1 : m2;
  Frama_C_mutex_lock(m);
  g = 0;
  int r = g;
  /*@ assert r == 0; */
  Frama_C_mutex_unlock(m);
  return r;
}
```

```sh
frama-c -no-unicode -eva -mthread imprecise_lock.c
```

2. Imprecise/partially invalid mutex unlock (`imprecise_unlock.c`):

```c
#include <mthread.h>
volatile int cond;
int g = 0;
int m1;

void *worker(void *arg) {
  (void)arg;
  Frama_C_mutex_lock(m1);
  g = 42;
  Frama_C_mutex_unlock(m1);
  return 0;
}

int main(void) {
  m1 = Frama_C_mutex_init("m1");
  int t = Frama_C_thread_create("w", worker, (void *)0);
  Frama_C_thread_start(t);
  Frama_C_mutex_lock(m1);
  int bad_m = cond ? m1 : 99;
  Frama_C_mutex_unlock(bad_m);
  g = 0;
  int r = g;
  /*@ assert r == 0; */
  return r;
}
```

```sh
frama-c -no-unicode -eva -mthread imprecise_unlock.c
```

3. Unprotected call-argument read before callee acquires mutex (`cfg_call_arg.c`):

```c
#include <mthread.h>
int g = 0;
int m1;

void *worker(void *arg) {
  (void)arg;
  Frama_C_mutex_lock(m1);
  g = 42;
  Frama_C_mutex_unlock(m1);
  return 0;
}

int take_and_lock(int x) {
  Frama_C_mutex_lock(m1);
  return x;
}

int main(void) {
  m1 = Frama_C_mutex_init("m1");
  int t = Frama_C_thread_create("w", worker, (void *)0);
  Frama_C_thread_start(t);
  int r = take_and_lock(g);
  Frama_C_mutex_unlock(m1);
  return r;
}
```

```sh
frama-c -no-unicode -eva -mthread -eva-msg-key data-races,shared-memory:mutex,shared-memory:mutex-details cfg_call_arg.c
```

4. Imprecise thread id in thread start (`imprecise_start.c`) and imprecise function pointer in
   thread creation (`imprecise_create.c`):

`imprecise_start.c`:

```c
#include <mthread.h>
volatile int cond;
int g = 0;

void *w1(void *arg) {
  (void)arg;
  g = 42;
  return 0;
}

void *w2(void *arg) {
  (void)arg;
  return 0;
}

int main(void) {
  int t1 = Frama_C_thread_create("w1", w1, (void *)0);
  int t2 = Frama_C_thread_create("w2", w2, (void *)0);
  int t = cond ? t1 : t2;
  Frama_C_thread_start(t);
  int r = g;
  /*@ assert r == 0; */
  return r;
}
```

`imprecise_create.c`:

```c
#include <mthread.h>
volatile int cond;
int g = 0;

void *w1(void *arg) {
  (void)arg;
  g = 42;
  return 0;
}

void *w2(void *arg) {
  (void)arg;
  return 0;
}

int main(void) {
  void *(*fn)(void *) = cond ? w1 : w2;
  int t = Frama_C_thread_create("w", fn, (void *)0);
  Frama_C_thread_start(t);
  int r = g;
  /*@ assert r == 0; */
  return r;
}
```

```sh
frama-c -no-unicode -eva -mthread imprecise_start.c
frama-c -no-unicode -eva -mthread imprecise_create.c
```

### Expected behaviour

- In `imprecise_lock.c`, when `cond` is 0, `main` locks `m2` instead of `m1`, so `worker` can
  concurrently write 42 to `g` between `g = 0` and `int r = g`. Eva must report the assertion
  `r == 0` as unknown.
- In `imprecise_unlock.c`, when `cond` is non-zero, `main` unlocks `m1`, so `worker` can
  concurrently write 42 to `g`. Eva must report a possible data race on `g` and mark the assertion
  `r == 0` as unknown.
- In `cfg_call_arg.c`, `g` is evaluated as an argument to `take_and_lock(g)` before `take_and_lock`
  acquires `m1`. Mthread must report an unprotected read/write data race on `g` between `main` and
  `worker`.
- In `imprecise_start.c` and `imprecise_create.c`, when `cond` is non-zero, `w1` runs concurrently
  and writes 42 to `g`. Eva must analyze `w1` (or over-approximate the sound failure) and report
  the assertion `r == 0` as unknown.

### Actual behaviour

All five programs reproduce identically on `master` (438c6df4) and 34.0~beta, with Eva proving the
false assertions valid and reporting zero alarms (or zero data races for `cfg_call_arg.c`).

For `imprecise_lock.c` (note that Mthread's data-race report flags the unprotected read, yet the
Mthread domain suppresses interference and proves `r == 0` valid):

```text
[eva] Warning: During mutex lock: invalid mutex id. Non-integer or imprecise value: {1; 2}. Ignoring.
[eva] Warning: During mutex unlock: invalid mutex id. Non-integer or imprecise value: {1; 2}. Ignoring.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  __fc_mthread_shared IN [--..--]
  g IN {0}
  m1 IN {1}
  m2 IN {2}
  t IN {2}
  m IN {1; 2}
  r IN {0}
[eva:shared-memory:mutex] 
  Mutexes protecting access to shared memory:
    g  write protected by (?)m1, read unprotected
[eva:data-races] 
  Possible read/write data races:
    g:
      read by <main> at imprecise_lock.c:22, unprotected
      write by w at imprecise_lock.c:9, protected by m1
      write by <main> at imprecise_lock.c:21, unprotected
[eva:summary] ====== ANALYSIS SUMMARY ======
  0 alarms generated by the analysis.
  Evaluation of the logical properties reached by the analysis:
    Assertions        1 valid     0 unknown     0 invalid      1 total
```

For `imprecise_unlock.c`:

```text
[eva] Warning: During mutex unlock: invalid mutex id. Non-integer or imprecise value: {1; 99}. Ignoring.
[eva] imprecise_unlock.c:20: Warning: Not a valid mutex id '99'.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  __fc_mthread_shared IN [--..--]
  g IN {0}
  m1 IN {1}
  t IN {2}
  bad_m IN {1; 99}
  r IN {0}
[eva:shared-memory:mutex] 
  Mutexes protecting access to shared memory:
    g  protected by m1
[eva:data-races] 
  Possible read/write data races:
    none
[eva:summary] ====== ANALYSIS SUMMARY ======
  0 alarms generated by the analysis.
  Evaluation of the logical properties reached by the analysis:
    Assertions        1 valid     0 unknown     0 invalid      1 total
```

For `cfg_call_arg.c`:

```text
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  __fc_mthread_shared IN [--..--]
  m1 IN {1}
  t IN {2}
  r IN {0; 42}
[eva:shared-memory:zone] Shared memory: g
[eva:shared-memory:mutex] 
  Mutexes protecting access to shared memory:
    g  protected by m1
[eva:shared-memory:mutex-details] 
  Detailed shared memory protections:
    g: Read by <main>, Write by w: protected by m1
[eva:data-races] 
  Possible read/write data races:
    none
```

For `imprecise_start.c`:

```text
[eva] Warning: During thread start: invalid thread id. Non-singleton integer value: {2; 3}. Ignoring.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  __fc_mthread_shared IN [--..--]
  t1 IN {2}
  t2 IN {3}
  t IN {2; 3}
  r IN {0}
[eva:thread-fixpoint] Analysis performed in 0 iterations
[eva:shared-memory:zone] Shared memory: \nothing
[eva:summary] ====== ANALYSIS SUMMARY ======
  1 function analyzed (out of 3): 33% coverage.
  0 alarms generated by the analysis.
  Evaluation of the logical properties reached by the analysis:
    Assertions        1 valid     0 unknown     0 invalid      1 total
```

For `imprecise_create.c`:

```text
[eva] Warning: During thread creation: invalid thread function. Expected pointer to function, received {{ &w1 ; &w2 }}. Ignoring.
[eva] Warning: During thread start: unknown thread. Id -255 for thread does not exists (incrementation inside program?).. Ignoring.
[eva] imprecise_create.c:19: Warning: Not a valid thread id '-255'.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  __fc_mthread_shared IN [--..--]
  fn IN {{ &w1 ; &w2 }}
  t IN {-255}
  r IN {0}
[eva:thread-fixpoint] Analysis performed in 0 iterations
[eva:shared-memory:zone] Shared memory: \nothing
[eva:summary] ====== ANALYSIS SUMMARY ======
  1 function analyzed (out of 3): 33% coverage.
  0 alarms generated by the analysis.
  Evaluation of the logical properties reached by the analysis:
    Assertions        1 valid     0 unknown     0 invalid      1 total
```

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`-eva -mthread`, Mthread domain and concurrency hooks)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** On `master` at `438c6df4`:

1. In `plugins/eva/src/domains/mthread/mt_register.ml`, `Make.update` (lines 83 to 98) resolves
   `keys_value` into a list of keys and folds `update_one` across every key, replacing each entry
   with `new_status status` directly. When `keys` has more than one element, this performs a strong
   update on every candidate key instead of a weak update (joining `status` with `new_status status`).
   For `Mutex.lock` (line 256), every candidate mutex is marked locked; symmetrically, for
   `Thread.suspend` (lines 194 to 202), every candidate thread is marked not running.
2. In `plugins/eva/src/domains/mthread/mt_domain.ml`, `Transfer.finalize_call` (lines 259 to 272)
   recovers from builtin errors with `let error = (post, Value.top) in Result.log ~error` (lines
   269 to 270). When `MutexKey.of_value` (`mt_register.ml`, lines 212 to 222) fails because the
   argument is imprecise or contains an invalid id, `finalize_call` leaves all mutexes in `post`
   marked locked. The legacy Cvalue hook `aux_mutex` in
   `plugins/eva/src/mthread/mt_analysis_hooks.ml` (lines 676 to 696) likewise ignores imprecise
   mutex ids and returns the unchanged state.
3. In `plugins/eva/src/mthread/mt_cfg.ml`, `update_cfg_contexts` (lines 832 to 848) computes
   `node.cfgn_context` from `state_after` whenever `state_after` is reachable (lines 839 to 841),
   only falling back to `state_before` when `state_after` is bottom. For a call statement,
   argument evaluation occurs in `state_before` before the callee executes any mutex lock, so using
   `state_after` spuriously treats the call's argument reads as protected by mutexes acquired inside
   the callee.
4. In `plugins/eva/src/mthread/mt_analysis_hooks.ml`, `hook_thread_creation` (line 383) uses
   `Mt_memory.extract_fun` (`mt_memory.ml`, lines 147 to 152, calling `find_lonely_key`) and
   `hook_thread_start_suspend` (line 445) uses `Mt_memory.extract_int` (`mt_memory.ml`, lines 171
   to 174, calling `Ival.project_int`). On any multi-target function pointer or non-singleton thread
   id, `catch_conversion` warns and skips the operation instead of spawning/starting all candidate
   targets (or over-approximating to top).

**Fix.**

1. In `Mt_register.Make.update`, apply `Status.join status (new_status status)` whenever `keys` has
   cardinality greater than 1 (or when `keys_value` is imprecise).
2. On error or imprecision in `Frama_C_mutex_unlock`, fall back to `Mt_register.Mutex.top` (all
   mutexes possibly unlocked) in `Mt_domain` and unlock all potentially targeted mutexes (or all
   mutexes on unknown id) in `aux_mutex`, rather than keeping `post` unchanged.
3. In `Mt_cfg.update_cfg_contexts`, compute locked mutexes from `state_before` (or intersect
   `state_before` and `state_after` for statements that read before and write after a call).
4. In `Mt_analysis_hooks`, enumerate all candidate functions in `hook_thread_creation` (joining the
   returned thread ids) and all candidate thread ids in `hook_thread_start_suspend` (weak-updating
   their statuses), or abort/top soundly when the target set cannot be enumerated.

**Workaround.** Avoid conditional/imprecise mutex or thread handles when using `-eva -mthread`, and
copy shared variables into locals before passing them to functions that acquire mutexes.

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described
above.
