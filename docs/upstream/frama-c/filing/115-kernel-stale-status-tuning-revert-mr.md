# [kernel] hash property-status emitters by id, not structurally

- Source branch: `fix/kernel-stale-status-tuning-revert` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/115-kernel-stale-status-tuning-revert.patch`](../patches/115-kernel-stale-status-tuning-revert.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

The per-property status table is keyed by the emitter, and that key was hashed structurally. The
usable emitter is a record with two mutable fields (used and version), so its structural hash
changes when the kernel reuses it: setting a tuning parameter back to an earlier value returns the
usable emitter that already exists for that value and gives it a new version. The statuses already
stored under that emitter are then never found again. Later emissions add a second binding
instead of replacing the first, and a change of a correctness parameter removes only one of the
two.

The visible effect is a wrong answer. In the reproducer the assertion of `f` is dead code from
`m1` and reachable from `m2`, where it fails for `v == 3`:

```c
volatile int nondet;
int g;

void f(int x) {
  int i = x;
  /*@ assert i != 3; */
  g = i;
}

void m1(void) {
  g = 1;
}

void m2(void) {
  int v = nondet;
  if (v >= 0 && v <= 5)
    f(v);
}
```

```sh
frama-c -no-unicode -eva -main m1 repro.c -then -eva-slevel 40 -then -eva-slevel 0 -then -main m2 -then -report
```

Before this change, on `master` at `438c6df4` and on 34.0~beta, the last analysis logs "assertion
got status unknown" but the status of the first analysis survives:

```text
    Assertions        1 valid     0 unknown     0 invalid      1 total
[  Dead   ] Assertion ("repro.c", line 6)
            Locally valid, but unreachable.
            By Eva (v3) because:
             - Unreachable program point ("repro.c", line 6)
[Unreachable] Unreachable program point ("repro.c", line 6)
     1 Dead property
     1 Unreachable
```

After this change the result is the one obtained without the round trip of `-eva-slevel`:

```text
    Assertions        0 valid     1 unknown     0 invalid      1 total
[    -    ] Assertion ("repro.c", line 6)
            tried with Eva (v3).
     1 To be validated
```

## Change

- In `src/kernel/services/ast_data/property_status.ml`, hash `Emitter_with_properties` through
  `Usable_emitter.hash`, which depends only on the immutable id and agrees with the existing
  equality and comparison of the module.
- Add regression test `plugins/report/tests/report/stale_status_tuning_revert.i` with two
  configurations (one tuning parameter set back, and two set back in turn) and their oracles.

No other key of an emitter table hashes a mutable field: the annotation and alarm tables are keyed
by the usable emitter itself, whose hash is already its id.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (dead
  property, exit 1); passes after installing the patch (assertion to be validated, exit 0).
- **New test:** both configurations of the new test fail with the sources of `master` and pass
  with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the
  tree) passes on the patched tree with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
