# Kernel: Property Statuses Survive a Change of `-main` After a Tuning Parameter Is Set Back

- **Package:** `115`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Soundness bug, end to end (a reachable, concretely failing assertion is reported
  `valid` by the Eva summary and `Dead` by `-report`, with no unsound option on the command line)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/ast_data/property_status.ml`
  (`Emitter_with_properties.hash`, line 65), triggered by
  `src/kernel/services/plugin_entry_points/emitter.ml` (`update_parameter`, lines 266-295, and
  `register_tuning_parameter`, lines 334-346)
- **Origin:** `Engine_core` differential probe of the sibling verification repository
  (`engine-verified/diff/diff_report.json`, `bug_stale_status_after_tuning_revert`, Part C)
- **Filing text:** [`./filing/115-kernel-stale-status-tuning-revert-issue.md`](./filing/115-kernel-stale-status-tuning-revert-issue.md)
- **MR text:** [`./filing/115-kernel-stale-status-tuning-revert-mr.md`](./filing/115-kernel-stale-status-tuning-revert-mr.md)
- **Reproducer:** [`./repro/115-kernel-stale-status-tuning-revert.sh`](./repro/115-kernel-stale-status-tuning-revert.sh) ([`115-kernel-stale-status-tuning-revert.c`](./repro/115-kernel-stale-status-tuning-revert.c))
- **Patch:** [`./patches/115-kernel-stale-status-tuning-revert.patch`](./patches/115-kernel-stale-status-tuning-revert.patch)

## Symptom

```sh
frama-c -no-unicode -eva -main m1 repro.c -then -eva-slevel 40 -then -eva-slevel 0 -then -main m2 -then -report
```

The assertion `i != 3` of `f` is dead code when the analysis starts at `m1` and reachable when it
starts at `m2`, where `f` is called with a value in `[0..5]`. The last Eva run logs
`assertion got status unknown`, but its summary prints `Assertions 1 valid 0 unknown` and
`-report` prints `1 Dead property` ("Locally valid, but unreachable. By Eva (v3)"). The control
without the `-eva-slevel` round trip reports `1 To be validated`, and
`gcc -DREPRO_CONCRETE repro.c && ./a.out` prints
`concrete: assertion i != 3 fails in f for x = 3`. The probe that found the defect counted 325
concretely failing assertions reported `valid` when it ran its Eva configurations in an order
that set `-eva-slevel` back to 0.

## Diagnosis

The cause given by the probe (source reading only) is confirmed on `438c6df4` by experiment.

1. `Property_status.Status` maps each property to a hash table keyed by
   `Emitter_with_properties`. The equality of that key is `Usable_emitter.equal` (physical), but
   its hash is `Caml_hashtbl.hash x.emitter`, the structural hash of the `usable_emitter` record.
2. That record has two mutable fields, `used` and `version` (`emitter.ml`, lines 95-104).
3. `-eva-slevel 40` creates a second usable emitter for Eva (version 2). `-eva-slevel 0` then
   calls `update_parameter`, which finds the first usable emitter in the set of existing ones
   (same value for the parameter) and returns it, and `register_tuning_parameter` sets its
   version to 3. The statuses emitted by the first analysis are still stored under that emitter,
   now in a bucket that does not match the hash of their key.
4. The third analysis emits with the same emitter. `Hashtbl.find` misses the old binding, so
   `replace` adds a second binding with an equal key.
5. `-main m2` changes a correctness parameter. `Emitter.Make_table` collects every binding of the
   emitter and calls `E.Hashtbl.remove h e` for each (lines 573-600). Both removals hash to the
   new bucket, so only the new binding goes away. The status of the first analysis (valid under
   the hypothesis that the program point is unreachable, and the "unreachable" status of that
   program point) stays.
6. The fourth analysis emits `Dont_know`, again under the new hash. Consolidation then merges it
   with the stale `True` status.

Evidence: with `-kernel-msg-key emitter:clear,prop-status:emit -kernel-debug 1` the reproducer
prints 6 `CLEARING binding Eva of Property_status.Status` lines at the change of `-main` on
unpatched `master` (three properties, each with a duplicated key) and 4 with the fix. With the
one-line fix alone, the reproducer and both variants below report `1 To be validated`.

Variants checked on both versions:

- two tuning parameters set back in turn (`-eva-slevel 40 -eva-ilevel 16`, then `-eva-slevel 0`,
  then `-eva-ilevel 8`): same dead property, emitted by `Eva (v4)`;
- no change of entry point (`-main m2` from the start): no wrong answer, the assertion is
  unknown in every run, so the defect needs a status that later analyses do not emit again.

Other `Emitter.Make_table` instances (`annotations.ml`, `alarms.ml`) are keyed by
`Usable_emitter` itself, whose hash is the id, so they are not affected. The other
`Caml_hashtbl.hash` uses of `property_status.ml` hash immutable data.

## Duplicate Search

- Local: `README.md`, `frama-c-e-acsl-issues.md` and every package text searched for `emitter`,
  `Property_status`, `stale status`: no match.
- Live tracker (read-only API, issues and merge requests in all states, 2026-12-05): searches for
  `emitter`, `stale status`, `property status tuning`, `Property_status`,
  `eva-slevel then report` returned no duplicate. Closest items: `#1456` (closed, "no hook table
  for parameter -plevel", a different failure of the same emitter machinery) and `#2216` (closed,
  refresh of statuses in the GUI).

## Fix & Validation

`let hash x = Usable_emitter.hash x.emitter` (the unique id), consistent with `equal` and
`compare`. Regression test `plugins/report/tests/report/stale_status_tuning_revert.i` covers the
one-parameter and the two-parameter round trip.

Validated in `framac-master-audit:438c6df4` with `revalidate.sh package 115` (offline container,
`docker cp`):

- `git am --keep-non-patch` applies cleanly, 1 commit, 4 files, no mode change (git notes 2
  whitespace warnings: the trailing space after `Warning:` that ptests writes in oracles);
- A1: the new test fails with the sources of `master` (both configurations);
- B1/B2: passes with the patch;
- C: default configuration of `plugins/e-acsl` and `plugins/report/tests/report` passes;
- the whole default configuration (`./dev/test.sh -p`, every test directory) passes on the
  patched tree with no oracle diff, so the new hash does not change any printed emitter order;
- D: `./dev/check-files.sh -p HEAD~1` passes;
- E: the standalone reproducer goes from exit 1 (before, also on `34.0~beta`) to exit 0.

## Pipeline Impact

Any session that chains analyses with `-then` and sets a tuning parameter back to an earlier value
before changing a correctness parameter is exposed. The `Engine_core` probe was changed to an
order of configurations that never sets a parameter back (`proved_failing_assertions: 0` in its
current report). Whether the verification pipeline chains Eva runs this way was not checked.
