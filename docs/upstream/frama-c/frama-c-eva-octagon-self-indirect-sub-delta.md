# Eva Octagons: Unsound Self-Indirect Assignment in `Domain.assign_variable`

- **Package:** `112`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (zero alarms, proves false ACSL assertion Valid on valid ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/octagons.ml` (`Domain.assign_variable`, lines 1745-1755)
- **Filing text:** [`./filing/112-eva-octagon-self-indirect-sub-delta-issue.md`](./filing/112-eva-octagon-self-indirect-sub-delta-issue.md)
- **MR text:** [`./filing/112-eva-octagon-self-indirect-sub-delta-mr.md`](./filing/112-eva-octagon-self-indirect-sub-delta-mr.md)
- **Reproducer:** [`./repro/112-eva-octagon-self-indirect-sub-delta.sh`](./repro/112-eva-octagon-self-indirect-sub-delta.sh) ([`112-eva-octagon-self-indirect-sub-delta.c`](./repro/112-eva-octagon-self-indirect-sub-delta.c))
- **Patch:** [`./patches/112-eva-octagon-self-indirect-sub-delta.patch`](./patches/112-eva-octagon-self-indirect-sub-delta.patch)

## Diagnosis

In `Domain.assign_variable`, when assigning `lvalue = expr`, Eva checks whether `lvalue` writes
into its own address/index dependencies via
`Memory_zone.intersects lvalue_deps.data lvalue_deps.indirect`. However, that check appeared on
line 1753, *after* `State.sub_delta` (line 1749) and `assign_interval` (line 1752) had already
mutated the octagon and interval maps for `variable`.

On `a[a[0]] = a[a[0]] + 1` with `a = {0, 2, 0, 0}` and `z = a[a[0]]`, `sub_delta` shifts the
relation `a[a[0]] - z == 0` to `a[a[0]] - z == 1`. When `cond == 0`, the assignment writes `1`
into `a[0]`, so the subsequent read `a[a[0]]` evaluates `a[1] == 2` and `diff == 2`, violating
the Valid-proven assertion `diff == 1`.

## Duplicate Search

Searched `pub-frama-c_work_items_2026-11-09.csv` and `docs/upstream/frama-c/README.md` for
`octagon` and `sub_delta`; zero matching issues found.

## Fix & Validation

Move `if Memory_zone.intersects lvalue_deps.data lvalue_deps.indirect` before `State.sub_delta`
and `assign_interval`, removing `variable` via `State.remove state variable`. Verified on
`master` (`438c6df4`): standalone reproducer transitions from exit 1 to exit 0, new ptest
`plugins/eva/tests/value/octagon_self_indirect.c` and all existing octagon tests pass, and
`./dev/check-files.sh -p HEAD~1` passes.
