# Eva Equality_domain: `coop_eval` Returns `Alarmset.none`, Silently Suppressing Dangling-Pointer Alarms

- **Package:** `200`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** High-impact soundness bug (missing undefined-behavior alarms for escaping/dangling pointers under `-eva-domains equality`)
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`)
- **Affected files:**
  - `plugins/eva/src/domains/equality/equality_domain.ml` (`coop_eval`, lines 229–246; `unscope`, lines 282–288; `indeterminate_copy` / `assign_eq`, lines 375–388; `leave_scope`, line 528)
  - `plugins/eva/src/domains/domain_product.ml` (`merge`, lines 59–61)
- **Filing text:** [`./filing/200-eva-equality-coop-eval-suppresses-dangling-alarms-issue.md`](./filing/200-eva-equality-coop-eval-suppresses-dangling-alarms-issue.md)
- **Reproducer:** [`./repro/200-eva-equality-coop-eval-suppresses-dangling-alarms.sh`](./repro/200-eva-equality-coop-eval-suppresses-dangling-alarms.sh) ([`free`](./repro/200-eva-equality-coop-eval-suppresses-dangling-alarms-free.c), [`scope`](./repro/200-eva-equality-coop-eval-suppresses-dangling-alarms-scope.c))
- **Patch:** none (issue-only draft)
- **Tracking issue (`Harvester57/Frama-C-verification`):** `#198` (`Equality_core`, surfaced during unified drop-in cross-layer validation on `59_free_dangling.c`)

## Diagnosis

1. `Equality_domain.coop_eval` (`equality_domain.ml:229–246`) evaluates every equivalent expression `e` via `let v', _alarms = oracle e` (line 236), discards `_alarms`, and unconditionally returns `v, Alarmset.none` (line 245) under the assumption that alarms about expressions already stored in the equality set were emitted earlier.
2. `assign_eq` (`equality_domain.ml:375–388`) checks `indeterminate_copy` only at assignment time, so a valid pointer equality `q = p` recorded before deallocation is stored.
3. Neither `free` (unhandled by `Equality_domain`) nor `leave_scope` (`equality_domain.ml:282–288, 528`, which kills only equalities whose lvalues read the outgoing variable's zone, not pointer lvalues storing its address) invalidates `q = p`.
4. When `q` or `p` is later evaluated, `cvalue` raises `assert !\dangling(&q);` and `assert !\dangling(&p);`, while `equality`'s `coop_eval` returns `Alarmset.none`. `Domain_product.merge` (`domain_product.ml:59–61`) intersects the two alarmsets (`Alarmset.inter { !\dangling(...) } Alarmset.none = Alarmset.none`), silently suppressing all dangling-pointer alarms with 100% statement coverage.

## Distinction from Existing Equality Packages (`129`–`131`, `184`)

- Package `129` ([`./frama-c-eva-equality-stale-addrof-kill.md`](./frama-c-eva-equality-stale-addrof-kill.md)): `Hcexprs.syntactic_lvalues` and `Hcexprs.E.replace` not recursing into `Mem` hosts or `Index` offsets inside `AddrOf`/`StartOf` on `Modified` kills.
- Package `130` ([`./frama-c-eva-equality-recursive-unscope-diff.md`](./frama-c-eva-equality-recursive-unscope-diff.md)): `Equality_domain.Make.kill` subtracting `Deleted` zones from `modified_zone` during recursive `leave_scope`.
- Package `131` ([`./frama-c-eva-equality-set-union-choose.md`](./frama-c-eva-equality-set-union-choose.md)): `Equality.Set.union` partition corruption and `Equality.Set.choose` returning an empty class in `equality.ml`.
- Package `184` ([`./frama-c-eva-equality-finalize-call-recursion-substitution.md`](./frama-c-eva-equality-finalize-call-recursion-substitution.md)): `Equality_domain.finalize_call` ignoring `_recursion` base substitution on recursive calls.
- Package `200` is completely orthogonal: it is an alarm-suppression bug in `coop_eval` returning `Alarmset.none` across `Domain_product.merge` whenever tracked pointers become dangling via `free()` or `leave_scope`.

## Duplicate Search

Checked [`./README.md`](./README.md), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and live `pub/frama-c` issues and merge requests via read-only `glab api` searches (`coop_eval`, `equality dangling`, `dangling`, `Alarmset.none`). No existing upstream issue or MR matches this defect.

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian GNU/Linux 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- [`./repro/200-eva-equality-coop-eval-suppresses-dangling-alarms.sh`](./repro/200-eva-equality-coop-eval-suppresses-dangling-alarms.sh) exits `1` (`RESULT: bug present (free=0, scope=0)`):
  - `free` witness: 2 escaping-address alarms under `-eva-domains cvalue`, 0 alarms under `-eva-domains cvalue,equality`.
  - `scope` witness: 2 escaping-address alarms under `-eva-domains cvalue`, 0 alarms under `-eva-domains cvalue,equality`.
