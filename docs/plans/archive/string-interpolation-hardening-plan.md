# String Interpolation Hardening & PEP 750 Adoption Plan

- **Documentation Hub:** [`../../README.md`](../../README.md)
- **Plans Index:** [`../README.md`](../README.md)
- **Date:** 2026-11-29
- **Basis:** Read-only security and architecture audit of five string-interpolation areas (`pipeline_make.py`, `crash_replay.py` + `repro_bundle.py`, `security_props.py`, `build_capture.py`, and compiler/linker flag assembly across `framac_common.py`, `fuzz_build.py`, `fuzz_coverage.py`, `generate_harness.py`).

This plan is structured as disjoint, worktree-safe packages for a parallel subagent swarm. Each wave has non-overlapping file ownership so workers can execute concurrently in isolated worktrees cut from the current integration branch.

---

## 1. Architectural Guardrails (Mandatory for Every Worker)

1. **Apply PEP 750 (`string.templatelib.Template`, Python 3.14+) only where it fits:**
   - **Approved:** static Python literals for POSIX/Bash script generation (`render_sh`) and optionally GNU Make variable assignments (`make_var_assign`).
   - **Rejected:** runtime-loaded `.acsl` templates (`security_props.py`), Dockerfiles (use JSON exec form + directive validators), `subprocess` commands that do not need a shell (use `argv: list[str]`, `shell=False`), and incremental compiler/linker flag lists (use `list[str]` + token validators + single `shlex.join()`).
2. **Never share one escaper across mixed grammars** (no combined shell+Dockerfile or Make-target+Make-recipe processor).
3. **TDD first:** write a failing regression test for every injection/quoting/edge-case bug before changing production code.
4. **Generated-text & lint gates before commit:**
   - Write files with file-writing/editing tools only (LF line endings, `newline="\n"` when generating files from Python).
   - Run `python tools/check_generated_text.py`, `ruff check scripts tests`, `ruff format --check scripts tests`, `mypy scripts tests`, and `python -m pytest <targeted tests> -n auto`.
5. **Worktree hygiene:** cut every worker worktree from the same verified integration commit (`git merge-base`). Dry-run merges in a scratch worktree before landing.

---

## 2. Wave Topology & Dependency Graph

```text
Wave 0 (Shared Primitives — merge to integration branch before Wave 1)
  ├── W0-A: scripts/shell_templates.py        (PEP 750 render_sh + make_var_assign)
  └── W0-B: scripts/flag_validation.py        (Compiler/linker/Frama-C token validators)

Wave 1 (Parallel Remediation — 5 disjoint workers, all cut from post-Wave-0 HEAD)
  ├── P1: repro_bundle.py + crash_replay.py   (Dockerfile JSON exec form + render_sh)
  ├── P2: security_props.py                   (Stage-2 comment/newline guard + Stage-1 typed validator)
  ├── P3: build_capture.py + run_metadata.py  (list[str] auto-install + FRAMAC_DESTDIR + --)
  ├── P4: framac_common.py + target_env.py + generate_harness.py
  └── P5: fuzz_build.py + fuzz_coverage.py

Wave 2 (Low-priority Make refactor + full integration verification)
  ├── P6: pipeline_make.py                    (make_var_assign + defense-in-depth checks)
  └── V:  Full-suite verification, docs check, and troubleshooting updates
```

---

## 3. Wave 0: Shared Primitives (2 Parallel Workers)

### Package `W0-A`: PEP 750 Template Processors

- **Owned files (new):** `scripts/shell_templates.py`, `tests/test_shell_templates.py`
- **Scope:**
  1. Implement `RawSh(code: str)` (frozen slotted dataclass) and `render_sh(tpl: Template) -> str`:
     - Default `format_spec == ""`: `shlex.quote(str(val))`, rejecting `\0`.
     - `format_spec == "argv"`: `Sequence[str]` (rejecting bare `str`/`bytes`) -> `shlex.join(val)`, rejecting `\0` in every element.
     - `format_spec == "int"`: `int` (rejecting `bool`) -> `str(val)`.
     - `RawSh`: allowed only with `format_spec == ""`; rejects `\0` and `\r`.
     - **Static/runtime assertions on `tpl.strings`:** reject any `Interpolation` whose preceding literal segment has an odd number of unescaped `'` or `"` (forbids `'{x}'` and `"{x}"` context bugs) or follows an unclosed heredoc delimiter (`<<EOF` / `<<'EOF'`); reject `\r` in literal segments; reject `conversion` (`!r`/`!s`/`!a`) and unknown format specs with `ValueError`.
  2. Implement `RawMake(expr: str)` (frozen slotted dataclass) and `make_var_assign(tpl: Template) -> str`:
     - Format specs: `"word"` (single `mk_quote`), `"words"` (space-joined `mk_quote` sequence), `"shjoin"` (`mk_quote(shlex.join(val))`), `"ident"` (`str | Sequence[str]` validated against `^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}\Z`, no `shlex.quote`).
     - Reuse/share `mk_quote` logic (reject `\n`, `\r`, `\0`; `shlex.quote(v).replace("$", "$$")`; escape `#` with `2k+1` backslashes).
     - **Assertions:** rendered line must be single-line matching `^[A-Z0-9_][A-Za-z0-9_.+-]*\s*(:=|=|\?=|\+=)( .*)?\Z`; reject LHS interpolations not tagged `:ident`; reject interpolations inside `'...'` or `"..."`; reject `RawMake` on LHS or with non-empty `format_spec`.
- **Acceptance:** Unit tests covering quoting-context rejection (`'{x}'`, `"{x}"`, heredocs), NUL/CR/LF rejection, `RawSh`/`RawMake` guardrails, and round-trip POSIX `/bin/sh` / GNU Make equivalence.

### Package `W0-B`: Compiler, Linker & Frama-C Token Validators

- **Owned files (new):** `scripts/flag_validation.py`, `tests/test_flag_validation.py`
- **Scope:**
  1. `validate_path_arg(path: str, *, allow_leading_dash: bool = False) -> str`: rejects `\n`, `\r`, `\0`, and leading `@` (clang/gcc response-file injection); rejects or normalizes leading `-` when `allow_leading_dash=False`.
  2. `validate_wl_value(value: str) -> str`: rejects `,` (prevents `-Wl,` option splitting), whitespace, `\n`, `\r`, `\0`.
  3. `validate_c_ident(name: str) -> str` and `validate_machdep(name: str) -> str`: strict ASCII allowlists (`^[A-Za-z_][A-Za-z0-9_]*\Z`, `^[A-Za-z0-9_.-]+\Z`).
  4. `serialize_shell_flags(tokens: Sequence[str]) -> str`: validates tokens against `\n`, `\r`, `\0` and serializes once with `shlex.join(tokens)`.
- **Acceptance:** Unit tests covering `@file`, `-fplugin=...`, `,` in `-Wl,-rpath,...`, newlines, NULs, and non-ASCII identifiers.

---

## 4. Wave 1: Parallel Remediation (5 Disjoint Workers)

All five workers branch from the post-Wave-0 commit and touch strictly disjoint file sets.

### Package `P1`: `Dockerfile` JSON Exec Form & Shell Wrappers (Priority: High)

- **Owned files:** [`../../../scripts/repro_bundle.py`](../../../scripts/repro_bundle.py), [`../../../scripts/crash_replay.py`](../../../scripts/crash_replay.py), [`../../../tests/test_repro_bundle.py`](../../../tests/test_repro_bundle.py) (or new), [`../../../tests/test_crash_replay.py`](../../../tests/test_crash_replay.py)
- **Tasks:**
  1. **Dockerfile `RUN` -> JSON exec form (`repro_bundle.py:987-1030`):**
     - `apt-get` (`L1002-L1005`): validate `packages` against apt package regex (`^[a-z0-9][a-z0-9+.-]+\Z`) and emit `f"RUN {json.dumps(['/bin/sh', '-c', 'apt-get update && apt-get install -y --no-install-recommends -- \"$@\" && rm -rf /var/lib/apt/lists/*', 'sh', *packages])}"`.
     - Compile step (`L1012-L1024`): parse `cppflags`/`ldflags` with `shlex.split` (failing closed on `ValueError`) and emit `f"RUN {json.dumps(argv)}"` directly without `/bin/sh`.
     - `FROM {base_image}` (`L996`): validate single-line OCI image reference (no whitespace, `\r`, `\n`, `\0`, or `--platform`/`AS` tokens).
     - `# Target build recipe: {build_cmd}` (`L1007-L1009`): split on `\r`/`\n` and prefix every line with `# ` (or collapse to single line).
  2. **`run.sh` (`repro_bundle.py:1033-1047`) & `interest.sh` (`crash_replay.py:942-954`) -> `render_sh`:**
     - Replace `IMAGE_TAG="{tag}"` with unquoted `render_sh(t"... IMAGE_TAG={tag} ...")` plus Docker tag length cap (<=128 chars).
     - Rewrite `interest.sh` with `render_sh(t"...")`, pass `--module=...` / `--fingerprint=...` (prevents leading-`-` option confusion), write with `newline="\n"`, and fix `crash_replay.py:941` so `interest.sh` invokes `run_eacsl_fuzz.py` (where `minimize-interest` lives) rather than `crash_replay.py`.
- **Acceptance:** Regression tests prove `\nRUN id`, `$(id)`, `; id`, and multi-line `build_cmd` cannot inject Dockerfile directives or shell commands; `interest.sh` and `run.sh` render valid LF scripts.

### Package `P2`: MetAcsl / ACSL Stage-1 & Stage-2 Hardening (Priority: High)

- **Owned files:** [`../../../scripts/security_props.py`](../../../scripts/security_props.py), [`../../../tests/test_security_props.py`](../../../tests/test_security_props.py)
- **Tasks:**
  1. **Stage-2 `apply_taint` comment/newline breakout (`L3027`, `L3048-L3064`, `L3197`, `L3294-L3300`, `L3385-L3392`, `L3460-L3476`):**
     - Reject (or safely strip before checking) `/*`, `*/`, `//`, `;`, `\r`, `\n`, `\0` in sliced target C expressions (`_call_args`, `_return_check_inserts`) before splicing into `/*@ check ... */` or `/*@ assert ... */`.
     - Replace chained `.replace()` (`L3197`, `L3467`) with single-pass `re.sub(r"\$\{(arg\d+|arg|length|result|predicate)\}", ...)` so earlier argument text containing `${length}` or `${arg1}` cannot be re-expanded.
  2. **Stage-1 `_Templates.render()` defense-in-depth (`L185`, `L222-L230`, `L367`, `L529`, `L882`, `L1071`, `L1114`):**
     - Change `$` to `\Z` in `_STATE_RE` (`L185`) and `_PREDICATE_RE` (`L529`); add `re.ASCII` to `_ident()` (`L438`).
     - Add a per-key syntactic validator table in `_Templates.render()` validating every substitution value against its expected category (`ident`, `ident_list`, `lvalue`, `region`, `expr`, `pred`, `order`) and banning `/*`, `*/`, `//`, `\r`, `\n`, `\0` in all non-block fields.
     - Validate `assigns` terms (`L1071`, `L1114`) and `arg_refs` cast `kind` (`L367`) for comment delimiters/newlines, and include `init_checks` in `meta_text_problems()`.
- **Acceptance:** Regression tests for `send(buf /* */ , len)`, `return /* */ 0;`, cross-placeholder `${length}` inside `arg0`, trailing `\n` in predicates/states, and direct `generate()` calls with unvalidated dicts.

### Package `P3`: Sandboxed Build/Install Commands (`build_capture.py`) (Priority: Med)

- **Owned files:** [`../../../scripts/build_capture.py`](../../../scripts/build_capture.py), [`../../../scripts/run_metadata.py`](../../../scripts/run_metadata.py), [`../../../tests/test_build_capture.py`](../../../tests/test_build_capture.py)
- **Tasks:**
  1. **Eliminate unnecessary `sh -c` in `try_install()` (`build_capture.py:2421-2431`):**
     - Auto-CMake (`L2424-L2425`): call `sandbox_exec.run_sandboxed(["cmake", "--install", str(caches[0].parent.resolve()), "--prefix", str(staging)], ...)` directly (`shell=False`).
     - Auto-Make (`L2426-L2427`): call `sandbox_exec.run_sandboxed(["make", "install", f"DESTDIR={staging}"], ...)` directly (`shell=False`; keep `DESTDIR=` as Make CLI arg so it overrides Makefile assignments).
  2. **De-interpolate `{destdir}` in user `install_command` (`L2419-L2420`):**
     - Pass `FRAMAC_DESTDIR=str(staging)` in `extra_env` and replace `{destdir}` with `"$FRAMAC_DESTDIR"` (preserving behavior for both unquoted `DESTDIR={destdir}` and double-quoted `DESTDIR="{destdir}"`).
  3. **Validation & `--` terminators:**
     - Add NUL-byte check for `install_command` in `run_metadata.py:validate_build_recipe` (`L247-L269`).
     - Add `"--"` before path arguments in `dpkg -S` (`L1635`), `readelf -d` (`L1700`), and `nm` (`L2382`, `L2384`, `L2738`).
- **Acceptance:** Unit tests verifying `sandbox_exec.run_sandboxed` receives `list[str]` (no `sh -c`) for auto-CMake/auto-Make, `FRAMAC_DESTDIR` works with spaces in `staging`, and leading-`-` paths pass safely to `dpkg`/`readelf`/`nm`.

### Package `P4`: `cppflags`, `-cpp-extra-args`, and `-Wl,-rpath` Hardening (Priority: High)

- **Owned files:** [`../../../scripts/framac_common.py`](../../../scripts/framac_common.py), [`../../../scripts/target_env.py`](../../../scripts/target_env.py), [`../../../scripts/generate_harness.py`](../../../scripts/generate_harness.py), [`../../../tests/test_framac_common.py`](../../../tests/test_framac_common.py), [`../../../tests/test_generate_harness.py`](../../../tests/test_generate_harness.py)
- **Tasks:**
  1. **`generate_harness.py`:**
     - Fix unquoted `-include {path}` (`L2339`) and `-include {norm_sa}` (`L3276`).
     - Refactor internal flag assembly (`L177-181`, `L204`, `L2268`, `L2395`, `L3525`) to `list[str]` + `validate_path_arg` from `W0-B`, serializing once via `shlex.join()` when writing `harness_<module>.json`.
     - Validate positional `driver` (`L945`) against leading `@`/`-`; add `re.ASCII` to `_C_IDENT_JUNK` (`L153`); fix Windows `_split_cppflags` (`L1717-1720`) so backslash-escaped quotes are not corrupted before `shlex.split`.
  2. **`framac_common.py`:**
     - Refactor `augment_framac_cppflags` (`L826-860`) to tokenize `base` with `shlex.split`, build a validated `list[str]` (quoting `overlay`, `stubs_posix`, `compat_hdr`, `wrapper`), replace naive `base.split()` (`L858`) with token membership, and serialize once via `serialize_shell_flags()`.
     - Fix `scratch_first_cppflags` (`L701-721`) so newly inserted tokens cannot break single-quoted brief embedding (`'` and `\n`).
  3. **`target_env.py`:**
     - Validate `lib_dir` with `validate_wl_value()` before emitting `f"-Wl,-rpath,{lib_dir}"` / `f"-Wl,-rpath-link,{lib_dir}"` (`L229`).
- **Acceptance:** Regression tests for spaces/metacharacters in `force_includes`, `static_analysis_includes`, `FRAMAC_STUB_OVERLAY_DIR`, `,` in `lib_dir`, `@file` in `driver`, and `'`/`\n` in `scratch_first_cppflags`.

### Package `P5`: `fuzz_build.py` & `fuzz_coverage.py` Flag Assembly (Priority: Med)

- **Owned files:** [`../../../scripts/fuzz_build.py`](../../../scripts/fuzz_build.py), [`../../../scripts/fuzz_coverage.py`](../../../scripts/fuzz_coverage.py), [`../../../tests/test_fuzz_build.py`](../../../tests/test_fuzz_build.py), [`../../../tests/test_fuzz_coverage.py`](../../../tests/test_fuzz_coverage.py)
- **Tasks:**
  1. **`fuzz_build.py`:**
     - Refactor `ld_parts`, `fc_flags`, `backend`/`link`, and shim/fallback object appends (`L280-287`, `L1154-1161`, `L1220-1284`, `L1494-1515`, `L1572-1573`, `L1626`) to `list[str]`, serializing once at the `e-acsl-gcc` boundary.
     - Validate `*sources` (`L1237`, `L1289`, `L1694`) with `validate_path_arg` (blocks `@file` and leading `-`); validate `machdep` and `target_fns` (`L1251-1284`) with `validate_machdep` / `validate_c_ident`.
     - Add `"--"` to `readelf -rW` (`L401`), wrap `shlex.split` (`L1693`, `L1697`) in `ValueError` handling, replace naive `ldflags_extra.split()` (`L283`, `L1157`) with token checks, and switch `" ".join(cmd)` logging (`L1116`, `L1704`, `L1710`) to `shlex.join(cmd)`.
  2. **`fuzz_coverage.py`:**
     - Pass `list[str]` (or `shlex.join` of validated tokens) instead of `" ".join(...)` at `L466`; validate `pre_included` names (`L252`, `L466`) with `validate_path_arg`.
- **Acceptance:** Regression tests for `@response` and `-flag` in `sources`/`pre_included`, invalid `machdep`/`target_fns` in `e-acsl-gcc -F`, and malformed quotes in `cppflags`/`ldflags_extra`.

---

## 5. Wave 2: Low-Priority Make Cleanup & Verification Gate

### Package `P6`: `pipeline_make.py` Typed Assignments (Priority: Low)

- **Owned files:** [`../../../scripts/pipeline_make.py`](../../../scripts/pipeline_make.py), [`../../../tests/test_pipeline_make.py`](../../../tests/test_pipeline_make.py)
- **Tasks:**
  1. Migrate `render_modules_mk()`, `_module_block()`, and `_eva_tuning_lines()` (`L1461-L1546`) onto `make_var_assign(t"...")` from `W0-A` (using `:ident` for `MODULES`/`FUZZ_MODULES`/`EVA_MODULES`/`EVA_TUNE_RUNGS_*`/`EVA_SHARDS_*`/`FUZZ_SECURITY_PROPS_*`, `:word`/`:words`/`:shjoin` for shell-consumed vars, and `RawMake` only for the static `$(error ...)` sentinel at `L1525`). Do **not** add `make_recipe` or modify `templates/pipeline.mk`.
  2. Tighten defense-in-depth: validate `ENTRY_FN_*` (`L871`) against `FUNCTION_RE`, validate `perfn` function keys (`L1014`) against `validate_c_ident`, and guard/escape `$` in `S={SCRIPTS_DIR.as_posix()}` (`L2235`).
- **Acceptance:** Existing `modules.mk` golden tests pass unchanged; new tests verify rejection of non-identifier `ENTRY_FN_*` / `perfn` keys and prerequisite-unsafe values in `FUZZ_SECURITY_PROPS_*`.

### Package `V`: Integration & Release Gate (Coordinator)

1. Dry-run merge `W0-A`, `W0-B`, `P1`-`P6` in a scratch worktree.
2. Run the full validation suite from the repository root:
   ```powershell
   $env:PYTHONIOENCODING="utf-8"
   python tools/check_generated_text.py
   ruff check scripts tests
   ruff format --check scripts tests
   mypy scripts tests
   python -m pytest tests -n auto
   ```
3. Update [`../../troubleshooting/README.md`](../../troubleshooting/README.md) sub-documents for each confirmed bug fixed (specifically the `Dockerfile` injection in `repro_bundle.py`, the `crash_replay.py:941` `minimize-interest` path bug, and the Stage-2 comment breakout in `security_props.py`).
4. Move this plan to `./archive/` and update [`../README.md`](../README.md) once all packages are merged.
