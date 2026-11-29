"""Dynamic guardrail oracle, E-ACSL diagnostic hints, selftest, and security-properties reporting."""

from __future__ import annotations

import contextlib
import hashlib
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Iterable
from pathlib import Path

import cache
import crash_replay
import fuzz_build
import sandbox_exec
from eacsl_fuzz_telemetry import (
    _TEST_UNIT_WRITTEN_RE,
    GUARDRAIL_PER_INPUT_TIMEOUT_S,
    _facade_attr,
)
from eacsl_toolchain import is_eacsl_instrumented
from failure_identity import (
    parse_eacsl_failure,
    parse_eacsl_resource_abort,
    parse_link_stub_abort,
)
from fingerprint import make_fingerprint
from fuzz_common import (
    _artifact_kind,
    _in_agent_scratch,
    derive_seed,
    sha256_file,
)
from resources import FUZZ_RSS_LIMIT_MB
from sandbox_exec import Limits

_COVERAGE_LINE_RE = re.compile(
    r"^(?:UN)?COVERED_FUNC: hits: (\d+) edges: \d+/\d+ (\S+) .*$|^COVERAGE:\s*$|^stat::number_of_executed_units: (\d+)\s*$"
    r"|^[ \t]*UNCOVERED_PC: .*$",
    re.MULTILINE,
)


def parse_guardrail_reach(output: str, functions: list[str] | None) -> tuple[dict, str]:
    """
    What a guardrail replay executed, from libFuzzer's -print_coverage, and the output without those
    lines (a report can run to hundreds of them, which would push a failure out of any log tail).

    E-ACSL moves a contract into `__gen_e_acsl_<fn>`, so a function counts as reached through either
    name. A function in neither list was inlined or not instrumented: its reach is unknown (None).
    """
    hits: dict[str, int] = {}
    executed: int | None = None
    for m in _COVERAGE_LINE_RE.finditer(output or ""):
        if m.group(3) is not None:
            executed = int(m.group(3))
        elif m.group(2) is not None:
            hits[m.group(2)] = hits.get(m.group(2), 0) + int(m.group(1))
    by_fn: dict[str, int | None] = {}
    for fn in functions or []:
        names = [n for n in (fn, f"__gen_e_acsl_{fn}") if n in hits]
        by_fn[fn] = sum(hits[n] for n in names) if names else None
    reach = {
        "measured": bool(hits),
        "executed_inputs": executed,
        "functions": by_fn,
        "unreached": sorted(fn for fn, n in by_fn.items() if n == 0),
    }
    return reach, re.sub(r"\n{2,}", "\n", _COVERAGE_LINE_RE.sub("", output or ""))


def classify_guardrail(returncode: int, timed_out: bool, output: str) -> dict:
    has_unsound = bool(re.search(r"[Ww]arning:\s*(?:no sound verdict for|unsound verdict)", output or ""))
    if has_unsound:
        if returncode == 0 and not timed_out:
            return {
                "status": "guardrail_error",
                "reason": "E-ACSL emitted unsound verdict warning during execution",
                "unsound": True,
            }
        return {
            "status": "guardrail_error",
            "reason": "Assertion failed under unsound E-ACSL verdict",
            "unsound": True,
            "failure": _facade_attr("parse_eacsl_failure", parse_eacsl_failure)(output),
        }
    if returncode == 0 and not timed_out:
        return {"status": "passed_dynamic_oracle"}
    if (stub_abort := parse_link_stub_abort(output)) is not None:
        return {
            "status": "guardrail_error",
            "reason": (
                f"Guardrail binary hit address-flow link stub {stub_abort['symbol']} "
                f"(caller: {stub_abort.get('caller') or 'unknown'}): pipeline reach defect, not a contract violation."
            ),
            "failure": None,
            "link_stub_abort": stub_abort,
        }
    failure = _facade_attr("parse_eacsl_failure", parse_eacsl_failure)(output)
    if failure is None and (abort := parse_eacsl_resource_abort(output)):
        return {
            "status": "guardrail_error",
            "reason": (
                f"The E-ACSL runtime stopped on its own {abort['resource']} limit ({abort['message']}): "
                "no check failed, so this says nothing about the contract."
            ),
            "failure": None,
            "eacsl_resource_abort": abort,
        }
    if failure is None:
        return {
            "status": "guardrail_error",
            "reason": "Binary failed without a recognizable E-ACSL failure report.",
            "failure": None,
        }
    if failure.get("annotation_rte"):
        return {
            "status": "rejected_overconstrained",
            "reason": (
                "An ACSL annotation evaluated an undefined term at runtime under E-ACSL's 3-valued partial logic "
                "(e.g. unguarded division/modulo by zero or invalid pointer dereference inside a contract/assertion)."
            ),
            "annotation_rte": True,
            "failure": failure,
        }
    if failure["is_rte"]:
        return {
            "status": "code_fault",
            "reason": "An RTE assertion failed on a real input: code defect candidate, not evidence against the proposed contract.",
            "fingerprint": make_fingerprint(
                failure["file"], failure["function"], failure["alarm_kind"] or failure["kind"], failure["predicate"]
            ),
            "failure": failure,
        }
    return {
        "status": "rejected_overconstrained",
        "reason": "A proposed ACSL annotation failed at runtime on a real corpus/test input.",
        "failure": failure,
    }


# Part of the verdict cache key: raise it when the fields a guardrail verdict carries change, so that a
# verdict stored without them is not returned. (2: the dynamic_oracle_fields. 3: `excluded_root_causes`.)
GUARDRAIL_VERDICT_FIELDS = 3
MAX_HINTED_UNCHECKED_CLAUSES = 5
_UNCHECKED_HINT_STATUSES = ("passed_dynamic_oracle", "rejected_overconstrained", "compile_error", "guardrail_error")


def dynamic_oracle_fields(ignored: list[dict] | None, checked: list[str] | None) -> dict:
    """
    What a guardrail run could not have executed, from its build's `ignored_annotations`
    (eacsl_toolchain.attribute_ignored_annotations) and the functions it checks:

      ignored_annotations                  the build's list, unchanged
      unchecked_clauses                    the clauses of the checked functions E-ACSL generated no check
                                           for: {function, kind, label, clause, file, line, reason, via}
      dynamic_oracle_incomplete            True when `unchecked_clauses` is not empty
      dynamic_oracle_incomplete_functions  the functions that have one, sorted
      unattributed_ignored_annotations     the ignored annotations no function could be read for

    An ignored annotation counts against a function only when E-ACSL reported it inside a declaration
    of that function (its contract, on the definition or on a prototype, or its body), or when a
    clause of that function uses, directly or through other logic definitions, a `predicate` or
    `logic` E-ACSL reported at its definition; `via` is then the name the clause uses, and `file`,
    `line` and `reason` are those of the definition. Annotations of other functions, and clause kinds
    E-ACSL never executes (`expected_check` false: decreases, terminates, exits), do not count. With
    no checked function named, every function of the build counts. An annotation that cannot be tied
    to a function is listed apart and does not set the flag: nothing is guessed.

    Every value is None when `ignored` is None: the caller has no build report, and the run then does
    not know whether its oracle was complete.
    """
    if ignored is None:
        return {
            "ignored_annotations": None,
            "unchecked_clauses": None,
            "dynamic_oracle_incomplete": None,
            "dynamic_oracle_incomplete_functions": None,
            "unattributed_ignored_annotations": None,
        }
    names = {f.strip() for f in checked or [] if f and f.strip()}
    unchecked: list[dict] = []
    unattributed: list[dict] = []
    seen: set[tuple] = set()

    def _add(function: str, clause: dict, entry: dict, via: str | None) -> None:
        if names and function not in names:
            return
        item = {
            "function": function,
            "kind": clause.get("kind"),
            "label": clause.get("label") or "",
            "clause": clause.get("text"),
            "file": entry.get("file"),
            "line": entry.get("line"),
            "reason": entry.get("reason"),
            "via": via,
        }
        key = tuple(item[k] for k in ("function", "kind", "label", "clause", "file", "line"))
        if key not in seen:
            seen.add(key)
            unchecked.append(item)

    for entry in ignored:
        if not entry.get("expected_check", True):
            continue
        if entry.get("function"):
            _add(str(entry["function"]), entry.get("clause") or {}, entry, None)
        elif entry.get("used_by"):
            for user in entry["used_by"]:
                _add(str(user.get("function")), user.get("clause") or {}, entry, user.get("via"))
        else:
            unattributed.append(entry)
    return {
        "ignored_annotations": ignored,
        "unchecked_clauses": unchecked,
        "dynamic_oracle_incomplete": bool(unchecked),
        "dynamic_oracle_incomplete_functions": sorted({c["function"] for c in unchecked}),
        "unattributed_ignored_annotations": unattributed,
    }


def _clip(text: object, limit: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def unchecked_clause_hints(res: dict) -> list[str]:
    """
    Hints for the clauses E-ACSL did not execute (`unchecked_clauses`, `unattributed_ignored_annotations`):
    which clause of which function, why, and the usual remedy. Nothing for a status that tells the
    prover to leave its contract alone (a code fault, a hang, a failure outside the checked functions).
    """
    if res.get("status") not in _UNCHECKED_HINT_STATUSES:
        return []
    if res.get("replay_hang") or res.get("outside_checked_functions"):
        return []
    hints: list[str] = []
    clauses = res.get("unchecked_clauses") or []
    by_function: dict[str, list[dict]] = {}
    for clause in clauses:
        by_function.setdefault(str(clause.get("function")), []).append(clause)
    for function in sorted(by_function):
        items = by_function[function]
        shown = []
        for c in items[:MAX_HINTED_UNCHECKED_CLAUSES]:
            name = " ".join(p for p in (c.get("kind") or "annotation", c.get("label")) if p)
            text = f": {_clip(c['clause'], 120)}" if c.get("clause") else ""
            where = f"{c.get('file')}:{c.get('line')}"
            if c.get("via"):
                shown.append(
                    f"`{name}`{text}, through `{c['via']}`, which rests on a definition E-ACSL could not "
                    f"translate ({where}: {_clip(c.get('reason'), 200)})"
                )
            else:
                shown.append(f"`{name}`{text} ({where}: {_clip(c.get('reason'), 200)})")
        more = len(items) - len(shown)
        hints.append(
            f"E-ACSL did not execute {len(items)} clause(s) of {function}: {'; '.join(shown)}"
            f"{f'; and {more} more in `unchecked_clauses`' if more > 0 else ''}. E-ACSL warned `Ignoring annotation` "
            "and generated no check for them, so this run is no runtime evidence for them, whatever its status "
            "(`dynamic_oracle_incomplete`)."
        )
    reasons = [str(c.get("reason") or "") for c in clauses]
    if any("quantification" in r for r in reasons):
        hints.append(
            "E-ACSL executes a quantifier only when each bound variable has explicit integer bounds on both sides, "
            "written with '<' or '<=': '\\forall integer k; 0 <= k < n ==> ...'. Give the quantifier (in the clause, "
            "or in the predicate it uses) such bounds and run the guardrail again."
        )
    if any("loop variant using GMP" in r for r in reasons):
        hints.append(
            "E-ACSL executes a loop variant only when it can compute it in a C integer type: it does with 'int' "
            "or 'unsigned int' operands, while a difference of 'size_t' values or a 'logic integer' function "
            "needs GMP and is ignored. The termination of that loop was not checked at runtime: it rests "
            "on the WP proof alone."
        )
    if any("quantification" not in r and "loop variant using GMP" not in r for r in reasons):
        hints.append(
            "A clause E-ACSL cannot execute is covered by the WP proof only: rewrite it with constructs E-ACSL "
            "executes, or keep it and report it as not dynamically checked."
        )
    lost = res.get("unattributed_ignored_annotations") or []
    if lost:
        where = "; ".join(
            f"{e.get('file')}:{e.get('line')} ({e.get('attribution')}): {_clip(e.get('reason'), 160)}"
            for e in lost[:MAX_HINTED_UNCHECKED_CLAUSES]
        )
        hints.append(
            f"E-ACSL ignored {len(lost)} annotation(s) that could not be tied to a function ({where}). "
            "`dynamic_oracle_incomplete` does not count them: read `unattributed_ignored_annotations` and check "
            "whether a clause of the checked function depends on one."
        )
    return hints


def derive_eacsl_diagnostic_hints(res: dict) -> list[str]:
    """
    Generate concise, actionable diagnostic hints for E-ACSL guardrail rejections and
    instrumentation compile errors, and for what a pass did not test: an empty corpus, dropped
    inputs, unreached functions, and the clauses E-ACSL did not execute (unchecked_clause_hints).
    """
    status = res.get("status")
    if status == "passed_dynamic_oracle":
        passed_hints: list[str] = []
        if res.get("corpus_empty"):
            passed_hints.append(
                "The module corpus is empty: this pass replayed no real input, only mutations of an empty one. "
                "It is not evidence that the contract holds on real inputs; the merged proof records it as an "
                "open assumption."
            )
        hangs = [e for e in res.get("excluded_inputs") or [] if e.get("kind") == "timeout"]
        hung = [str(e.get("input")) for e in hangs]
        if hung:
            meaning = (
                "At least one hang was inside a checked function, so the contract was not tested on that input"
                if any(e.get("in_checked_function") for e in hangs)
                else "A hang outside the checked functions says nothing about this contract"
            )
            passed_hints.append(
                f"{len(hung)} replayed input(s) hung until libFuzzer's per-input timeout and were dropped "
                f"({', '.join(hung)}). {meaning}; the verdict comes from the "
                f"{res.get('corpus_replayed')} input(s) that ran to the end."
            )
        dropped = [e for e in res.get("excluded_inputs") or [] if e.get("failure")]
        if dropped:
            n_causes = len({exclusion_root_cause(e) for e in dropped})
            passed_hints.append(
                f"{len(dropped)} replayed input(s) were dropped because a check failed outside the checked "
                f"functions ({n_causes} root cause(s); the first: {dropped[0].get('crash')}). "
                "That is a defect candidate or an alarm in "
                "other code, not evidence about this contract; `excluded_inputs` lists each one."
            )
        if res.get("excluded_inputs") and res.get("corpus_replayed") == 0 and not res.get("corpus_empty"):
            passed_hints.append(
                "Every replayed corpus input was dropped into `excluded_inputs`: this pass replayed no real input "
                "(passed on no real input: all inputs excluded). It is not evidence that the contract holds on real "
                "inputs."
            )
        if res.get("mutations_skipped"):
            passed_hints.append(
                "The mutation burst was skipped: a mutated input crashed outside the checked functions "
                f"({res['mutations_skipped'].get('crash')}), which says nothing about this contract. "
                "This pass replayed the corpus only."
            )
        unreached = (res.get("reach") or {}).get("unreached") or []
        if unreached:
            passed_hints.append(
                f"This pass tested nothing for {', '.join(unreached)}: no replayed input reached it, so its contract "
                "was not challenged at runtime. The merged proof records this as an open assumption. Keep every "
                "`requires` as weak as the proof allows, because no runtime check will catch an over-constrained one."
            )
        # E-ACSL only warns about a clause it cannot translate: a pass is the one status that hides it.
        passed_hints.extend(unchecked_clause_hints(res))
        return passed_hints
    if status in ("built", "no_crash"):
        return []

    hints: list[str] = []

    def _add(msg: str) -> None:
        if msg not in hints:
            hints.append(msg)

    # Link repair needed a file that is not there (nginx's generated objs/ngx_modules.c): it was not compiled.
    for missing in (res.get("link_repair") or {}).get("missing_sources") or []:
        _add(
            f"Link repair needs {missing.get('file')} (it defines {', '.join(missing.get('symbols') or [])}) and did "
            f"not add it, because the file does not exist: {missing.get('reason')}."
        )
    # Earlier attempts of a repaired build: their failure differs from the last one's (`build_attempts`).
    for attempt in (res.get("build_attempts") or [])[:-1]:
        parts = (attempt, attempt.get("eacsl") or {})
        logs = ", ".join(attempt.get("logs") or []) or "overwritten"
        if any(part.get("killed") for part in parts):
            what = "was killed (SIGKILL)"
        elif any(part.get("killed_suspected") for part in parts):
            what = "stopped in Frama-C without a Frama-C error message (`aborted by Frama-C` only)"
        else:
            continue
        _add(
            f"Build attempt {attempt.get('attempt')} {what}: most likely out of memory or a hard limit, not a "
            f"compile error; check `docker events` for an `oom` event. The report's `compile` is the last attempt's; "
            f"this attempt's logs: {logs}."
        )

    if status == "rejected_overconstrained":
        failure = res.get("failure") or {}
        kind = (failure.get("kind") or "").lower()
        label = (failure.get("label") or "").lower()
        pred = failure.get("predicate") or ""
        loc = f"{failure.get('file', 'unknown')}:{failure.get('line', 0)} in {failure.get('function', 'unknown')}"
        _add(
            f"ACSL annotation failed at runtime on a real corpus input ({loc}, clause={label or kind!r}, "
            f"predicate={pred!r}): your specification is stronger than the actual runtime behavior."
        )
        if res.get("annotation_rte") or failure.get("annotation_rte") or kind == "rte":
            _add(
                "ACSL annotation runtime error (RTE inside specification): unlike WP's 2-valued total logic, "
                "E-ACSL uses 3-valued partial logic and aborts when an annotation evaluates an undefined term "
                "(such as 'x / y' or 'x % y' when 'y == 0', or '*p' / 'buf[i]' on an invalid/out-of-bounds pointer). "
                "Guard partial terms on the left of '==>' or '&&' (e.g. 'y != 0 ==> x % y == 0', "
                "'\\valid_read(p) ==> *p == 0')."
            )
        if "\\valid" in pred:
            _add(
                "Pointer validity clause failed at runtime: if 'len == 0' can occur with a NULL or one-past-end "
                "pointer, guard the clause with 'requires len > 0 ==> \\valid_read(buf + (0 .. len - 1));'."
            )
        if "\\initialized" in pred:
            _add(
                "Initialization predicate failed at runtime: E-ACSL tracks initialization per byte across "
                "'sizeof(*p)' in flat shadow memory, so '\\initialized(p)' fails on structs with uninitialized "
                "padding bytes or unions initialized via a smaller member. Assert field-level initialization "
                "('\\initialized(&p->field)') rather than whole-struct/union '\\initialized(p)'."
            )
        if "precondition" in kind or "requires" in kind or "requires" in label:
            _add(
                "Precondition failed on a real caller/harness input: never constrain attacker-controlled values "
                "or lengths on untrusted entry functions, and relax bounds that exclude valid caller inputs."
            )
        elif "postcondition" in kind or "ensures" in kind or "ensures" in label:
            _add(
                "Postcondition failed at runtime: check whether the property only holds on success "
                "(guard with '\\result == 0 ==> ...') or whether '\\old(...)' was omitted when comparing to pre-state."
            )
        elif "invariant" in kind or "invariant" in label:
            _add(
                "Loop invariant failed at runtime: check the entry and exit bounds (use '0 <= i <= n', NOT "
                "'0 <= i < n') and verify accumulator relationships against negative or boundary inputs."
            )
        for hint in unchecked_clause_hints(res):
            _add(hint)
        return hints

    if status == "code_fault":
        failure = res.get("failure") or {}
        loc = f"{failure.get('file', 'unknown')}:{failure.get('line', 0)} in {failure.get('function', 'unknown')}"
        _add(
            f"RTE assertion failed at runtime on a real input ({loc}, predicate={failure.get('predicate')!r}): "
            "this is a code defect candidate, NOT a contract error. Do NOT weaken your ACSL contracts to hide it; "
            "stop synthesis and return status 'blocked' (or 'failed' for architect) with this guardrail report in 'evidence'."
        )
        return hints

    if status == "guardrail_error" and res.get("replay_hang"):
        _add(
            f"The dynamic oracle gave no verdict: {res.get('reason')} This says nothing about your contract and it is "
            "NOT a code_fault: do not change your ACSL contracts for it."
        )
        return hints

    if status == "guardrail_error" and res.get("outside_checked_functions"):
        _add(
            f"A check failed outside the checked functions ({res['outside_checked_functions'].get('crash')}): "
            "this says nothing about your contract, and it is NOT a code_fault of the function under proof. "
            "Do not change your ACSL contracts for it; the replay stopped there, so the contract was not tested "
            "on the remaining inputs."
        )
        return hints

    if status in ("compile_error", "guardrail_error"):
        comp = res.get("compile") or {}
        comp_kill = (
            "killed"
            if comp.get("killed")
            else (
                "killed_suspected"
                if comp.get("killed_suspected")
                else fuzz_build._detect_stage_kill(
                    comp.get("returncode"),
                    str(comp.get("stdout") or ""),
                    str(comp.get("stderr") or ""),
                )
            )
        )
        stage_killed = (
            res.get("reason") == "eacsl_stage_killed"
            or comp.get("reason") == "eacsl_stage_killed"
            or comp_kill is not None
        )
        if stage_killed:
            if comp_kill == "killed":
                _add(
                    "E-ACSL build stage was killed (SIGKILL): most likely out of memory (container memory "
                    "limit) or a hard limit, not an ACSL annotation error. Check `docker events` for an "
                    "`oom` event and retry with a larger memory budget; do not rewrite your ACSL contract "
                    "for this failure."
                )
            else:
                _add(
                    "E-ACSL stage 1 stopped in Frama-C without a Frama-C diagnostic message "
                    "(`aborted by Frama-C` only): most likely killed by the container memory limit (OOM), "
                    "not an ACSL annotation or unsupported-construct error. Check `docker events` for an "
                    "`oom` event and retry with a larger memory budget; do not rewrite your ACSL contract "
                    "for this failure."
                )
            for hint in unchecked_clause_hints(res):
                _add(hint)
            return hints
        eacsl_att = res.get("eacsl_compile_attempt") or {}
        if not res.get("build_attempts") and isinstance(eacsl_att, dict) and eacsl_att:
            eacsl_kill = (
                "killed"
                if eacsl_att.get("killed")
                else (
                    "killed_suspected"
                    if eacsl_att.get("killed_suspected")
                    else fuzz_build._detect_stage_kill(
                        eacsl_att.get("returncode"),
                        str(eacsl_att.get("stdout") or ""),
                        str(eacsl_att.get("stderr") or ""),
                    )
                )
            )
            if eacsl_att.get("reason") == "eacsl_stage_killed" or eacsl_kill is not None:
                _add(
                    "The E-ACSL build attempt was killed (most likely container memory limit / OOM; check "
                    "`docker events` for an `oom` event) before falling back to sanitizers."
                )
        log_blob = "\n".join(
            [
                str(res.get("reason") or ""),
                str(comp.get("reason") or ""),
                str(comp.get("stdout") or ""),
                str(comp.get("stderr") or ""),
            ]
        )
        if any(
            k in log_blob.lower()
            for k in ("unbounded quantification", "invalid quantification", "quantification", "\\forall", "\\exists")
        ):
            _add(
                "E-ACSL rejected a quantifier: E-ACSL only executes bounded integer quantifications written as "
                "'\\forall integer k; 0 <= k < n ==> ...' (use mathematical type 'integer' and chained 'lo <= k < hi' bounds)."
            )
        if res.get("unsound") or "unsound" in log_blob.lower() or "no sound verdict for" in log_blob.lower():
            _add(
                "E-ACSL emitted an unsound verdict warning: an assertion was evaluated under an untrusted verdict, "
                "often caused by unsupported C standard library functions (e.g. unmodeled libc conversions) or constructs. "
                "Inspect the execution output and replace unsupported calls with verified or modeled equivalents."
            )
        if any(
            k in log_blob.lower()
            for k in ("not yet supported", "unsupported", "axiomatic", "no body", "comparison of", "\\with")
        ):
            _add(
                "E-ACSL encountered an unsupported ACSL construct (such as an uninterpreted 'axiomatic' logic "
                "function without a definition, or a whole-struct/union comparison 's1 == s2' / functional update "
                "'{ s \\with .x = v }'): rewrite as a concrete 'predicate', bounded '\\forall integer k; 0 <= k < n ==> ...', "
                "or field-by-field scalar comparisons ('s1.x == s2.x')."
            )
        if any(
            k in log_blob.lower() for k in ("annot-error", "syntax error", "unbound logic", "wrong order of clause")
        ):
            _add(
                "ACSL syntax/typing error during E-ACSL build: verify clause order ('requires -> terminates -> exits -> "
                "assigns -> ensures' for functions; 'loop invariant -> loop assigns -> loop variant' for loops), "
                "';' terminators, and intact backslashes (\\valid, \\forall, \\old, \\result)."
            )
        if "not e-acsl-instrumented" in log_blob.lower():
            _add(
                "Guardrail binary lacks E-ACSL instrumentation: ensure '--functions <function_name>' names a "
                "non-inlined C function defined in '--sources'."
            )
        if not hints and status == "compile_error":
            _add(
                "E-ACSL instrumentation/compilation failed: inspect 'compile.stderr' and 'compile.compile_log' "
                "for ACSL annotation or C header errors."
            )
        for hint in unchecked_clause_hints(res):
            _add(hint)
    return hints


def _list_corpus_names(corpus_dir: Path) -> list[str]:
    """Sorted names of regular non-hidden files in `corpus_dir` (lightweight scandir, no file reads)."""
    names: list[str] = []
    try:
        with os.scandir(corpus_dir) as it:
            for entry in it:
                if entry.name.startswith("."):
                    continue
                with contextlib.suppress(OSError):
                    if entry.is_file(follow_symlinks=False):
                        names.append(entry.name)
    except OSError:
        return []
    names.sort()
    return names


def corpus_manifest(corpus_dir: Path, names: Iterable[str] | None = None) -> list[list[str | int]]:
    """Sorted `[name, sha256, size]` manifest of regular non-hidden files in `corpus_dir`.

    When `names` is given, only those filenames are inspected and hashed instead of the whole directory.
    """
    corpus_path = Path(corpus_dir)
    if not corpus_path.is_dir():
        return []
    list_names = _facade_attr("_list_corpus_names", _list_corpus_names)
    sha_fn = _facade_attr("sha256_file", sha256_file)
    candidate_names = list_names(corpus_path) if names is None else sorted(set(names))
    entries: list[list[str | int]] = []
    for name in candidate_names:
        if name.startswith("."):
            continue
        p = corpus_path / name
        with contextlib.suppress(OSError):
            if not p.is_file() or p.is_symlink():
                continue
            st = p.stat()
            entries.append([p.name, cache.file_digest(p) or sha_fn(p), st.st_size])
    return entries


# Corpus files a guardrail always replays: promoted seeds (promote_artifact.py names them
# `seed-<sha256[:16]>`) and crash-derived inputs (libFuzzer artifact prefixes, promoted crashes).
# They are the targeted inputs; libFuzzer's own units are named by their SHA-1 hex digest.
TARGETED_CORPUS_PREFIXES = ("seed-", "crash-", "leak-", "timeout-", "oom-", "slow-unit-", "minimized-from-")


def select_replay_inputs(names: list[str], limit: int | None) -> tuple[list[str], bool]:
    """
    The corpus files a guardrail replays, sorted by name, and whether that is a sample.

    Every targeted file (TARGETED_CORPUS_PREFIXES) is kept, even beyond `limit`. The rest of the
    budget goes to the other files ordered by the SHA-256 of their name: a deterministic sample,
    the same on every machine, that does not favour any name prefix. `limit` None or <= 0 keeps all.
    """
    unique = sorted(set(names))
    if limit is None or limit <= 0 or len(unique) <= limit:
        return unique, False
    targeted = [n for n in unique if n.startswith(TARGETED_CORPUS_PREFIXES)]
    others = [n for n in unique if not n.startswith(TARGETED_CORPUS_PREFIXES)]
    room = max(0, limit - len(targeted))
    others.sort(key=lambda n: hashlib.sha256(n.encode("utf-8", errors="surrogateescape")).hexdigest())
    chosen = sorted(targeted + others[:room])
    return chosen, len(chosen) < len(unique)


def corpus_selection_fields(total: int, replayed: int, sampled: bool) -> dict:
    """The report fields that say which part of the corpus a guardrail replayed."""
    return {
        "corpus_total": total,
        "corpus_replayed": replayed,
        "corpus_sampled": sampled,
        "corpus_empty": total == 0,
    }


# The crash a replay stopped on: a sanitizer's error headline or libFuzzer's own (deadly signal, ...).
_REPLAY_CRASH_RE = re.compile(r"^(?:==\d+==\s*)?ERROR:\s*(?:\w+Sanitizer|libFuzzer):.*$", re.MULTILINE)
_SANITIZER_SUMMARY_RE = re.compile(r"^SUMMARY:\s*(?P<summary>\S.*)$", re.MULTILINE)
# The function of a stack frame, whatever follows it. `_STACK_FRAME_RE` also wants a `.c`/`.h` file and a
# line, so it skips a frame in `gram.y`, in `tables.inc`, or with no line information; deciding that a crash
# is outside the checked functions must see those frames too.
_STACK_FRAME_FN_RE = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+(?P<function>[A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
# How many root causes (exclusion_root_cause) of replayed inputs that crash or hang outside the checked functions a
# guardrail drops before it gives up. Inputs that share one root cause count once.
GUARDRAIL_MAX_EXCLUDED_INPUTS = 8
# The `<kind>::<hash10>` tail of a fingerprint (fingerprint.make_fingerprint): the hash is of the normalized
# predicate, so one defect reported in several callers (QCBOR `\initialized(&uOffset)`) has one tail.
_FINGERPRINT_ROOT_CAUSE_RE = re.compile(r"#[A-Za-z0-9_]+::(?P<kind>[a-z0-9_]+)::(?P<digest>[0-9a-f]{10})$")


def exclusion_root_cause(entry: dict) -> str:
    """
    The root cause an `excluded_inputs` entry counts against GUARDRAIL_MAX_EXCLUDED_INPUTS.

    An E-ACSL failure with a fingerprint is `<kind>::<predicate hash>`, whatever its file and function: the same
    failed predicate reached by many inputs, or reported in many callers of one helper, is one root cause. Any
    other entry (a sanitizer crash, a hang, an annotation failure: no fingerprint) is `input::<name>`, a root
    cause of its own.
    """
    m = _FINGERPRINT_ROOT_CAUSE_RE.search(str(entry.get("fingerprint") or ""))
    if m is not None:
        return f"{m.group('kind')}::{m.group('digest')}"
    return f"input::{entry.get('input')}"


def _add_excluded(causes: dict[str, dict], entry: dict) -> None:
    """Record a dropped input under its root cause (`excluded_root_causes`)."""
    key = exclusion_root_cause(entry)
    cause = causes.setdefault(key, {"root_cause": key, "inputs": [], "crash": entry.get("crash")})
    cause["inputs"].append(entry.get("input"))


def crash_outside_checked_functions(output: str, functions: list[str] | None) -> str | None:
    """
    The crash a guardrail replay stopped on, as one line, when it says nothing about the contract; else None.

    That is the case when E-ACSL reported nothing, a sanitizer or libFuzzer reported a crash (not a timeout or
    an out-of-memory) with a stack, and no frame of that stack is a checked function or its E-ACSL wrapper
    (`__gen_e_acsl_<fn>`). The guardrail build instruments only the checked functions, so such an input
    crashed in other code: a seed or promoted crash that reproduces a known bug elsewhere in the module
    (libmnl `seed-ext-parse-offset-2pow31`: a SEGV in `mnl_attr_ok` stopped every guardrail of module `attr`).
    Without `functions`, or without a stack, nothing is excused.
    """
    if not functions or _facade_attr("parse_eacsl_failure", parse_eacsl_failure)(output) is not None:
        return None
    headline = _crash_headline_outside(output, functions)
    if headline is None:
        return None
    summary = _SANITIZER_SUMMARY_RE.search(output, headline.start())
    text = summary.group("summary") if summary else headline.group(0)
    return re.sub(r"\s+", " ", text).strip()[:300]


def _checked_names(functions: list[str]) -> set[str]:
    """The checked functions and their E-ACSL wrappers (`__gen_e_acsl_<fn>`)."""
    return set(functions) | {f"__gen_e_acsl_{fn}" for fn in functions}


def _crash_headline_outside(output: str, functions: list[str]) -> re.Match[str] | None:
    """The crash headline of a replay (not a timeout or an out-of-memory) whose stack has no checked function."""
    headline = _REPLAY_CRASH_RE.search(output or "")
    if headline is None or re.search(r"timeout|out-of-memory", headline.group(0), re.IGNORECASE):
        return None
    frames = [m.group("function") for m in _STACK_FRAME_FN_RE.finditer(output, headline.start())]
    if not frames or any(name in _checked_names(functions) for name in frames):
        return None
    return headline


def failure_outside_checked_functions(failure: dict | None, output: str, functions: list[str] | None) -> str | None:
    """
    The E-ACSL failure a guardrail replay stopped on, as one line, when it says nothing about the contract; else None.

    That is the case when E-ACSL names the function of the failed check, that function is not a checked
    function or its wrapper, and no frame of the stack libFuzzer printed is one either. `-rte-select` and
    `-e-acsl-functions` normally keep other functions uninstrumented, but a checked function Frama-C does not
    know (a header `static inline` nothing in the translation unit calls: `rte_select_dropped`) drops the
    selection and the whole module is instrumented (minmea `minmea_tocoord`: every replay stopped on the
    known signed overflow of `minmea_scan`). A failure below a checked function (a callee it reached) is
    kept: the checked function may have caused it. Without `functions`, a named function or a stack,
    nothing is excused.
    """
    if not functions or not failure:
        return None
    function = str(failure.get("function") or "")
    if function in ("", "unknown", "unknown_function") or function in _checked_names(functions):
        return None
    if _crash_headline_outside(output, functions) is None:
        return None
    what = failure.get("label") or failure.get("alarm_kind") or failure.get("kind") or "check"
    where = f"{failure.get('file')}:{failure.get('line')} in {function}"
    text = f"E-ACSL {what}: {failure.get('predicate') or ''} at {where}"
    return re.sub(r"\s+", " ", text).strip()[:300]


def replay_hang(output: str, crash_input: str | None) -> str | None:
    """
    The hang a guardrail replay stopped on, as one line, or None.

    That is libFuzzer's per-input alarm with its `timeout-` artifact and no E-ACSL report: the input never finished,
    so no check of the contract failed on it. The sandbox's wall limit is not one (no input is named).
    """
    if not crash_input or _artifact_kind(Path(crash_input).name) != "timeout":
        return None
    if _facade_attr("parse_eacsl_failure", parse_eacsl_failure)(output) is not None:
        return None
    headline = _REPLAY_CRASH_RE.search(output or "")
    if headline is None or "libFuzzer: timeout" not in headline.group(0):
        return None
    return re.sub(r"^==\d+==\s*", "", headline.group(0)).strip()[:300]


def _hang_entry(input_name: str, why: str, crash_input: str | None, output: str, functions: list[str] | None) -> dict:
    """An `excluded_inputs` entry for a hang; `in_checked_function` tells whether a checked function was on the stack."""
    headline = _REPLAY_CRASH_RE.search(output or "")
    frames = [m.group("function") for m in _STACK_FRAME_FN_RE.finditer(output, headline.start())] if headline else []
    checked = _checked_names(functions or [])
    return {
        "input": input_name,
        "kind": "timeout",
        "crash": why,
        "crash_input": crash_input,
        "in_checked_function": any(name in checked for name in frames),
    }


def _replayed_inputs_of(crash_input: str | None, entries: list[list[str | int]]) -> list[str]:
    """The replayed corpus files whose content is the crash artifact `crash_input` (run-relative), sorted."""
    if not crash_input:
        return []
    path = Path(crash_input)
    sha_fn = _facade_attr("sha256_file", sha256_file)
    digest = cache.file_digest(path) or (sha_fn(path) if path.is_file() else None)
    if not digest:
        return []
    return [str(e[0]) for e in sorted(entries) if e[1] == digest]


def _replayed_input_of(crash_input: str | None, entries: list[list[str | int]]) -> str | None:
    """The first replayed corpus file whose content is the crash artifact `crash_input`, or None."""
    return next(iter(_replayed_inputs_of(crash_input, entries)), None)


def _stage_replay_corpus(scratch_dir: Path, corpus_dir: Path, names: list[str]) -> Path:
    """A scratch copy of the corpus files `names`, so the shared corpus is never changed."""
    replay_corpus = scratch_dir / "replay_corpus"
    if replay_corpus.is_dir():
        shutil.rmtree(replay_corpus, ignore_errors=True)
    replay_corpus.mkdir(parents=True, exist_ok=True)
    for name in names:
        with contextlib.suppress(OSError):
            shutil.copy2(corpus_dir / name, replay_corpus / name)
    return replay_corpus


_CRASH_KIND_ORDER = {"crash": 0, "leak": 1, "timeout": 2, "oom": 3}


def _prefix_artifacts(prefix_dir: Path) -> dict[str, tuple[int, str]]:
    """libFuzzer artifacts (crash-/leak-/timeout-/oom-...) directly under an -artifact_prefix directory."""
    out: dict[str, tuple[int, str]] = {}
    if not prefix_dir.is_dir():
        return out
    sha_fn = _facade_attr("sha256_file", sha256_file)
    for p in prefix_dir.iterdir():
        if p.is_file() and not p.is_symlink() and _artifact_kind(p.name):
            with contextlib.suppress(OSError):
                out[p.name] = (p.stat().st_mtime_ns, sha_fn(p))
    return out


def _run_relative(path: Path) -> str:
    """`path` relative to the run directory (the cwd) in POSIX form, else its absolute POSIX form."""
    resolved = Path(path).resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return resolved.as_posix()


def guardrail_crash_input(prefix_dir: Path, before: dict[str, tuple[int, str]], output: str) -> str | None:
    """
    The crashing input a guardrail replay wrote under its -artifact_prefix directory, run-relative, or None.

    Decided from the directory listing: a file is this run's when it is new or changed since `before`, or when
    libFuzzer's "Test unit written to" line names it at this prefix (a content-addressed rewrite of identical
    bytes can keep the old mtime). Several candidates: crash before leak/timeout/oom, the one libFuzzer named
    first, then by name, so the choice is deterministic.
    """
    prefix_dir = Path(prefix_dir)
    after = _prefix_artifacts(prefix_dir)
    if not after:
        return None
    resolved_prefix = prefix_dir.resolve()
    named: list[str] = []
    for m in _TEST_UNIT_WRITTEN_RE.finditer(output or ""):
        raw = m.group("path").strip()
        try:
            same_dir = Path(raw).parent.resolve() == resolved_prefix
        except (OSError, ValueError):
            same_dir = False
        name = Path(raw).name
        if same_dir and name in after and name not in named:
            named.append(name)
    fresh = {name for name, meta in after.items() if before.get(name) != meta} | set(named)
    if not fresh:
        return None

    def rank(name: str) -> tuple[int, int, str]:
        kind = _artifact_kind(name) or ""
        return (_CRASH_KIND_ORDER.get(kind, 9), named.index(name) if name in named else len(named), name)

    return _run_relative(prefix_dir / min(fresh, key=rank))


def run_guardrail_check(
    binary: Path,
    corpus_dir: Path,
    scratch_dir: Path,
    runs: int = 0,
    timeout_s: int = 600,
    *,
    per_input_timeout: int = GUARDRAIL_PER_INPUT_TIMEOUT_S,
    module: str = "",
    seed: int | None = None,
    use_cache: bool = True,
    use_verdict_cache: bool = True,
    max_corpus_inputs: int = 64,
    functions: list[str] | None = None,
    contract_functions: list[str] | None = None,
    ignored_annotations: list[dict] | None = None,
) -> dict:
    """
    Replay the shared corpus (read-only) plus `runs` mutations. New units land in a scratch
    corpus and crash artifacts in scratch, so the guardrail never mutates shared state.
    The per-input `-timeout`, `-rss_limit_mb` and the mutation `-seed` (derive_seed) are fixed,
    so the same contract on the same build gets the same verdict on any machine.

    The binary must be E-ACSL-instrumented: replaying an uninstrumented build would return 0
    for any contract and produce a vacuous `passed_dynamic_oracle`.

    A pass only says that no replayed input broke a check. `reach` records how often each of
    `functions` ran: a contract on a function no input reached was not tested at all.

    A failure outside `functions` is not held against the contract (failure_outside_checked_functions),
    nor is a sanitizer crash there (crash_outside_checked_functions). On a corpus input either one drops
    the input; on a mutation of the burst either one skips the burst (`mutations_skipped`).
    `contract_functions` are the functions whose annotations the build is limited to (`--functions`;
    default `functions`): a failed annotation is only excused outside them, so a module-wide build that
    only measures the reach of `functions` (`--reach-functions`, an empty list here) excuses RTE
    failures of other code but never a failed annotation.

    `ignored_annotations` is the build's list of the annotations E-ACSL ignored (the build result's
    `ignored_annotations`). The verdict says which clauses of `functions` and `contract_functions`
    were therefore not executed (dynamic_oracle_fields: `unchecked_clauses`,
    `dynamic_oracle_incomplete`), on every status, and the status itself keeps its meaning. Without
    the list those fields are None: the run cannot tell.

    When caching is enabled (`scripts/cache.py`), deterministic passing verdicts
    (`passed_dynamic_oracle`) are cached in the run-local `guardrail` namespace
    keyed by `{binary_sha256, corpus, scratch_corpus, extra_runs, per_input_timeout, seed, module,
    verdict_fields}`. The dynamic_oracle_fields of a cached verdict are computed again from the list
    this call was given. Transient failures (`rejected_overconstrained`, `code_fault`) are never cached.
    """
    binary = Path(binary)
    corpus_dir = Path(corpus_dir)
    scratch_dir = Path(scratch_dir)
    # The functions whose reach is measured and the ones the build's annotations are limited to: with
    # both named, a clause of either that E-ACSL ignored was not executed.
    oracle_fields = dynamic_oracle_fields(ignored_annotations, [*(functions or []), *(contract_functions or [])])
    if not _facade_attr("is_eacsl_instrumented", is_eacsl_instrumented)(binary):
        err_verdict: dict[str, object] = {
            "status": "guardrail_error",
            "reason": f"{binary} is not E-ACSL-instrumented; refusing to report a vacuous dynamic-oracle pass.",
            "failure": None,
            "corpus_dir": str(corpus_dir),
            "crash_input": None,
            **oracle_fields,
        }
        err_verdict["diagnostic_hints"] = derive_eacsl_diagnostic_hints(err_verdict)
        return err_verdict
    scratch_dir.mkdir(parents=True, exist_ok=True)
    scratch_corpus = scratch_dir / "new_units"
    scratch_corpus.mkdir(parents=True, exist_ok=True)
    corpus_dir.mkdir(parents=True, exist_ok=True)
    seed = derive_seed(binary, module) if seed is None else seed

    corpus_names = _facade_attr("_list_corpus_names", _list_corpus_names)(corpus_dir)
    chosen_names, sampled = select_replay_inputs(corpus_names, max_corpus_inputs)
    replay_manifest: list[list[str | int]] | None = None

    def get_replay_manifest() -> list[list[str | int]]:
        nonlocal replay_manifest
        if replay_manifest is None:
            replay_manifest = corpus_manifest(corpus_dir, names=chosen_names)
        return replay_manifest

    selection = corpus_selection_fields(len(corpus_names), len(chosen_names), sampled)

    g_key: str | None = None
    g_material: dict | None = None
    in_parent_guard = "parent_guard" in binary.as_posix().split("/")
    if use_cache and use_verdict_cache and cache.enabled() and not _in_agent_scratch(binary):
        bin_sha = cache.file_digest(binary)
        if bin_sha is not None:
            manifest = get_replay_manifest()
            g_material = {
                "kind": "guardrail",
                "binary_sha256": bin_sha,
                "corpus": manifest,
                "scratch_corpus": corpus_manifest(scratch_corpus),
                "extra_runs": int(runs),
                "per_input_timeout": int(per_input_timeout),
                "seed": int(seed),
                "module": module,
                "reach_functions": sorted(functions or []),
                "verdict_fields": GUARDRAIL_VERDICT_FIELDS,
            }
            g_key = cache.make_key("guardrail", g_material)
            entry = cache.lookup("guardrail", g_key, include_run=not in_parent_guard)
            if entry is not None:
                cached = dict(entry.data.get("verdict") or {})
                if cached.get("status") == "passed_dynamic_oracle":
                    cached.update(selection)
                    cached["corpus_replayed"] = max(0, len(manifest) - len(cached.get("excluded_inputs") or []))
                    cached["corpus_dir"] = str(corpus_dir)
                    cached["crash_input"] = None
                    cached["cache"] = {"hit": True, "key": g_key}
                    cached.update(oracle_fields)  # of the build this call is about, not of the stored one
                    cached["diagnostic_hints"] = derive_eacsl_diagnostic_hints(cached)
                    return cached

    # A replay stops at its first crash. An input that crashes outside the checked functions says nothing about
    # the contract: drop it and replay the rest (crash_outside_checked_functions), for at most a few root causes
    # (exclusion_root_cause). So does an input that hangs (replay_hang). Each replay starts over, so that `reach`
    # comes from one complete run of the inputs left, and `timeout_s` is the budget of all of them: a hang costs a
    # whole per-input timeout. The scratch copy of the inputs left is made once; a dropped input is removed from it.
    replay_names = list(chosen_names)
    excluded: list[dict] = []
    causes: dict[str, dict] = {}
    staged: Path | None = None

    def drop(names: Iterable[str]) -> None:
        nonlocal staged
        for dropped_name in names:
            replay_names.remove(dropped_name)
            if staged is not None:
                try:
                    (staged / dropped_name).unlink(missing_ok=True)
                except OSError:
                    staged = None  # copy the inputs left again before the next replay

    mutation_runs = runs
    mutations_skipped: dict | None = None
    hang_stop: str | None = None
    deadline = time.monotonic() + timeout_s
    wall_left = timeout_s
    while True:
        replay_dir = corpus_dir
        if sampled or excluded:
            if staged is None:
                staged = _stage_replay_corpus(scratch_dir, corpus_dir, replay_names)
            replay_dir = staged
        cmd = [
            str(binary.resolve()),
            f"-runs={mutation_runs}",
            f"-timeout={per_input_timeout}",
            f"-rss_limit_mb={FUZZ_RSS_LIMIT_MB}",
            f"-seed={seed}",
            f"-artifact_prefix={scratch_dir.resolve()}/",
            "-print_coverage=1",
            "-print_final_stats=1",
            str(scratch_corpus.resolve()),
            str(replay_dir.resolve()),
        ]
        artifacts_before = _prefix_artifacts(scratch_dir)
        res = sandbox_exec.run_sandboxed(
            cmd,
            writable=[scratch_dir],
            timeout_s=wall_left,
            limits=Limits(cpu_seconds=wall_left * 2, ignore_sigpipe=True),
        )
        reach, combined_out = parse_guardrail_reach(res.stdout + "\n" + res.stderr, functions)
        verdict = classify_guardrail(res.returncode, res.timed_out, combined_out)
        crash_input = (
            None
            if verdict["status"] == "passed_dynamic_oracle"
            else guardrail_crash_input(scratch_dir, artifacts_before, combined_out)
        )
        if verdict["status"] == "passed_dynamic_oracle" or verdict.get("unsound") or res.timed_out:
            break
        hang = replay_hang(combined_out, crash_input)
        if hang is not None:
            still = set(replay_names)
            hung = _replayed_inputs_of(crash_input, [e for e in get_replay_manifest() if e[0] in still])
            if not hung and mutation_runs > 0:
                # A mutation of the burst: the seed is fixed, so the burst would hang there every time.
                mutations_skipped = {"crash_input": crash_input, "kind": "timeout", "crash": hang}
                mutation_runs = 0
            elif not hung:
                hang_stop = f"An input that is not a replayed corpus file hung ({hang})"
                break
            elif len(causes) >= _facade_attr("GUARDRAIL_MAX_EXCLUDED_INPUTS", GUARDRAIL_MAX_EXCLUDED_INPUTS):
                max_excl = _facade_attr("GUARDRAIL_MAX_EXCLUDED_INPUTS", GUARDRAIL_MAX_EXCLUDED_INPUTS)
                hang_stop = f"More than {max_excl} root causes hang or crash replayed inputs elsewhere ({hang})"
                break
            else:
                for hung_name in hung:
                    hang_entry = _hang_entry(hung_name, hang, crash_input, combined_out, functions)
                    excluded.append(hang_entry)
                    _add_excluded(causes, hang_entry)
                drop(hung)
                if not replay_names:
                    hang_stop = f"every replayed input hung or was dropped ({hang})"
                    break
            wall_left = math.ceil(deadline - time.monotonic())
            if wall_left < 1:
                hang_stop = f"The wall budget of {timeout_s} s ran out on inputs that hang ({hang})"
                break
            continue
        failure = verdict.get("failure")
        if failure is not None:
            scope = functions if verdict["status"] == "code_fault" or contract_functions is None else contract_functions
            why = failure_outside_checked_functions(failure, combined_out, scope)
        elif verdict["status"] == "guardrail_error":
            why = crash_outside_checked_functions(combined_out, functions)
        else:
            why = None
        if why is None:
            break
        outside: dict = {"crash": why}
        if failure is not None:
            # A check that failed in other code is neither a `code_fault` nor a refutation of this contract.
            # Unless the input is dropped below, the replay stopped before testing the contract on the rest.
            outside["failure"] = failure
            if verdict.get("fingerprint"):
                outside["fingerprint"] = verdict["fingerprint"]
            verdict = {
                "status": "guardrail_error",
                "reason": (
                    f"A check failed outside the checked functions ({why}) on an input that cannot be dropped "
                    "(not a replayed corpus file); the contract was not tested on the rest."
                ),
                "outside_checked_functions": outside,
                "failure": None,
            }
        still = set(replay_names)
        name = _replayed_input_of(crash_input, [e for e in get_replay_manifest() if e[0] in still])
        if name is None:
            if crash_input is None or mutation_runs <= 0:
                break
            # Not a corpus file: a mutation of the burst. The seed is fixed, so the burst would stop there
            # every time; replay the corpus alone and say so (`mutations_skipped`). This holds for a sanitizer
            # crash as for an E-ACSL failure: either way no checked function is on the stack (nanopb run-1: a
            # UBSan SEGV of `advance_iterator` on a mutation stopped the header guardrail after 64 inputs).
            mutations_skipped = {"crash_input": crash_input, **outside}
            mutation_runs = 0
            wall_left = math.ceil(deadline - time.monotonic())
            if wall_left < 1:
                break
            continue
        # This input failed outside the checked functions on its own stack and scope (`why`), so it may be dropped.
        # It counts against the limit only when its root cause is new: one defect reached by many inputs, or
        # reported in many callers of one helper, is one exclusion (QCBOR run-2: nine inputs, one `uOffset`).
        dropped_entry = {"input": name, **outside}
        max_excl = _facade_attr("GUARDRAIL_MAX_EXCLUDED_INPUTS", GUARDRAIL_MAX_EXCLUDED_INPUTS)
        if exclusion_root_cause(dropped_entry) not in causes and len(causes) >= max_excl:
            verdict["reason"] = (
                f"More than {max_excl} root causes make replayed inputs crash outside the "
                f"checked functions (the last: {why}); the contract was not tested on the rest."
            )
            break
        excluded.append(dropped_entry)
        _add_excluded(causes, dropped_entry)
        drop([name])
        wall_left = math.ceil(deadline - time.monotonic())
        if wall_left < 1:
            break
    dropped_hang = any(e.get("kind") == "timeout" for e in excluded)
    if hang_stop is not None:
        verdict.update(
            status="guardrail_error",
            reason=f"{hang_stop}: the contract was not tested on the rest of the corpus.",
            failure=None,
            replay_hang={"crash": hang_stop, "crash_input": crash_input},
        )
    elif res.timed_out and verdict["status"] == "guardrail_error" and not verdict.get("unsound"):
        verdict.update(
            reason=(
                f"The replay reached its wall limit of {timeout_s} s after {len(excluded)} dropped input(s): "
                "the contract was not tested on the rest of the corpus."
            ),
            replay_hang={"crash": "wall limit", "crash_input": crash_input},
        )
    selection = corpus_selection_fields(len(corpus_names), len(replay_names), sampled)
    verdict.update(
        {
            "excluded_inputs": excluded,
            "excluded_root_causes": list(causes.values()),
            "crash_input": crash_input,
            "reach": reach,
            "returncode": res.returncode,
            "timed_out": res.timed_out,
            "sandbox": res.sandbox,
            "corpus_dir": str(corpus_dir),
            "seed": seed,
            "per_input_timeout": per_input_timeout,
            **selection,
        }
    )
    if mutations_skipped is not None:
        verdict["mutations_skipped"] = mutations_skipped
    if verdict["status"] != "passed_dynamic_oracle":
        verdict["runtime_trace"] = combined_out[-4000:]
    verdict.update(oracle_fields)
    verdict["diagnostic_hints"] = derive_eacsl_diagnostic_hints(verdict)
    if g_key is not None and g_material is not None:
        # Whether an input hangs depends on the machine: such a pass holds for this replay only.
        if verdict["status"] == "passed_dynamic_oracle" and not dropped_hang:
            with contextlib.suppress(OSError, ValueError):
                if in_parent_guard:
                    s_store = cache.shared_store()
                    if s_store is not None and s_store.writable:
                        s_store.put("guardrail", g_key, {}, {"verdict": dict(verdict)}, key_material=g_material)
                else:
                    cache.publish("guardrail", g_key, {}, {"verdict": dict(verdict)}, key_material=g_material)
        verdict["cache"] = {"hit": False, "key": g_key}
    else:
        verdict["cache"] = {"hit": False, "key": None}
    return verdict


CANARY_INPUT = b"FC33" + b"P" * 12
# Reaches neither the open() branch nor the overflow; must run clean (no false alarm, no runtime crash).
CANARY_BENIGN_INPUT = b"BENIGN" + b"P" * 10
# Reaches canary_pick with data[4] != 'S': an uninitialized read that -rte-initialized must report.
CANARY_UNINIT_INPUT = b"UNINX" + b"P" * 11
# The function holding the canary's uninitialized read. An initialization alarm elsewhere (such as
# E-ACSL's unmarked formals, which every input reaches first) must not satisfy the check.
CANARY_UNINIT_FUNCTION = "canary_pick"

# GMP-only mode in a compile log. `e-acsl-gcc -g` passes `-e-acsl-gmp-only` to Frama-C up to 33
# and `-e-acsl-O-gmp-only` from 34 on. The opposite options (`-e-acsl-O-no-gmp-only`) do not match.
_GMP_ONLY_FLAG_RE = re.compile(r"-e-acsl-(?:O-)?gmp-only\b")


def resolve_canary_source() -> Path:
    for base in (Path("/opt/framac-pipeline/templates"), Path(__file__).resolve().parent.parent / "templates"):
        cand = base / "eacsl_canary" / "canary.c"
        if cand.is_file():
            return cand
    raise FileNotFoundError("templates/eacsl_canary/canary.c not found")


def run_selftest(
    work_dir: Path,
    machdep: str = "gcc_x86_64",
    variadic_translation: bool = True,
    runner=subprocess.run,
    replay=None,
) -> dict:
    """
    Build the canary through the production E-ACSL path and check the toolchain contract:
    compile succeeds, gmp-only mode was not triggered, the binary is instrumented, a benign
    input runs clean, the known overflow input is detected (and, ideally, attributed to the
    CANARY_OOB line), and the known uninitialized read is reported as `initialization`. The
    benign run matters because replay counts any non-zero exit as reproduced: a binary that
    crashes on every input would otherwise pass. The canary is always rebuilt: a selftest checks
    the toolchain itself, so it never reads the build cache.
    """
    replay = replay or crash_replay.replay_artifact
    src = resolve_canary_source()
    expected_line = next(
        (
            i
            for i, line in enumerate(src.read_text(encoding="utf-8").splitlines(), start=1)
            if "/* CANARY_OOB */" in line
        ),
        0,
    )
    work_dir.mkdir(parents=True, exist_ok=True)
    comp = fuzz_build.compile_eacsl_binary(
        [str(src)],
        work_dir / "canary",
        machdep,
        cppflags=f"-I{src.parent.as_posix()}",
        variadic_translation=variadic_translation,
        runner=runner,
        use_cache=False,
    )
    log_path = Path(comp["compile_log"])
    log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    checks = {
        "compiled": comp["returncode"] == 0,
        "no_gmp_only": not _GMP_ONLY_FLAG_RE.search(log_text),
        "instrumented_binary": comp["returncode"] == 0
        and _facade_attr("is_eacsl_instrumented", is_eacsl_instrumented)(Path(comp["binary"])),
        "benign_input_clean": False,
        "detects_overflow": False,
        "detects_uninitialized": False,
        "attributes_line": False,
    }
    failure = None
    benign_failure = None
    uninit_failure: dict = {}
    if checks["instrumented_binary"]:
        benign = work_dir / "canary_benign.bin"
        benign.write_bytes(CANARY_BENIGN_INPUT)
        benign_rep = replay(Path(comp["binary"]), benign, work_dir / "scratch")
        checks["benign_input_clean"] = not benign_rep.get("reproduced")
        benign_failure = (
            None if checks["benign_input_clean"] else (benign_rep.get("failure") or benign_rep.get("log_tail"))
        )
        inp = work_dir / "canary_input.bin"
        inp.write_bytes(CANARY_INPUT)
        rep = replay(Path(comp["binary"]), inp, work_dir / "scratch")
        failure = rep.get("failure")
        checks["detects_overflow"] = bool(rep.get("reproduced"))
        checks["attributes_line"] = bool(failure) and int(failure.get("line") or 0) == expected_line
        uninit = work_dir / "canary_uninit.bin"
        uninit.write_bytes(CANARY_UNINIT_INPUT)
        uninit_rep = replay(Path(comp["binary"]), uninit, work_dir / "scratch")
        uninit_failure = uninit_rep.get("failure") or {}
        checks["detects_uninitialized"] = (
            bool(uninit_rep.get("reproduced"))
            and uninit_failure.get("alarm_kind") == "initialization"
            and uninit_failure.get("function", CANARY_UNINIT_FUNCTION) == CANARY_UNINIT_FUNCTION
        )
    required = (
        "compiled",
        "no_gmp_only",
        "instrumented_binary",
        "benign_input_clean",
        "detects_overflow",
        "detects_uninitialized",
    )
    ok = all(checks[k] for k in required)
    return {
        "mode": "selftest",
        "ok": ok,
        "checks": checks,
        "warnings": []
        if checks["attributes_line"] or not ok
        else [
            "E-ACSL detected the canary overflow but did not attribute the CANARY_OOB line; crashes will rely on sanitizer_replay attribution."
        ],
        "frama_c_version": fuzz_build.framac_version(runner),
        "eacsl_gcc": fuzz_build._resolve_eacsl_gcc()[0],
        "variadic_translation": variadic_translation,
        "variadic_fallbacks": comp.get("variadic_fallbacks", []),
        "expected_line": expected_line,
        "failure": failure,
        "benign_failure": benign_failure,
        "uninitialized_failure": uninit_failure or None,
        "compile": {
            k: comp.get(k)
            for k in (
                "returncode",
                "reason",
                "compile_log",
                "binary",
                "frontend_flags",
                "backend_flags",
                "init_hook",
                "reduced_checks",
            )
        },
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


# Why a module's build loaded no property although the run's file turns the engine on: not a warning.
_SECURITY_PROPS_NO_INSTANCE = "no property has an instance in a function of these sources"


def build_security_props(build: dict) -> dict | None:
    """
    The `security_props` record of a module build (fuzz_build.build_module_binary's result): the
    E-ACSL build's, or the one of the E-ACSL attempt the sanitizer build replaced. None when the run's
    MetAcsl properties are off for the E-ACSL build, which is every run without `eacsl` in `meta_engines`.
    """
    for comp in (build.get("compile"), build.get("eacsl_compile_attempt")):
        record = comp.get("security_props") if isinstance(comp, dict) else None
        if isinstance(record, dict):
            return record
    return None


def security_props_warnings(record: dict | None) -> list[str]:
    """
    What the user must see about the MetAcsl properties of an E-ACSL build (its `security_props`): a
    build that lost them all (`dropped`, `error`, a toolchain that cannot take them), then each
    property that is not checked at run time or is checked where the plan did not expect it. Empty
    for a build that checks every property it loaded, and for a module no property has an instance in.
    """
    if not isinstance(record, dict):
        return []
    out: list[str] = []
    status, reason = record.get("status"), str(record.get("reason") or "no reason recorded")
    props = record.get("props") or "the security properties file"
    if status == "dropped":
        names = ", ".join(str(n) for n in record.get("properties") or []) or "every property"
        log = f"; log: {record['log']}" if record.get("log") else ""
        out.append(f"dropped: this binary checks NO MetAcsl property at run time ({reason}); not checked: {names}{log}")
    elif status == "error":
        out.append(f"error: {props} could not be loaded ({reason}); this binary checks no MetAcsl property")
    elif status == "skipped" and reason != _SECURITY_PROPS_NO_INSTANCE:
        out.append(f"skipped: this binary checks no MetAcsl property at run time ({reason})")
    for item in record.get("rejected") or []:
        out.append(
            f"rejected: MetAcsl could not type {item.get('property')} in this module ({item.get('reason')}); "
            "it is not checked at run time"
        )
    for item in record.get("left_out") or []:
        out.append(f"left out: {item.get('property')} is not checked at run time ({item.get('reason')})")
    not_translated = [str(n) for n in record.get("not_translated") or []]
    if not_translated:
        out.append(
            "not translated: no run-time check for "
            + ", ".join(not_translated)
            + " (decided statically, no instance in the instrumented functions, or not translated by E-ACSL)"
        )
    unplanned = record.get("unplanned_instances")
    for name, functions in sorted(unplanned.items()) if isinstance(unplanned, dict) else []:
        out.append(
            f"unplanned instances: {name} is also checked in {', '.join(str(f) for f in functions)}, which "
            "security_props.json does not list as its instances (a violation there links no ledger unit)"
        )
    libc = record.get("libc_contracts")
    if isinstance(libc, dict) and libc.get("status") in ("dropped", "missing") and status == "loaded":
        names = ", ".join(str(n) for n in libc.get("functions") or []) or "the libc writers"
        log = f"; log: {libc['log']}" if libc.get("log") else ""
        out.append(
            f"libc contracts {libc['status']}: the assigns of {names} are not in this build "
            f"({libc.get('reason') or 'no reason recorded'}){log}"
        )
    unchecked = record.get("libc_unchecked")
    calls = sorted(unchecked.items()) if isinstance(unchecked, dict) else []
    if calls and status == "loaded":
        out.append(
            "libc unchecked: "
            + "; ".join(f"{lib} (called in {', '.join(str(f) for f in fns)})" for lib, fns in calls)
            + ": no contract in this build, so no \\writing or \\reading property is checked on what these "
            "calls write or read (WP and Eva, which parse Frama-C's libc, check them)"
        )
    return out


def harness_induced_failures(artifacts: object) -> list[dict]:
    """
    The artifacts whose failure is a MetAcsl precondition the harness itself broke
    (failure_identity: `harness_induced`): {artifact, property, function, caller, fingerprint}.
    `ledger.py ingest-fuzz` makes no candidate of them; the campaign report lists them here.
    """
    out: list[dict] = []
    for art in artifacts if isinstance(artifacts, list) else []:
        failure = art.get("failure") if isinstance(art, dict) else None
        if isinstance(failure, dict) and failure.get("meta_property") and failure.get("harness_induced") is True:
            out.append(
                {
                    "artifact": art.get("artifact"),
                    "property": failure.get("meta_property"),
                    "function": failure.get("function"),
                    "caller": failure.get("caller"),
                    "fingerprint": art.get("fingerprint"),
                }
            )
    return out


def note_security_props(res: dict, record: dict | None) -> None:
    """
    Put a build's `security_props` record and its warnings (`security_props_warnings`) at the top of
    report `res`, and print each warning on stderr. Nothing is added without a record, so the report
    of a run without the engine has the keys it always had.
    """
    if not isinstance(record, dict):
        return
    res["security_props"] = record
    warnings = security_props_warnings(record)
    if warnings:
        res["security_props_warnings"] = warnings
    module = res.get("module") or "module"
    for line in warnings:
        print(f"security props [{module}]: {line}", file=sys.stderr)


def _security_props_kwarg(args) -> dict:
    """`security_props=<--security-props>` for a builder, {} when the option was not given."""
    value = getattr(args, "security_props", None)
    return {"security_props": value} if value is not None else {}
