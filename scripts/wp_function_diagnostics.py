"""WP diagnostic hints, verdict limits, open-callback boundary, wraps, and MetAcsl helpers.

Extracted from `scripts/run_wp_function.py` as Layer 1 (depends only on `wp_function_parse`).
"""

import argparse
import contextlib
import json
import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import cache
import contract_refinement
import function_facts
import spec_kb
from acsl_ast import (
    SHAPE_UNKNOWN,
    AcslError,
    contract_shape,
    extract_requires_clauses,
    find_named_clause,
    is_trivial_predicate,
    locate_function_span,
    mask_comments_and_literals,
)
from framac_common import (
    missing_spec_messages,
    parse_missing_spec,
    stub_repair_action,
)
from wp_function_parse import (
    _BOOL_PRED_ERR_RE,
    _C_TYPE_OR_CALL_ERR_RE,
    _CLAUSE_ORDER_ERR_RE,
    _EATEN_BACKSLASH_RE,
    _EMPTY_BEHAVIOR_ERR_RE,
    _INDIRECT_CALL_UNSOUND_RE,
    _LAYER_NAME_RE,
    _LOOP_ESTABLISHED_FAIL_RE,
    _LOOP_PRESERVED_FAIL_RE,
    _PTR_DIFF_EQ_RE,
    _QUOTED_INCLUDE_RE,
    _SMOKE_FAIL_RE,
    _UNTERMINATED_COMMENT_RE,
    _VARIADIC_CALLEE_RE,
    _WHY3_ANOMALY_RE,
    _WHY3_MEMADDR_ERR_RE,
    ASSIGNS_ABSENT,
    ASSIGNS_BEHAVIORS_ONLY,
    CALLS_ANNOTATION_HINT,
    OUT_DIR_LOCKED_REASON,
    PREPROCESSING_FAILED,
    _classify_skipped_spec_messages,
    _dag_function_record,
    _find_and_load_dag,
    _is_alloc_limitation_goal,
    _resolve_facade_attr,
    goal_cost_hints,
)

SECURITY_PROPS_ENV = "FRAMAC_SECURITY_PROPS"
DEFAULT_SECURITY_PROPS = Path("workspace/reports/security_props.json")


# An open-world callback (the DAG's `open_indirect_calls`): WP's own warning gives the line of each call
# it could not resolve, and `calls` annotations name the targets a prover wrote.
_MISSING_CALLS_LINE_RE = re.compile(
    r"^\[wp\]\s+(?P<file>\S+?):(?P<line>\d+):\s+Warning:\s+Missing 'calls'", re.MULTILINE
)
_ACSL_COMMENT_RE = re.compile(r"//@[^\n]*|/\*@.*?\*/", re.DOTALL)
_ACSL_CALLS_RE = re.compile(r"(?<![\w\\])calls\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*;")
OPEN_CALLBACK_FOCUS = "open_callback_boundary_stop_now"
# Goal kinds of the function's own contract: after an unresolved call WP havocs memory and assumes the
# callee may recurse, so these depend on the callback wherever they sit.
_CONTRACT_GOAL_KINDS = ("termination", "assigns clause", "from", "postcondition", "exit")


def _find_macro_loop_lines(c_file: Path, fn_name: str) -> dict[int, str]:
    """Return `{line: macro_name}` for loop-bearing `#define` macro invocations inside `fn_name`."""
    if not c_file.is_file():
        return {}
    try:
        from c_definitions import extract_functions_from_code, extract_macro_definitions

        raw_code = c_file.read_text(encoding="utf-8", errors="replace")
        macros = extract_macro_definitions(raw_code, path=str(c_file))
        loop_macros = {k for k, v in macros.items() if int(v.get("loop_count") or 0) > 0}
        if not loop_macros:
            return {}
        lines: dict[int, str] = {}
        for item in extract_functions_from_code(raw_code, path=str(c_file)):
            if item["name"] == fn_name:
                for tok in item["body_tokens"]:
                    if tok.text in loop_macros:
                        lines.setdefault(tok.line, tok.text)
        return lines
    except Exception:
        return {}


def _facts_record_for(res: dict, facts_dir: Path | None) -> dict | None:
    """The function's facts record from `<facts_dir>/*.json`, or None (fail-open)."""
    if facts_dir is None:
        facts_dir = Path("workspace/reports/facts")
    fn = res.get("function") or ""
    rel = function_facts.work_relative(str(res.get("file") or "")) or str(res.get("file") or "")
    key = function_facts.function_key(rel, fn)
    try:
        for path in sorted(Path(facts_dir).glob("*.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            if doc.get("schema") != function_facts.FACTS_SCHEMA:
                continue
            rec = (doc.get("functions") or {}).get(key)
            if isinstance(rec, dict):
                return rec
    except OSError, ValueError:
        return None
    return None


def _innermost_loop_at(record: dict, line: int) -> dict | None:
    loops = record.get("loops") or []
    cands = [lp for lp in loops if isinstance(lp.get("line"), int) and lp["line"] <= line]
    if not cands:
        return None
    return max(cands, key=lambda lp: (lp.get("parent") is not None, lp["line"]))


def _goal_failure_strategy(goal: dict) -> tuple[str, str]:
    """SESpec-style failure kind -> repair strategy for one unproven goal (by its WP name)."""
    ann = f"{goal.get('kind') or ''} {goal.get('annotation') or ''}".lower()
    if "established" in ann:
        return "weaken", "fails establishment"
    if "preserved" in ann:
        return "adjust", "fails preservation"
    if "loop_variant" in ann or "loop variant" in ann or "decreases" in ann:
        return "progress", "termination"
    if "loop_invariant" in ann:
        return "strengthen", "provability"
    return "regenerate", "unclassified"


def _loop_goal_strategies(unproven_goals: list[dict]) -> str | None:
    """
    One hint mapping each unproven loop goal to its repair strategy (SESpec Alg. 4):
    established -> weaken, preserved -> adjust, both -> regenerate (invalid invariant,
    largest valid subset), provability-only -> strengthen, variant/decreases -> progress fix.
    """
    per_inv: dict[str, set[str]] = {}
    variant_goals: list[str] = []
    for g in unproven_goals:
        kind = str(g.get("kind") or "")
        ann = str(g.get("annotation") or "")
        text = f"{kind} {ann}".lower()
        if "loop_variant" in text or "loop variant" in text or "decreases" in text:
            variant_goals.append(ann or kind)
            continue
        if "loop_invariant" not in text:
            continue
        strat, _ = _goal_failure_strategy(g)
        base = re.sub(r"_(established|preserved)$", "", ann, flags=re.IGNORECASE) or ann or kind
        per_inv.setdefault(base, set()).add(strat)
    if not per_inv and not variant_goals:
        return None
    parts: list[str] = []
    for base, strats in sorted(per_inv.items()):
        if "weaken" in strats and "adjust" in strats:
            parts.append(
                f"regenerate `{base}` (fails BOTH establishment and preservation: invalid, not just weak — drop it)"
            )
        elif "weaken" in strats:
            parts.append(
                f"weaken `{base}` (fails establishment: false before the first iteration — relax it or add a 'requires' holding at loop entry)"
            )
        elif "adjust" in strats:
            parts.append(
                f"adjust `{base}` (fails preservation: not inductive across one iteration, or 'loop assigns' missing/too broad)"
            )
        else:
            parts.append(f"strengthen `{base}` (holds but too weak to imply the postcondition at loop exit)")
    for v in sorted(set(variant_goals)):
        parts.append(
            f"fix progress for `{v}` (variant/measure does not strictly decrease — fix the measure, add the "
            "missing progress fact via a 'loop invariant' or 'requires' (e.g. from a callee's 'ensures' "
            "guaranteeing positive progress), or stop and report a 'proof_gap' / termination finding if the "
            "loop can legitimately fail to progress)"
        )
    return "Failure-kind repair strategy: " + "; ".join(parts) + "."


def _loop_dependency_slice_hint(res: dict, facts_dir: Path | None) -> str | None:
    """InvWeaver-style dependency slice: name the inner/predecessor loop whose exit summary is
    the likely missing fact when a loop preservation goal fails."""
    rec = _facts_record_for(res, facts_dir)
    if not rec:
        return None
    loops = rec.get("loops") or []
    goals = [
        g
        for g in (res.get("unproven_goals") or [])
        if "preserv" in f"{g.get('kind') or ''} {g.get('annotation') or ''}".lower()
        or str(g.get("kind") or "") == "loop_invariant"
    ]
    for g in goals:
        line = g.get("line")
        if not isinstance(line, int):
            continue
        loop = _innermost_loop_at(rec, line)
        if loop is None:
            continue
        children = [lp for lp in loops if lp.get("parent") == loop.get("index")]
        preds = (loop.get("assumption_context") or {}).get("predecessors") or []
        if children:
            inner = ", ".join(f"L{lp['line']}" for lp in children)
            return (
                f"Dependency slice: preservation of the loop at L{loop['line']} fails and it has inner loop(s) "
                f"{inner}; the missing fact is often the inner loop's exit summary — strengthen the inner "
                "loop's invariant first, not just the failing one."
            )
        if preds:
            return (
                f"Dependency slice: the loop at L{loop['line']} assumes from {', '.join(preds)}; check the "
                "predecessor loop's exit summary covers what this loop needs."
            )
    return None


def _report_field_hints(res: dict) -> list[str]:
    """Hints read from report fields, not from failed goals: they hold for a proof that stands, too."""
    hints: list[str] = []
    frame = res.get("frame_summary") or {}
    fn = res.get("function") or "the function"
    if frame.get("assigns_clause") == ASSIGNS_ABSENT:
        hints.append(
            f"The contract of {fn} has no 'assigns' clause (WP: \"No 'assigns' specification for function\"): "
            "nothing was proved about what it writes, so 'assigns_vcs_proven' is false although no goal failed, "
            "and callers must assume it writes everything. Add an 'assigns' clause ('assigns \\nothing;' for a "
            "function that writes no caller-visible memory); do not delete one to make a proof pass."
        )
    elif frame.get("assigns_clause") == ASSIGNS_BEHAVIORS_ONLY:
        named = ", ".join(frame.get("assigns_behaviors") or [])
        hints.append(
            f"The 'assigns' clauses of {fn} sit only in named behaviors ({named}) that do not cover the function "
            "(WP: \"No 'assigns' specification for function\"): outside them nothing was proved about what it "
            "writes, so 'assigns_vcs_proven' is false. Add an 'assigns' clause to the default behavior, or give "
            "every behavior one and state 'complete behaviors;'."
        )
    void_sites = [w for w in res.get("void_object_warnings") or [] if isinstance(w, dict)]
    if void_sites:
        shown = ", ".join(
            f"{w.get('file')}:{w.get('line')}" if w.get("file") else "no location" for w in void_sites[:5]
        )
        more = f" and {len(void_sites) - 5} more" if len(void_sites) > 5 else ""
        hints.append(
            f"WP printed 'Warning: void object' at {shown}{more}: it gives a 'void' object the size of an 'int', "
            "so '\\block_length', pointer arithmetic or '\\object_pointer' on a 'void *' on that line is computed "
            "with the wrong size, and a goal that depends on it can be proved although it is false "
            "('\\block_length(p) == 32' for 'char buf[8]; void *p = buf;'). In your own annotations cast first: "
            "'\\block_length((char *)p)', '(char *)p + n'. Where the line is a libc or callee contract, or C code "
            "that only loads a 'void *', there is nothing to change there: do not build a clause on the size or "
            "the offset it yields. This warning does not change the status."
        )
    return hints


def _hints_for_syntax_error(res: dict, log_text: str, add: Callable[[str], None], hints: list[str]) -> None:
    sc = res.get("syntax_check") or {}
    err_blob = "\n".join(sc.get("errors") or []) + "\n" + (sc.get("raw_log") or "") + "\n" + (log_text or "")
    if _UNTERMINATED_COMMENT_RE.search(err_blob):
        add(
            "An annotation or comment is missing its closing '*/': the C preprocessor stopped with "
            "'unterminated comment' at the line where it opens (see syntax_check.errors). Close that "
            "'/*@ ... */' block; this is an edit in the source, not a missing include path."
        )
    if _EATEN_BACKSLASH_RE.search(err_blob):
        add(
            "Backslash in an ACSL keyword was eaten by string escaping (e.g. \\false -> form-feed + 'alse', "
            "\\forall -> form-feed + 'orall', \\valid -> '\\v' + 'alid', \\t -> tab). Use a Python raw string "
            "r'''...''' or double backslashes when writing ACSL annotations."
        )
    if _CLAUSE_ORDER_ERR_RE.search(err_blob):
        add(
            "Check Frama-C clause ordering: function contracts follow "
            "'requires -> terminates/decreases -> exits -> assigns -> ensures -> behavior' "
            "(since Frama-C 34, terminates/decreases may sit anywhere between requires and behaviors, "
            "and ACSL extensions may precede requires; the exits/assigns/ensures order is still enforced). "
            "Loop annotations MUST sit immediately above 'for'/'while'/'do' in order: "
            "'loop invariant -> loop assigns -> loop variant' ('loop variant' must be last)."
        )
    if _EMPTY_BEHAVIOR_ERR_RE.search(err_blob):
        add(
            "Since Frama-C 34 an empty named behavior ('behavior b: ;') is a fatal annot-error "
            "(\"unexpected token ';'\") in function and statement contracts: give the behavior at least "
            "one clause (assumes/assigns/ensures/...) or remove it."
        )
    if re.search(r"\binvariant\b", err_blob, re.IGNORECASE) and "loop invariant" not in err_blob.lower():
        add(
            "Loop invariants require the 'loop' keyword ('loop invariant ...;') and must be placed "
            "immediately BEFORE the 'for'/'while'/'do' statement, never inside the loop body '{ ... }'."
        )
    if _C_TYPE_OR_CALL_ERR_RE.search(err_blob):
        add(
            "In ACSL quantifiers and logic/predicate definitions, use mathematical 'integer' instead of C types "
            "('int', 'size_t'), chain quantifier bounds as '\\forall integer k; 0 <= k < n ==> ...', and never "
            "call C functions inside ACSL (inline the struct/pointer condition instead)."
        )
    if _BOOL_PRED_ERR_RE.search(err_blob):
        add(
            "ACSL separates terms (values) from predicates (formulas): write 'x == 0' instead of '!x' on C "
            "integers, and use '==>' or '(p1 ==> p2) && (p2 ==> p1)' instead of '? :' when combining predicates."
        )
    if not hints:
        add(
            "ACSL syntax/typing error: check that every clause ends with ';', backslashes are intact "
            "(\\result, \\old, \\valid, \\valid_read, \\separated, \\forall, \\nothing), and function/loop "
            "clause order is respected."
        )


def _hints_for_analysis_error(res: dict, log_text: str, add: Callable[[str], None]) -> None:
    reason = str(res.get("reason") or "")
    if reason.startswith(PREPROCESSING_FAILED):
        add(
            "The C preprocessor (gcc -E) failed before any annotation was read: a missing header or wrong "
            "include path, not an ACSL error and not something a re-run fixes. Re-run with the module's preprocessor "
            "flags: pass --cppflags with the module sidecar's cppflags, as the scheduler's command does (for "
            "workspace_overlay merge-agent, --module takes --cppflags and --sources from the module sidecar "
            "when they are not passed), and leave the contract unchanged."
        )
        return

    if reason == METACSL_SET_ASSIGNS:
        failure = res.get("metacsl_failure") or {}
        callees = ", ".join(failure.get("callees") or [])
        named = (
            f"The contract(s) of {callees} in the parsed sources hold such an `assigns`."
            if callees
            else "No such contract was found in the parsed sources or the headers they include with quotes: "
            "look for it in the other headers of the function's file."
        )
        add(
            "MetAcsl stopped before WP ran (meta_annotate.ml, line 675): a function whose `assigns` holds a set "
            f"(\\union(...), \\inter(...) or {{a, b}}) is called where a \\writing property applies. {named} This "
            "is not a proof problem and a re-run does not fix it: rewrite that contract with one `assigns` term per "
            "location, then re-run `security_props.py run` (it leaves the callers of a set-valued contract it can "
            "read out of the property's targets) and this proof."
        )
        return

    if reason == OUT_DIR_LOCKED_REASON:
        add(
            "Another Frama-C WP run is already writing to this --out-dir (exclusive lock held). "
            "Wait for the active run to finish or invoke run_wp_function.py with a separate --out-dir; "
            "do not run concurrent WP invocations against the same directory."
        )
        return

    display_reason = res.get("reason") or "unknown"
    partial = res.get("partial_verdicts")
    if isinstance(partial, dict) and (
        partial.get("scheduled_vcs") is not None or int(partial.get("completed_vcs") or 0) > 0
    ):
        scheduled = partial.get("scheduled_vcs")
        completed = int(partial.get("completed_vcs") or 0)
        proved = int(partial.get("proved_vcs") or 0)
        timed_out = int(partial.get("timed_out_vcs") or 0)
        unknown = int(partial.get("unknown_vcs") or 0)
        failed = int(partial.get("failed_vcs") or 0)
        cached_to = int(partial.get("cached_timed_out_vcs") or 0)
        breakdown: list[str] = []
        if proved > 0:
            breakdown.append(f"{proved} proved")
        if timed_out > 0:
            to_text = f"{timed_out} timed out"
            if cached_to > 0:
                to_text += f" ({cached_to} cached)"
            breakdown.append(to_text)
        if unknown > 0:
            breakdown.append(f"{unknown} unknown")
        if failed > 0:
            breakdown.append(f"{failed} failed")

        if completed > 0:
            if proved > 0:
                progress = (
                    f"after deciding {completed}/{scheduled} VCs"
                    if scheduled is not None
                    else f"after deciding {completed} {'VC' if completed == 1 else 'VCs'}"
                )
            else:
                unproved_unit = "VC" if completed == 1 else "VCs"
                progress = (
                    f"with {scheduled} {'VC' if scheduled == 1 else 'VCs'} scheduled and {completed} unproved {unproved_unit} logged"
                    if scheduled is not None
                    else f"after logging {completed} unproved {unproved_unit}"
                )
            summary_part = f"WP stopped before writing its report ({display_reason}) {progress}"
            if breakdown:
                summary_part += f": {', '.join(breakdown)}"
        else:
            summary_part = (
                f"WP stopped before writing its report ({display_reason}) after scheduling "
                f"{scheduled} {'VC' if scheduled == 1 else 'VCs'} (no per-VC verdicts logged yet)"
            )

        remedies: list[str] = []
        if cached_to > 0:
            remedies.append(
                "raise --timeout (e.g. --timeout 10 or --timeout 15) to bypass cached Timeout verdicts "
                "instead of replaying them at the same timeout"
            )
        remedies.append("give the WP call dedicated wall time without running the guardrail concurrently")
        remedies.append("or narrow with --prop <clause> / simplify heavy invariants before re-running")
        add(
            f"{summary_part}; {'; '.join(remedies)}. "
            "If it repeats, report status 'blocked' with this reason rather than weakening contracts."
        )
    else:
        add(
            f"Frama-C WP terminated before producing a report (reason: {display_reason}). Re-run once; if it repeats, "
            "report status 'blocked' with this reason rather than weakening contracts."
        )
    unframed_var = res.get("unframed_variadic_callees") or []
    if (
        unframed_var
        or bool(_VARIADIC_CALLEE_RE.search(log_text or ""))
        or bool(_VARIADIC_CALLEE_RE.search(res.get("wp_log_tail") or ""))
    ):
        var_targets = f" ({', '.join(unframed_var)})" if unframed_var else ""
        add(
            f"Frama-C WP does not support variadic function specifications or proof through unframed variadic callees{var_targets}. "
            "Introduce a non-variadic framing stub/contract or isolate the variadic callee in an unverified shell wrapper."
        )


def _hints_for_soundness_issues(
    res: dict,
    soundness: dict,
    aborts_and_unsound: str,
    alloc_skipped: list[str],
    other_skipped: list[str],
    has_mm_hyp: bool,
    mm_sep_hint: str,
    add: Callable[[str], None],
) -> None:
    if "Missing assigns clause" in aborts_and_unsound or "using unguarded behavior assigns" in aborts_and_unsound:
        add(
            "WP reported a missing 'assigns' or 'loop assigns' clause: every loop and every called function "
            "must have an explicit 'loop assigns ...;' / 'assigns ...;' clause (use 'assigns \\nothing;' for "
            "pure functions)."
        )
    if has_mm_hyp:
        add(mm_sep_hint)
    indirect_call_text = "\n".join([aborts_and_unsound, *(str(s) for s in (soundness.get("skipped_rte_guards") or []))])
    if (
        _INDIRECT_CALL_UNSOUND_RE.search(indirect_call_text)
        or "Through function pointer" in indirect_call_text
        or "No 'calls' specification" in indirect_call_text
        or "indirect call present without '//@ calls'" in indirect_call_text
    ):
        add(CALLS_ANNOTATION_HINT)
    if "unproven lemma" in aborts_and_unsound.lower():
        lemma_names = [
            str(g.get("annotation") or "").split(":", 1)[0].strip()
            for g in (res.get("unproven_goals") or [])
            if "lemma" in str(g.get("kind") or "").lower()
        ]
        lemma_names.extend(str(n).strip() for n in (soundness.get("unproven_global_lemmas") or []) if str(n).strip())
        lemma_names = [n for n in dict.fromkeys(lemma_names) if n]
        named = f" ({', '.join(lemma_names[:5])})" if lemma_names else ""
        add(
            f"Unproven global ACSL lemma in scope{named}: WP assumes an unproven lemma without proof for "
            "sibling goals, making the proof unsound. Remove the unproven 'lemma' and do NOT work around "
            "it with a file-scope ghost function (forbidden by the brief and refused at merge); if the "
            "goal requires induction WP cannot prove inline, stop with status 'stalled_after_k_retries' "
            "and proof_gap (reason: 'inductive lemma required: ...')."
        )
    if res.get("wp_why3_anomaly") or _WHY3_ANOMALY_RE.search(aborts_and_unsound):
        add(
            "Why3 backend anomaly during WP goal translation ([Why3 Error] anomaly, e.g. "
            'Invalid_argument("missing free variable") or "unbound variable in of_term" on incompatible '
            "pointer casts): the SMT provers aborted before evaluating the failed goal(s), so this is a "
            "WP/Why3 backend failure rather than a missing precondition. Retry with `--wp-model Bytes` "
            "if pointer casts are present, or report status 'blocked' if the anomaly persists."
        )
    if _SMOKE_FAIL_RE.search(aborts_and_unsound):
        add(
            "Vacuous proof detected (--wp-smoke-tests proved \\false): your 'requires' clauses or loop "
            "invariants are mutually contradictory. Inspect and relax conflicting preconditions."
        )
    missing_spec_set = {
        s.function
        for msg in (soundness.get("tier_b_unsound") or [])
        for s in parse_missing_spec(msg)
        if not s.benign and s.function
    }
    for s in missing_spec_messages(aborts_and_unsound):
        if not s.benign and s.function:
            missing_spec_set.add(s.function)
    missing_spec = sorted(missing_spec_set)
    if missing_spec:
        add(
            f"Callee(s) without any contract: {', '.join(missing_spec)}. Frama-C generated a default contract "
            "that WP then trusted, so this proof does not hold. A contract is needed on one of its declarations: "
            "request it through `strengthening_requests` for a project function, unless the brief lists the "
            "callee under 'Calls Without a Contract'; for an external function, "
            + "; ".join(stub_repair_action(fn) for fn in missing_spec)
            + "."
        )
    if alloc_skipped:
        add(
            "Frama-C WP does not support dynamic allocation clauses ('\\freeable', '\\fresh', "
            "'\\allocable', 'allocates', 'frees') from <stdlib.h> ('not yet supported (skipped)'). "
            "Do NOT write synthetic probe_*.c programs to investigate this limitation; once all "
            "non-allocation goals are proven and the E-ACSL guardrail passes, stop and write "
            "result.json with status 'stalled_after_k_retries'."
        )
    if other_skipped:
        add(
            "Frama-C ignored part of a specification (see 'soundness.tier_b_unsound'): rewrite the unsupported "
            "or misplaced clause so WP checks it."
        )


def _hints_for_unproven_goals(
    res: dict,
    log_text: str,
    alloc_skipped: list[str],
    has_mm_hyp: bool,
    mm_sep_hint: str,
    facts_dir: Path | None,
    add: Callable[[str], None],
) -> None:
    buckets = res.get("unproven_by_bucket") or {}
    unproven_goals = res.get("unproven_goals") or []
    full_log = (log_text or "") + "\n" + (res.get("wp_log_tail") or "")
    if has_mm_hyp:
        add(mm_sep_hint)
    alloc_goals = [g for g in unproven_goals if _is_alloc_limitation_goal(g)]
    if alloc_goals or alloc_skipped:
        add(
            "Frama-C WP does not support dynamic allocation predicates ('\\freeable', '\\fresh', "
            "'\\allocable', 'allocates', 'frees') on malloc/calloc/realloc/free in <stdlib.h>. "
            "These goals cannot be discharged by WP and cannot be worked around in user annotations. "
            "Do NOT create synthetic probe_*.c test files; once all non-allocation goals are proven and "
            "the E-ACSL guardrail passes, stop immediately and write result.json with status "
            "'stalled_after_k_retries'."
        )
    goal_annot_blob = " ".join(f"{g.get('kind') or ''} {g.get('annotation') or ''}" for g in unproven_goals)
    if _PTR_DIFF_EQ_RE.search(goal_annot_blob) or _PTR_DIFF_EQ_RE.search(full_log):
        add(
            r"Pointer-walk anchoring (`p_end - p == 0 ==> p == p_end` or `\base_addr(p) == \base_addr(p_end)`): "
            r"use the ghost-index idiom rather than `p == base + (p - base)` (which breaks E-matching and fails "
            r"on stride > 1 / `Bytes`). Capture an unmodified base pointer (`base`, or "
            r"`/*@ ghost const T *base = p; */`), add `requires \base_addr(base) == \base_addr(p_end);`, "
            r"introduce `/*@ ghost size_t idx = 0; */`, state `loop invariant idx_bound: 0 <= idx <= p_end - base;` "
            r"and `loop invariant ptr_idx: p == base + idx;`, include `idx` in `loop assigns`, and increment "
            r"`/*@ ghost idx++; */`. For pointer-advancing helpers, export "
            r"`ensures res_base: \result != \null ==> \base_addr(\result) == \base_addr(\old(buf));` and "
            r"`ensures res_bound: \result != \null ==> 0 <= \result - \old(buf) <= \old(buf_end) - \old(buf);` "
            r"(callers resynchronize via `/*@ ghost idx = (size_t)(p - buf); */`)."
        )

    if buckets.get("step_a_assigns"):
        add(
            "Step A (Frame Conditions) has unproven 'assigns' / 'loop assigns' goals: fix 'assigns' and "
            "'loop assigns' FIRST before editing loop invariants or postconditions. List every variable "
            "(including loop counter 'i' and accumulators) and memory range modified in the loop or function."
        )
    if buckets.get("step_b_loop_invariant"):
        if _LOOP_ESTABLISHED_FAIL_RE.search(full_log):
            add(
                "Loop invariant ESTABLISHMENT failed: the invariant is false before the first iteration. "
                "Check initial variable values at loop entry or add a 'requires' precondition "
                "(e.g. 'requires n >= 0;' for 'loop invariant 0 <= i <= n;')."
            )
        if _LOOP_PRESERVED_FAIL_RE.search(full_log):
            add(
                "Loop invariant PRESERVATION failed: the invariant is not inductive across an iteration, "
                "or 'loop assigns' is missing/too broad, or the upper bound uses '< n' instead of '<= n' "
                "(at loop exit 'i == n', so write 'loop invariant 0 <= i <= n;')."
            )
        slice_hint = _loop_dependency_slice_hint(res, facts_dir)
        if slice_hint:
            add(slice_hint)
        strategy_hint = _loop_goal_strategies(unproven_goals)
        if strategy_hint:
            add(strategy_hint)
        if not _LOOP_ESTABLISHED_FAIL_RE.search(full_log) and not _LOOP_PRESERVED_FAIL_RE.search(full_log):
            add(
                "Step B (Loops) has unproven goals: ensure 'loop invariant 0 <= i <= n;' uses '<= n' "
                "(not '< n'), bound any accumulator or pointer offset modified in the loop, and place "
                "'loop variant n - i;' AFTER 'loop assigns'."
            )
    if (
        buckets.get("step_c_rte_obligation")
        or buckets.get("step_c_caller_precondition")
        or buckets.get("step_c_contract_postcondition")
    ):
        goal_text = " ".join(f"{g.get('kind') or ''} {g.get('annotation') or ''}".lower() for g in unproven_goals)
        if any(k in goal_text for k in ("mem_access", "index_bound")):
            add(
                "Unproven pointer/array access ('mem_access' / 'index_bound'): add 'requires \\valid(p);' or "
                "'requires n > 0 ==> \\valid_read(buf + (0 .. n - 1));' (guarding 'n > 0' so (NULL, 0) passes "
                "E-ACSL) and bound loop indices with 'loop invariant 0 <= i <= n;'."
            )
        has_data_pointer_value = any(
            "pointer_value" in f"{g.get('kind') or ''} {g.get('annotation') or ''}".lower()
            and "\\valid_function" not in str(g.get("annotation") or "").lower()
            for g in unproven_goals
        )
        if has_data_pointer_value:
            add(
                r"Unproven pointer formation ('pointer_value' under -warn-invalid-pointer, e.g. "
                r"`\object_pointer(p + n)`): WP checks pointer arithmetic at the formation site (such as "
                r"`end = buf + len`), BEFORE any later NULL or empty-window guard runs; "
                r"`requires len > 0 ==> \valid_read(buf + (0 .. len - 1));` alone does not discharge `buf + len` "
                r"when `buf == \null` or on an empty window. Pure-ACSL triage (never edit C code): (1) if the API "
                r"contract forbids NULL and the corpus never passes it, require `buf != \null` (with "
                r"`len > 0 ==> \valid_read(buf + (0 .. len - 1))` or `\object_pointer(buf + len)`); (2) if "
                r"reachable callers or corpus inputs pass `(NULL, 0)` (so `buf != \null` triggers "
                r"`rejected_overconstrained` or violates Rule 3 on an untrusted entry), classify it as a "
                r"`fault_hypothesis` (invalid pointer formation before NULL/empty-window check) or `proof_gap`."
            )
        if any(k in goal_text for k in ("signed_overflow", "unsigned_overflow", "division_by_zero", "shift")):
            add(
                "Unproven arithmetic RTE ('overflow' / 'division_by_zero' / 'shift'): bound the inputs or loop "
                "accumulators via 'requires' / 'loop invariant' so the C expression cannot overflow or divide by 0."
            )
        if "initialization" in goal_text or "\\initialized" in goal_text:
            add(
                "Unproven 'initialization' goal: ensure local buffers are initialized on all paths, add "
                "'requires n > 0 ==> \\initialized(in_buf + (0 .. n - 1));' for caller inputs, or add "
                "'loop invariant \\initialized(out_buf + (0 .. i - 1));' for loops that populate an output buffer."
            )
    for cost_hint in goal_cost_hints(res):
        add(cost_hint)


def derive_wp_diagnostic_hints(
    res: dict, log_text: str = "", facts_dir: Path | None = None, kb_dir: Path | None = None
) -> list[str]:
    """
    Generate concise, actionable diagnostic hints for ACSL syntax errors, WP soundness
    aborts, and unproven goal buckets. When status == 'all_proven', returns only the hints
    about what that proof does not cover (_report_field_hints), usually [].
    `facts_dir` (default workspace/reports/facts) enables loop dependency-slice hints;
    `kb_dir` (default workspace/reports/kb) enables repair-pattern hints from the
    evolved specification knowledge base (spec_kb).
    """
    status = res.get("status")
    if status == "all_proven":
        return _report_field_hints(res)

    hints: list[str] = []

    def _add(msg: str) -> None:
        if msg not in hints:
            hints.append(msg)

    if status == "acsl_syntax_error":
        _hints_for_syntax_error(res, log_text, _add, hints)
        return hints

    if status == "analysis_error":
        _hints_for_analysis_error(res, log_text, _add)
        return hints

    soundness = res.get("soundness") or {}
    aborts_and_unsound = "\n".join(
        list(soundness.get("tier_a_aborts") or [])
        + list(soundness.get("tier_b_unsound") or [])
        + [log_text or "", res.get("wp_log_tail") or ""]
    )
    alloc_skipped, other_skipped = _classify_skipped_spec_messages(res, log_text)
    mm_sep_hint = (
        "WP emitted Typed memory-model separation hypotheses: add explicit "
        "'requires \\separated(p1 + (0 .. n1 - 1), p2 + (0 .. n2 - 1));' preconditions for distinct "
        "pointer parameters."
    )
    has_mm_hyp = bool(
        "Memory model hypotheses" in aborts_and_unsound or soundness.get("checked_memory_model_functions")
    )
    if not soundness.get("ok", True) or status in ("wp_aborted", "unsound_proof"):
        _hints_for_soundness_issues(
            res, soundness, aborts_and_unsound, alloc_skipped, other_skipped, has_mm_hyp, mm_sep_hint, _add
        )

    if res.get("budget_exhausted"):
        _add(
            "Prover iteration or wall-clock budget is exhausted for this function. Stop running WP or writing "
            "probe files immediately and write agents/<id>/scratch/result.json with status 'stalled_after_k_retries' "
            "recording the remaining unproven_goals."
        )

    if res.get("wp_why3_memaddr_limitation") or _WHY3_MEMADDR_ERR_RE.search(aborts_and_unsound):
        _add(
            "Why3 failed with 'Type mismatch between frama_c_wp.memaddr.MemAddr.addr and int' (typically caused by "
            '`assert(!"string_literal")` where WP\'s Cstring table types string literals as `int` IDs against '
            '`MemAddr.null`). When `assert(!"...")` sits on an unreachable default/switch branch, place '
            '`/*@ assert unreachable_branch: \\false; */` immediately BEFORE `assert(!"...");` and bound the '
            'switch variable via `requires` / `loop invariant` so Qed proves `\\false` and prunes the `assert(!"...")` '
            "goal before Why3 translation."
        )

    if res.get("wp_macro_loop_limitation") or soundness.get("macro_loop_warnings"):
        _add(
            "Function expands a file-scope `#define` macro containing an unannotatable C loop (`while`/`for`). "
            "Preprocessor macros cannot carry `/*@ loop invariant */` or `/*@ loop assigns */` at invocation sites "
            "without modifying C code. Prove the function's `assigns` and contract obligations that do not depend "
            "on the macro loop, run the E-ACSL guardrail, and report status 'stalled_after_k_retries' so callers "
            "can still verify against this function's contract."
        )

    if status == "unproven_goals_remain":
        _hints_for_unproven_goals(res, log_text, alloc_skipped, has_mm_hyp, mm_sep_hint, facts_dir, _add)

    unframed_var = res.get("unframed_variadic_callees") or []
    has_variadic_err = bool(_VARIADIC_CALLEE_RE.search(aborts_and_unsound)) or bool(
        _VARIADIC_CALLEE_RE.search(log_text or "")
    )
    if unframed_var or has_variadic_err:
        var_targets = f" ({', '.join(unframed_var)})" if unframed_var else ""
        _add(
            f"Frama-C WP does not support variadic function specifications or proof through unframed variadic callees{var_targets}. "
            "Introduce a non-variadic framing stub/contract or isolate the variadic callee in an unverified shell wrapper."
        )

    for repair in spec_kb.repair_hints_for_goals(res, kb_dir or Path("workspace/reports/kb")):
        _add(repair)
    for field_hint in _report_field_hints(res):
        _add(field_hint)

    return hints


def _read_goal_source(goal: dict, c_file: Path) -> str | None:
    """The file a goal was reported in (contracts often live in a header), or None if it cannot be read."""
    rel = str(goal.get("file") or "")
    for cand in (Path(rel), c_file.parent / rel, c_file.parent / Path(rel).name, c_file):
        with contextlib.suppress(OSError):
            if rel and cand.is_file():
                return cand.read_text(encoding="utf-8", errors="replace")
    return None


def layer_clause_limits(goals: list[dict], c_file: Path) -> dict:
    """
    Classify the proven goals of the MetAcsl classes (LAYER_CLASSES) whose name is an L3-L6 clause
    name by reading their source. A class whose every clause says
    nothing about the function (`\\true`, `x == x`) lands in `classes_without_real_clause`.
    The check is syntactic: a tautology it cannot see stays credited.
    """
    by_class: dict[str, set[str]] = {}
    trivial: set[str] = set()
    unchecked: set[str] = set()
    for goal in goals:
        m = _LAYER_NAME_RE.search(f"{goal.get('kind', '')} {goal.get('annotation', '')}")
        if not m:
            continue
        name = m.group(0)
        by_class.setdefault(goal["obligation_class"], set()).add(name)
        source = _read_goal_source(goal, c_file)
        predicate = find_named_clause(source, name) if source is not None else None
        annotation = str(goal.get("annotation") or "")
        if predicate is None and "check" in str(goal.get("kind") or "").lower() and annotation.startswith(f"{name}:"):
            # An in-code check (name_code_goal): the report row itself carries the predicate WP proved.
            predicate = annotation[len(name) + 1 :].strip()
        if predicate is None:
            unchecked.add(name)
        elif is_trivial_predicate(predicate):
            trivial.add(name)
    return {
        "trivial_layer_clauses": sorted(trivial),
        "unchecked_layer_clauses": sorted(unchecked),
        "classes_without_real_clause": sorted(cls for cls, names in by_class.items() if names <= trivial),
    }


def _read_contract(c_file: Path, fn_name: str, cppflags: str) -> contract_refinement.FunctionContract | None:
    try:
        return contract_refinement.read_function_contract(c_file, fn_name, cppflags)
    except OSError, AcslError:
        return None


def contract_shape_limit(
    c_file: Path, fn_name: str, cppflags: str = "", contract: contract_refinement.FunctionContract | None = None
) -> str:
    """
    The shape of the contract WP proved for `fn_name` (acsl_ast.contract_shape): `functional`,
    `safety_only` or `not_applicable`. The contract is read where Frama-C takes it from: in front of
    the definition in `c_file`, and on the function's declarations in the headers `c_file` includes
    directly, merged (contract_refinement.read_function_contract). A header is looked up beside `c_file`
    and in the `-I` directories of `cppflags`, a relative one against the working directory as the
    preprocessor does; a header that is not found there (a system header, the Frama-C libc) is skipped.
    `unknown` when no contract is found or the source cannot be read: a contract that was not read is
    never reported as `safety_only`. A contract on a header reached only through another header is not read.
    """
    contract = contract or _read_contract(c_file, fn_name, cppflags)
    if contract is None:
        return SHAPE_UNKNOWN
    return contract_shape(contract.text(), returns_void=bool(contract.returns_void))


def frame_only_ensures_limit(
    c_file: Path,
    fn_name: str,
    cppflags: str = "",
    machdep: str = "gcc_x86_64",
    contract: contract_refinement.FunctionContract | None = None,
    work_dir: Path | None = None,
) -> dict:
    """
    Which `ensures` of the proved contract follow from its `requires` and `assigns` alone (use 2 of
    scripts/contract_refinement.py): `{status, ensures, frame_only, not_frame_only, undecided,
    all_frame_only, ...}`. `status` `decided` with `all_frame_only` true means every postcondition
    holds for any body, so the proof is reported with the safety-only ones. `undecided` when the
    contract cannot be read or the probe cannot decide; `not_applicable` without `ensures`.
    """
    contract = contract or _read_contract(c_file, fn_name, cppflags)
    if contract is None or not contract.pieces:
        return {"status": contract_refinement.FRAME_UNDECIDED, "reason": "no contract found", "all_frame_only": False}
    return contract_refinement.frame_only_ensures(contract, c_file, cppflags, machdep, work_dir=work_dir)


def _function_text(c_file: Path, fn_name: str) -> tuple[str, int]:
    """The definition of `fn_name` in `c_file` with its contract, and its first line; ('', 0) when not found."""
    try:
        text = c_file.read_text(encoding="utf-8", errors="replace")
        span = locate_function_span(text, fn_name, path=str(c_file))
    except OSError, AcslError:
        return "", 0
    if span is None:
        return "", 0
    return span.text, span.start_line


def calls_targets(fn_text: str) -> list[str]:
    """The functions named by `//@ calls f, g;` annotations in a function's text, in order."""
    names: list[str] = []
    for comment in _ACSL_COMMENT_RE.findall(fn_text):
        for m in _ACSL_CALLS_RE.finditer(comment):
            names.extend(n.strip() for n in m.group(1).split(","))
    return list(dict.fromkeys(names))


def _open_call_lines(log_text: str, fn_text: str, fn_line: int, exprs: list[str]) -> list[int]:
    """
    Lines of the indirect calls WP could not resolve (its `Missing 'calls'` warning), else the lines of the
    function's text where an open site's expression is called (`p->cb(` or `(*p->cb)(`).
    """
    lines = sorted({int(m.group("line")) for m in _MISSING_CALLS_LINE_RE.finditer(log_text or "")})
    if lines or not fn_text:
        return lines
    code = mask_comments_and_literals(fn_text, acsl="blank", literals=True, on_error="mask")
    found: set[int] = set()
    for expr in exprs:
        spaced = r"\s*".join(re.escape(part) for part in re.split(r"\s+", expr.strip()) if part)
        for m in re.finditer(rf"(?:\(\s*\*\s*)?{spaced}\s*\)?\s*\(", code):
            found.add(fn_line + code.count("\n", 0, m.start()))
    return sorted(found)


def _downstream_of_open_call(goal: dict, call_lines: list[int]) -> bool:
    """
    A goal of the function's own contract, or one on a line after the first open call of the body. A goal on
    the call's own line is not: it is usually about the call's arguments (`\\object_pointer(p->ctx)`), which
    are evaluated before the call and can be proved.
    """
    kind = str(goal.get("kind") or "").strip().lower()
    if "loop" not in kind and kind.startswith(_CONTRACT_GOAL_KINDS):
        return True
    line = goal.get("line")
    return bool(call_lines) and isinstance(line, int) and line > min(call_lines)


def _open_callback_hint(sites: list[dict], downstream: int, other: int) -> str:
    shown = ", ".join(f"`{s.get('expr')}` (type `{s.get('signature')}`)" for s in sites[:3])
    hint = (
        f"Open-world callback: {shown} has no target in the program (no function of that type has its address "
        "taken), so no '//@ calls' or 'assert fp \\in {...}' can name one and WP cannot frame the call: it havocs "
        "memory and may not terminate. Do not name any function in 'calls' at this site. "
    )
    if other:
        return hint + (
            f"{other} unproven goal(s) do not depend on the callback (before the call, not in the contract): prove "
            "those, then finish as below. "
            f"The {downstream} goal(s) in 'open_callback_boundary.downstream_goals' cannot be proved: keep the "
            "contract callers need (never delete 'assigns' or 'ensures'), list them in 'unproven_goals', record the "
            "callback in 'boundary_assumptions' and 'proof_gap', and finish with 'stalled_after_k_retries'."
        )
    return hint + (
        f"Every unproven goal ({downstream}) depends on the callback: stop now. Keep the contract callers need "
        "(never delete 'assigns' or 'ensures'), list these goals in 'unproven_goals', record the callback in "
        "'boundary_assumptions' and 'proof_gap', and finish with 'stalled_after_k_retries'."
    )


def apply_open_callback_boundary(
    res: dict, c_file: Path, fn_name: str, out_dir: Path, dag: dict | None = None, log_text: str | None = None
) -> dict:
    """
    An open-world callback in `fn_name` (the DAG's `open_indirect_calls`, from the Phase 0 model: no function
    of the called pointer's type has its address taken in the program). No `calls` target exists, so WP
    cannot frame the call and the goals after it stay Unknown whatever the contract says. Records
    `open_callback_boundary` in the report; when every unproven goal depends on the call, the focus becomes
    OPEN_CALLBACK_FOCUS so the prover stops instead of spending its retries. A `calls` annotation naming a
    function that is not a type-matched target of the function's call sites is tier-B unsound: that
    function is never the target, and WP would use its contract as an unrecorded assumption about the
    user's callback. Never makes a proof pass: `soundness.ok` and the status only ever get worse.
    """
    if res.get("status") not in ("all_proven", "unproven_goals_remain", "unsound_proof"):
        return res
    dag = dag if dag is not None else _find_and_load_dag(c_file, out_dir)
    rec = _dag_function_record(dag, c_file, fn_name) if dag else None
    sites = [s for s in (rec or {}).get("open_indirect_calls") or [] if isinstance(s, dict) and s.get("expr")]
    if not sites:
        return res
    functions = (dag or {}).get("functions") or {}
    # `internal_callees` holds every edge, the type-matched targets of the closed sites included (a target
    # the function also calls directly is not in `indirect_callees`).
    allowed_keys = {*((rec or {}).get("internal_callees") or []), *((rec or {}).get("indirect_callees") or [])}
    allowed = {str((functions.get(k) or {}).get("name") or str(k).rpartition("#")[2]) for k in allowed_keys}
    fn_text, fn_line = _function_text(c_file, fn_name)
    named = calls_targets(fn_text)
    foreign = [t for t in named if t not in allowed]
    if log_text is None:
        try:
            log_text = (out_dir / f"wp_{fn_name}.log").read_text(encoding="utf-8", errors="replace")
        except OSError:
            log_text = str(res.get("wp_log_tail") or "")
    call_lines = _open_call_lines(log_text, fn_text, fn_line, [str(s["expr"]) for s in sites])
    unproven = list(res.get("unproven_goals") or [])
    downstream = [g for g in unproven if _downstream_of_open_call(g, call_lines)]
    other = [g for g in unproven if not _downstream_of_open_call(g, call_lines)]
    res["open_callback_boundary"] = {
        "sites": sites,
        "call_lines": call_lines,
        "calls_targets": named,
        "foreign_calls_targets": foreign,
        "downstream_goals": [
            {"file": g.get("file"), "line": g.get("line"), "kind": g.get("kind"), "annotation": g.get("annotation")}
            for g in downstream
        ],
        "other_unproven": len(other),
    }
    soundness = res.setdefault("soundness", {})
    hints = [h for h in res.get("diagnostic_hints") or [] if h != CALLS_ANNOTATION_HINT]
    if foreign:
        exprs = ", ".join(str(s["expr"]) for s in sites)
        soundness.setdefault("tier_b_unsound", []).append(
            f"'//@ calls {', '.join(foreign)}' in {fn_name}, which has an open-world callback ({exprs}): no "
            "function of the pointer's type has its address taken in the program, so that function is never the "
            "target and WP would assume its contract for the user's callback without recording it"
        )
        soundness["ok"] = False
        if res.get("status") == "all_proven":
            res["status"] = "unsound_proof"
        res["next_synthesis_focus"] = "tier_b_soundness_fix_required"
        hints.insert(
            0,
            f"Remove '//@ calls {', '.join(foreign)}': {exprs} is an open-world callback (no function of the program has its type and its address taken), so no "
            "function is its target, the 'Call point' goal can never be proved, and the other goals would rest on "
            "that function's unchecked contract. Leave the call without 'calls' and follow the open-world callback "
            "recipe of the brief (Step A).",
        )
    else:
        # Only when the unresolved call is all that makes the run unsound: a missing `assigns`, an unproven
        # lemma or an abort keeps its own focus.
        unrelated = [
            m
            for m in soundness.get("tier_b_unsound") or []
            if not _INDIRECT_CALL_UNSOUND_RE.search(m) and "indirect call present without '//@ calls'" not in m
        ]
        if unproven and not other and not unrelated and not soundness.get("tier_a_aborts"):
            res["next_synthesis_focus"] = OPEN_CALLBACK_FOCUS
        hints.insert(0, _open_callback_hint(sites, len(downstream), len(other)))
    res["diagnostic_hints"] = list(dict.fromkeys(hints))
    return res


def apply_verdict_limits(
    res: dict,
    c_file: Path,
    vacuity: dict | None,
    cppflags: str = "",
    machdep: str = "gcc_x86_64",
    semantic: bool = True,
    work_dir: Path | None = None,
    extra_sources: Sequence[str | Path] | None = None,
) -> dict:
    """
    Record what this verdict covered in `res["limits"]`. `coverage-ledger` credits a proof only when
    the limits are recorded (scripts/ledger.py), and a contradictory contract fails the proof here.
    `vacuity` is None when the check did not run. A proof that stands also records
    `limits.contract_shape` (syntactic), `limits.requires_clauses` (non-trivial preconditions from
    the function's merged contract), and, with `semantic`, `limits.frame_only_ensures` (the probe of
    scripts/contract_refinement.py, one WP run without RTE). Also records `machdep` and included
    `header_digests` for cross-session audit in `ledger.py audit-hypotheses`.
    """
    res.setdefault("machdep", machdep)
    header_digests = cache.collect_header_digests([c_file, *(extra_sources or [])], cppflags)
    if header_digests:
        res["header_digests"] = header_digests
    soundness = res.get("soundness") or {}
    missing_spec = sorted(
        {
            s.function
            for msg in soundness.get("tier_b_unsound") or []
            for s in parse_missing_spec(msg)
            if not s.benign and s.function
        }
    )
    res["limits"] = {
        "vacuity": vacuity or {"status": "not_run", "doomed": []},
        "missing_spec_callees": missing_spec,
        **layer_clause_limits(res.get("layer_goals") or [], c_file),
    }
    mm_hyps = list(soundness.get("checked_memory_model_hypotheses") or [])
    if not mm_hyps:
        mm_fns = [str(fn).strip() for fn in (soundness.get("checked_memory_model_functions") or []) if str(fn).strip()]
        if mm_fns:
            mm_hyps = [{"function": fn, "requires": []} for fn in mm_fns]
    if mm_hyps:
        res["limits"]["memory_model_hypotheses"] = mm_hyps

    unknown_doomed = list(vacuity.get("unknown_doomed") or []) if isinstance(vacuity, dict) else []
    raw_unexplained = vacuity.get("unexplained_fails") if isinstance(vacuity, dict) else 0
    unexplained_fails = (
        raw_unexplained if isinstance(raw_unexplained, int) and not isinstance(raw_unexplained, bool) else 0
    )
    if vacuity and vacuity["status"] == "contradictory":
        names = ", ".join(vacuity["doomed"])
        soundness.setdefault("tier_b_unsound", []).append(f"Failed smoke-test: contract is contradictory ({names})")
        soundness["ok"] = False
        res["soundness"] = soundness
        res["status"] = "unsound_proof"
        res["next_synthesis_focus"] = "tier_b_soundness_fix_required"
        res["diagnostic_hints"] = derive_wp_diagnostic_hints(res, "")
    elif vacuity and (unknown_doomed or unexplained_fails > 0):
        parts: list[str] = []
        if unknown_doomed:
            parts.append(f"unrecognised doomed smoke goals: {', '.join(str(g) for g in unknown_doomed[:5])}")
        if unexplained_fails > 0:
            parts.append(f"{unexplained_fails} unexplained smoke test failure(s)")
        soundness.setdefault("tier_b_unsound", []).append(f"Failed smoke-test: {'; '.join(parts)}")
        soundness["ok"] = False
        res["soundness"] = soundness
        res["status"] = "unsound_proof"
        res["next_synthesis_focus"] = "tier_b_soundness_fix_required"
        res["diagnostic_hints"] = derive_wp_diagnostic_hints(res, "")
    if res.get("status") == "all_proven" and res.get("function"):
        fn_name = str(res["function"])
        contract = _read_contract(c_file, fn_name, cppflags)
        res["limits"]["contract_shape"] = contract_shape_limit(c_file, fn_name, cppflags, contract=contract)
        if contract is not None:
            res["limits"]["requires_clauses"] = [
                clause for clause in extract_requires_clauses(contract.text()) if not is_trivial_predicate(clause)
            ]
        if semantic:
            res["limits"]["frame_only_ensures"] = frame_only_ensures_limit(
                c_file, fn_name, cppflags, machdep, contract=contract, work_dir=work_dir
            )
    return res


def _line_list(raw: str) -> list[int]:
    """`--wrap-lines 193,194`: positive line numbers, or argparse rejects the option."""
    try:
        values = [int(item) for item in raw.split(",") if item.strip()]
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected comma-separated line numbers, got {raw!r}") from None
    if any(value < 0 for value in values):
        raise argparse.ArgumentTypeError(f"line numbers cannot be negative: {raw!r}")
    return values


# The RTE properties a declared wrap line may leave unproved, in the order the check names them; the
# second only with --waive-signed-downcast. Also the -wp-prop names of the check pass.
WAIVABLE_WRAP_PROPERTIES = ("unsigned_overflow", "signed_downcast")
_SIGNED_DOWNCAST_KIND_RE = re.compile(r"(?<![a-z])signed_downcast")


def _wrap_property(goal: dict) -> str | None:
    """The waivable property a goal checks (by its report kind), or None."""
    kind = str(goal.get("kind") or "").lower()
    if "unsigned_overflow" in kind:
        return "unsigned_overflow"
    if _SIGNED_DOWNCAST_KIND_RE.search(kind):
        return "signed_downcast"
    return None


def check_declared_wraps(
    res: dict,
    c_file: Path,
    fn_name: str,
    out_dir: Path,
    wrap_lines: list[int] | None = None,
    wrap_code_lines: list[int] | None = None,
    waive_signed_downcast: bool = False,
    **wp_options,
) -> dict:
    """
    `--no-warn-unsigned` turns the unsigned overflow checks off for a whole function, so that a run proves
    nothing about them. This second run, with them on, limits the opt-out to the lines a prover declared
    as deliberate wraps: an `unsigned_overflow` goal elsewhere that is not fully proved leaves the
    function unproven. `--waive-signed-downcast` adds `signed_downcast` (the proof run left
    `-warn-signed-downcast` off): an implementation-defined narrowing of a deliberate wrap, such as
    `(int)(u64 - BIAS)`, is waived on a declared line and fails anywhere else, the same way.

    The proof stays the run with the checks off. Goals cannot be waived inside this one, because WP takes
    each RTE assertion as a hypothesis for what follows, so a false wrap assertion would support later
    proofs. For the same reason only `Valid` clears a goal here: one that is `Partially proven` may rest on
    a declared wrap above it.

    Declarations are stored as positions among the function's code lines (function_facts.code_lines),
    which ACSL merges do not move, so a parent re-check on the merged tree finds the same lines.
    """
    if res.get("status") not in ("all_proven", "unproven_goals_remain") or res.get("budget_exhausted"):
        return res
    text = Path(c_file).read_text(encoding="utf-8", errors="replace")
    code_lines = function_facts.code_lines(text, fn_name, path=str(c_file))
    declared = {position for position in wrap_code_lines or () if 0 <= position < len(code_lines)}
    unknown_lines = []
    for line in wrap_lines or ():
        if line in code_lines:
            declared.add(code_lines.index(line))
        else:
            unknown_lines.append(line)

    waived = WAIVABLE_WRAP_PROPERTIES if waive_signed_downcast else WAIVABLE_WRAP_PROPERTIES[:1]
    run_wp_fn = _resolve_facade_attr("run_wp_on_function", None)
    check = run_wp_fn(
        c_file,
        fn_name,
        out_dir,
        unsigned_reduced=False,
        warn_unsigned_downcast=False,
        warn_signed_downcast=True,
        retry_bitwise=False,
        retry_tail=False,
        prop=",".join(waived),
        artifact_suffix="_wrapcheck",
        ignore_prover_budget=True,
        **wp_options,
    )
    if check.get("status") not in ("all_proven", "unproven_goals_remain"):
        res.update(
            status="analysis_error",
            reason=check.get("reason") or "unsigned_wrap_check_failed",
            next_synthesis_focus="analysis_error_rerun_required",
            unsigned_wraps={"status": "check_failed", "check_status": check.get("status")},
        )
        return res

    used: dict[int, dict] = {}
    undeclared: list[dict] = []
    not_fully_proved = [
        *(check.get("unproven_goals") or []),
        *(check.get("proven_under_hyp_goals") or []),
        *(check.get("partially_proven_goals") or []),
    ]
    for goal in not_fully_proved:
        prop_kind = _wrap_property(goal)
        if prop_kind not in waived:
            continue
        try:
            line = int(goal.get("line"))
        except TypeError, ValueError:
            line = -1
        same_file = Path(str(goal.get("file") or "")).name == Path(c_file).name
        position = code_lines.index(line) if same_file and line in code_lines else None
        if position in declared:
            entry = used.setdefault(
                position, {"line": line, "code_line": position, "annotations": [], "properties": []}
            )
            entry["annotations"].append(goal.get("annotation"))
            if prop_kind not in entry["properties"]:
                entry["properties"].append(prop_kind)
        else:
            undeclared.append(
                {
                    **goal,
                    "diagnostic_bucket": "step_c_rte_obligation",
                    "undeclared_unsigned_wrap": True,
                    "waivable_property": prop_kind,
                }
            )

    declared_entries = [used[position] for position in sorted(used)]
    res["unsigned_wraps"] = {
        "status": "undeclared" if undeclared else "ok",
        "declared": declared_entries,
        "declared_code_lines": [entry["code_line"] for entry in declared_entries],
        "undeclared": [
            {"line": goal.get("line"), "status": goal.get("status"), "annotation": goal.get("annotation")}
            for goal in undeclared
        ],
        "unused_code_lines": sorted(declared - set(used)),
        "unknown_lines": unknown_lines,
    }
    if declared_entries:
        lines = ", ".join(f"L{entry['line']}" for entry in declared_entries)
        kinds = [p for p in waived if any(p in entry["properties"] for entry in declared_entries)]
        res.setdefault("soundness", {}).setdefault("reduced_checks", []).append(
            f"{' and '.join(k.replace('_', ' ') for k in kinds)} left unproved on declared deliberate wraps at {lines}"
        )
    if undeclared:
        res.setdefault("unproven_goals", []).extend(undeclared)
        res.setdefault("unproven_by_bucket", {}).setdefault("step_c_rte_obligation", []).extend(undeclared)
        counts = res.setdefault("by_obligation_class", {}).setdefault(
            "rte", {"proven": 0, "proven_under_hyp": 0, "unproven": 0}
        )
        counts["unproven"] += len(undeclared)
        res["unproven_count"] = int(res.get("unproven_count") or 0) + len(undeclared)
        res["total_goals"] = int(res.get("total_goals") or 0) + len(undeclared)
        res["status"] = "unproven_goals_remain"
        if res.get("next_synthesis_focus") == "complete":
            res["next_synthesis_focus"] = "step_c_rte_obligation"
        lines = ", ".join(sorted({str(goal.get("line")) for goal in undeclared}))
        kinds_text = "/".join(sorted({str(goal["waivable_property"]) for goal in undeclared}))
        res.setdefault("diagnostic_hints", []).append(
            f"With the checks on, {kinds_text} goals are not fully proved on line(s) {lines}, which "
            "--wrap-lines does not declare. Prove them, or declare a line in --wrap-lines only if its wrap is "
            "deliberate. A 'Partially proven' goal below a declared wrap may rest on that wrap's false assertion."
        )
    return res


_ANNOTATION_WORD_RE = re.compile(r"\b(?:check|assert|admit)\b")
_CALLED_TARGET_RE = re.compile(r"\\called\s*==\s*([A-Za-z_]\w*)")
_PRECOND_TARGET_RE = re.compile(r"\\targets\s*\(\s*\{\s*([A-Za-z_]\w*)\s*\}\s*\)\s*,\s*\\context\s*\(\s*\\precond\s*\)")


def code_check_names(props: dict, fid: str, c_file: Path) -> tuple[dict[str, str], list[dict]]:
    """
    The in-code checks security_props.py wrote into this function's file (`code` properties, plan steps
    M6/M7 and the wrapper hand-off), as (line -> property name, checks left unnamed with the reason).

    Frama-C's report gives such a check as a `user check` row with its predicate only. The name is read
    back from the source at the row's line, never from the line `code_checks` recorded: a prover's
    annotations move the check. A name is accepted only when it is a `code` property with an instance in
    this function, the file holds as many `check <name>:` as security_props.py placed for this function
    (a deleted or an added one makes every row of the property unnamed), a property whose check text
    is fixed has that text, and the line holds no other annotation. An unnamed row stays an `rte` goal:
    it credits no L4-L6 unit. The predicate of a check built from a call's arguments (hand-off, return)
    is not compared.
    """
    import security_props

    wanted = {str(p["name"]): p for p in security_props.properties_for(props, fid) if p.get("code")}
    if not wanted:
        return {}, []
    placed: dict[str, int] = dict.fromkeys(wanted, 0)
    for c in props.get("code_checks") or []:
        if isinstance(c, dict) and c.get("function") == fid and str(c.get("property")) in placed:
            placed[str(c.get("property"))] += 1
    try:
        lines = c_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return {}, [{"property": n, "reason": f"source not read: {exc}"} for n in sorted(wanted)]
    names: dict[str, str] = {}
    unnamed: list[dict] = []
    for name, prop in sorted(wanted.items()):
        mark = re.compile(rf"\bcheck\s+{re.escape(name)}\s*:")
        found = [(i, line) for i, line in enumerate(lines, start=1) for _ in mark.findall(line)]
        fixed = str((prop.get("code") or {}).get("check") or "")
        reason = None
        if not placed[name]:
            reason = "security_props.json records no placed check of it in this function (`code_checks`)"
        elif len(found) != placed[name]:
            reason = f"{placed[name]} check(s) placed, {len(found)} `check {name}:` in the source"
        elif fixed and "${" not in fixed and any(" ".join(fixed.split()) not in " ".join(t.split()) for _, t in found):
            reason = "the check in the source is not the text security_props.py placed"
        if reason:
            unnamed.append({"property": name, "reason": reason})
            continue
        for i, line in found:
            if len(_ANNOTATION_WORD_RE.findall(line)) != len(mark.findall(line)) or names.get(str(i), name) != name:
                unnamed.append({"property": name, "line": i, "reason": "the line holds another annotation"})
                names.pop(str(i), None)
            else:
                names[str(i)] = name
    return names, unnamed


def call_targets(props: dict, names: list[str], sources: list[Path]) -> dict[str, dict]:
    """
    For each loaded property stated on a call (`\\called == f`) or as the precondition of one function
    (`\\targets({f}), \\context(\\precond)`, proved at the calls of `f`): {function: f, seen: whether the
    name `f` occurs in the code of a file handed to Frama-C (comments and literals aside)}.

    MetAcsl says nothing when `f` is not in the parse: it translates the property, generates no
    instance and reports success, exactly as when it decided every instance statically (Frama-C
    34.0~beta, with `-meta-warn-key unknown-func` inactive or active). libmodbus run-1: `send_msg`
    reaches `_modbus_tcp_send` through `ctx->backend->send`, and modbus.c does not declare it. `seen`
    is read from the text, not from the parse: a name declared only in an included header is not seen,
    and a use in a disabled `#if` branch is.
    """
    from acsl_ast import mask_comments_and_literals

    code = ""
    for src in sources:
        with contextlib.suppress(OSError):
            text = src.read_text(encoding="utf-8", errors="replace")
            code += mask_comments_and_literals(text, acsl="blank", literals=True, on_error="mask") + "\n"
    out: dict[str, dict] = {}
    for p in props.get("properties") or []:
        acsl = str(p.get("acsl") or "")
        m = _CALLED_TARGET_RE.search(acsl) or _PRECOND_TARGET_RE.search(acsl)
        if m and str(p.get("name")) in names:
            seen = re.search(rf"(?<![\w.>]){re.escape(m.group(1))}\b", code) is not None
            out[str(p["name"])] = {"function": m.group(1), "seen": seen}
    return out


def resolve_security_meta(spec: str | None, c_file: Path, fn_name: str, out_dir: Path) -> dict | None:
    """
    The MetAcsl properties (scripts/security_props.py) with an instance in this function: writes their
    meta file under `out_dir` and returns {props, function_id, properties, meta_file, extra_sources,
    call_targets}, or None when there are none. `spec` is a path, `none`/`off`, or None for
    $FRAMAC_SECURITY_PROPS, else workspace/reports/security_props.json when it exists.

    The in-code checks of the function (`code` properties) are no MetAcsl property: they are listed
    apart (`code_properties`, `code_checks`, `code_checks_unnamed`), never in `properties`, and a
    function that has only those gets no meta file and no `-meta` stage.
    """
    import security_props

    if spec is not None and spec.strip().lower() in ("none", "off", ""):
        return None
    path = Path(spec) if spec else Path(os.environ.get(SECURITY_PROPS_ENV) or DEFAULT_SECURITY_PROPS)
    if not path.is_file():
        if spec:
            return {"props": str(path), "error": "security properties file not found", "properties": []}
        return None
    try:
        props = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"props": str(path), "error": f"unreadable: {exc}", "properties": []}
    match = security_props.match_function(props, str(c_file), fn_name)
    if match is None:
        return None
    fid, root = match
    code_names, code_unnamed = code_check_names(props, fid, c_file)
    # The checks security_props.py wrote into this function. Those of a `code` property are audited against
    # the source (code_check_names). Those of a property that keeps its MetAcsl text (package E's checks at
    # calls placed in initializers) are named row by row (code_check_rows).
    audited = {str(p.get("name")) for p in props.get("properties") or [] if isinstance(p, dict) and p.get("code")}
    checks = [c for c in props.get("code_checks") or [] if isinstance(c, dict) and c.get("function") == fid]
    code: dict[str, Any] = {}
    if checks:
        code = {"code_checks": checks, "row_named_checks": [c for c in checks if str(c.get("property")) not in audited]}
    if code_names or code_unnamed:
        code |= {
            "code_properties": sorted(set(code_names.values())),
            "code_check_lines": [{"line": int(line), "property": name} for line, name in sorted(code_names.items())],
            "code_checks_unnamed": code_unnamed,
            "code_line_names": code_names,
        }
    found = security_props.meta_file_text(props, fid)
    if found is None:
        return {"props": str(path), "function_id": fid, "properties": [], **code} if code else None
    text, names, sources = found
    out_dir.mkdir(parents=True, exist_ok=True)
    meta_file = out_dir / f"security_meta_{fn_name}.c"
    meta_file.write_text(text, encoding="utf-8", newline="\n")
    extra = []
    for src in sources:
        cand = f"{root}{src}"
        if Path(cand).is_file() and Path(cand).resolve() != c_file.resolve():
            extra.append(cand)
    return {
        "props": str(path),
        "function_id": fid,
        "properties": names,
        "meta_file": str(meta_file),
        "extra_sources": extra,
        "line_names": {str(k): v for k, v in security_props.meta_line_names(text).items()},
        "call_targets": call_targets(props, names, [c_file, *map(Path, extra)]),
        **code,
    }


def code_check_rows(rows: list[dict], checks: list[dict], fn_name: str) -> tuple[dict[int, str], list[dict[str, int]]]:
    """
    Name the rows of the in-code checks security_props.py wrote into `fn_name` (`checks`: those of
    a property that keeps its MetAcsl text; code_check_names audits the others against the source). Frama-C's report gives a code `check` its file, line and predicate, not
    its name, and one line may hold several (one initializer, two properties). Within a line the
    rows come in source order, which is the order of `index` (absent: the only check of its line).
    Returns (row position -> property name, the lines left unnamed: {line, checks, rows}). A line is
    named only when its check rows in this function and file are exactly as many as the checks
    written there; otherwise (a prover's own check on the line, a stale tree) nothing on it is
    named, so no goal is credited to the wrong property.
    """
    by_line: dict[int, list[dict]] = {}
    for c in checks:
        by_line.setdefault(int(c.get("line") or 0), []).append(c)
    named: dict[int, str] = {}
    unnamed: list[dict[str, int]] = []
    for line, placed in sorted(by_line.items()):
        files = {Path(str(c.get("file") or "")).name for c in placed}
        found = [
            i
            for i, r in enumerate(rows)
            if int(r.get("line") or 0) == line
            and "check" in str(r.get("kind") or "").lower()
            and str(r.get("function") or fn_name) == fn_name
            and Path(str(r.get("file") or "").replace("\\", "/")).name in files
        ]
        order = sorted(placed, key=lambda c: int(c["index"]) if isinstance(c.get("index"), int) else 0)
        if len(found) != len(order) or len({str(c.get("index", 0)) for c in order}) != len(order):
            unnamed.append({"line": line, "checks": len(order), "rows": len(found)})
            continue
        for i, c in zip(found, order, strict=True):
            named[i] = str(c.get("property"))
    return named, unnamed


def name_code_check(item: dict, name: str | None) -> None:
    """Put a code check's property name in front of its predicate (`<property>: <predicate>`), as for a meta goal."""
    if name and name not in str(item.get("annotation") or ""):
        item["annotation"] = f"{name}: {item.get('annotation') or ''}"


METACSL_SET_ASSIGNS = "metacsl_set_assigns"
_META_675_RE = re.compile(r'Unexpected error \(File "meta_annotate\.ml", line \d+\b[^\n]*Assertion failed[^\n]*')
_ACSL_THEN_DECL_RE = re.compile(r"/\*@((?:(?!\*/).)*)\*/([^;{}()]*?)\b([A-Za-z_]\w*)\s*\(", re.DOTALL)


def _set_assigns_functions(paths: list[str]) -> list[str]:
    """
    The functions whose contract, in `paths` or a file they include with quotes (one level), has an
    `assigns` that holds a set (`\\union(...)`, `\\inter(...)`, `{a, b}`). Read from the text, as
    security_props.contract_assigns does.
    """
    seen: set[Path] = set()
    files: list[Path] = []
    for p in paths:
        path = Path(p)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files.append(path)
        files += [path.parent / inc for inc in _QUOTED_INCLUDE_RE.findall(text)]
    found: set[str] = set()
    for path in files:
        if path in seen:
            continue
        seen.add(path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _ACSL_THEN_DECL_RE.finditer(text):
            for clause in re.findall(r"\bassigns\b([^;]*);", m.group(1)):
                lhs = clause.split("\\from")[0]
                if "\\union" in lhs or "\\inter" in lhs or "{" in lhs:
                    found.add(m.group(3))
    return sorted(found)


def metacsl_set_assigns_failure(log_text: str, sources: list[str]) -> dict | None:
    """
    MetAcsl 0.12's `Unexpected error (File "meta_annotate.ml", line 675, ...: Assertion failed)`:
    `writing_visitor#external_assigns` asserts that each `assigns` term of a called function is one
    lvalue, so a function declared with a set-valued `assigns` (`\\union(*a, *b)`, `{*a, *b}`) and
    called by any function a \\writing property targets stops the whole parse. The log names no
    function; the callees are read from the contracts of the parsed sources. None for another log.
    """
    m = _META_675_RE.search(log_text or "")
    if not m:
        return None
    return {
        "message": m.group(0).strip(),
        "cause": (
            "MetAcsl stops on a called function whose `assigns` holds a set (\\union(...), \\inter(...) or "
            "{a, b}) when a \\writing property targets one of its callers (meta_annotate.ml, line 675)"
        ),
        "callees": _set_assigns_functions(sources),
    }


def name_code_goal(item: dict, security_meta: dict | None, c_file: Path) -> None:
    """
    Put the property name back on the `user check` row of an in-code check security_props.py placed
    (`<property>: <predicate>`), so the goal maps to the property's class. Only the lines
    `code_check_names` accepted are named.
    """
    names = (security_meta or {}).get("code_line_names")
    if not names or "check" not in str(item.get("kind") or "").lower():
        return
    if Path(str(item.get("file") or "")).name != c_file.name:
        return
    name = names.get(str(item.get("line")))
    if name and name not in str(item.get("annotation") or ""):
        item["annotation"] = f"{name}: {item.get('annotation') or ''}"


def name_meta_goal(item: dict, security_meta: dict | None) -> None:
    """
    Frama-C's report gives a MetAcsl-generated assertion without its name, located at its property's
    line in the meta file: put the name back (`<property>: meta: <predicate>`) so the goal maps to the
    property's class.
    """
    if not security_meta or not security_meta.get("meta_file"):
        return
    if Path(str(item.get("file") or "")).name != Path(str(security_meta["meta_file"])).name:
        return
    name = (security_meta.get("line_names") or {}).get(str(item.get("line")))
    if name and name not in str(item.get("annotation") or ""):
        item["annotation"] = f"{name}: meta: {item.get('annotation') or ''}"
