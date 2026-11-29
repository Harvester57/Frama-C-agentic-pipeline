#!/usr/bin/env python3
"""
Single-agent and parallel batch overlay merge orchestration: ACSL-only and scope
validation, structural splicing, declaration deduplication, rollback journaling,
and convergence bisection.
"""

from __future__ import annotations

import difflib
import json
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import contract_refinement  # noqa: E402
from acsl_ast import (  # noqa: E402
    AcslError,
    ConflictingProfileError,
    ScopeViolationError,
    TrustBoundaryError,
    check_conflicting_acsl_profiles,
    dedup_acsl_declarations,
    extract_top_level_acsl_declarations,
    splice_architect_header,
    splice_prover_changes,
    verify_acsl_only,
)
from framac_common import (  # noqa: E402
    ArtifactError,
    is_safe_agent_id,
    load_agent_result_json,
    load_json_optional,
    run_lock,
)
from resources import (  # noqa: E402
    FRAMAC_KERNEL_RESERVE_MB,
    WP_MEMLIMIT_MB,
    Budget,
    job_budget,
    wp_parallelism,
)
from run_eacsl_fuzz import FUZZ_MIN_MEMORY_MB  # noqa: E402
from workspace_overlay_core import (  # noqa: E402
    OverlayMergeError,
    _clear_merge_journal,
    _collect_all_header_declarations_with_metadata,
    _collect_changed_files,
    _collect_in_scope_header_declarations,
    _facade_attr,
    _header_functions_of,
    _module_header_flags,
    _normalize_work_relpath,
    _parent_wp_report_rel,
    _prover_header,
    _resolve_include_header,
    _write_merge_journal,
    header_function_names,
    merged_sidecar,
    module_map_for,
    module_param,
    recover_merge_journal,
)
from workspace_overlay_reverify import (  # noqa: E402
    FRAME_REFUSAL,
    TRUST_BOUNDARY_REASON,
    _architect_contract_changes,
    _changed_prover_header,
    _contract_refusal,
    _frame_contract_files,
    _frame_refusal,
    _function_frame_skeleton,
    _guardrail_gap,
    _guardrail_outcome,
    _has_whole_frame,
    _merged_contract,
    _parent_guard_json,
    _record_batch_reach,
    _run_parent_reverify,
    _supports_kwarg,
    _untrusted_entry_metas,
    contract_change,
    entry_trust_boundary_errors,
    guardrail_not_run,
    record_contract_refinement,
)


def merge_agent_overlay(
    run_dir: Path,
    agent_id: str,
    role: str,
    overlay_dir: Path | None = None,
    c_file: str | None = None,
    function: str | None = None,
    header_file: str | None = None,
    module: str | None = None,
    sources: list[str] | None = None,
    cppflags: str = "-I.",
    ldflags: str = "",
    skip_reverify: bool = False,
    verify_hook: Callable[[], tuple[bool, str]] | None = None,
    journal: bool = True,
    allow_partial_wp: bool = False,
    contract_only: bool = False,
    wp_extra_sources: list[str] | None = None,
) -> dict:
    """
    Validate an agent's scratch overlay (ACSL-only + role/function scope), structurally
    splice its annotations into workspace/work/, deduplicate shared ACSL declarations across
    headers, re-verify on the merged tree (rolling back on failure), and write the resulting
    unified diff into agents/<id>/artifacts/. Holds the `merge` lock; with `journal`, the
    pre-splice contents are journaled so a killed merge is rolled back by the next caller.
    """
    run_dir = Path(run_dir).resolve()
    with run_lock("merge", run_dir):
        recovered = recover_merge_journal(run_dir, overlay_dir) if journal else None
        res = _merge_agent_overlay_locked(
            run_dir,
            agent_id,
            role,
            overlay_dir,
            c_file,
            function,
            header_file,
            module,
            sources,
            cppflags,
            ldflags,
            skip_reverify,
            verify_hook,
            journal,
            allow_partial_wp=allow_partial_wp,
            contract_only=contract_only,
            wp_extra_sources=wp_extra_sources,
        )
        if recovered:
            res["recovered_journal"] = recovered
        return res


def _merge_agent_overlay_locked(
    run_dir: Path,
    agent_id: str,
    role: str,
    overlay_dir: Path | None,
    c_file: str | None,
    function: str | None,
    header_file: str | None,
    module: str | None,
    sources: list[str] | None,
    cppflags: str,
    ldflags: str,
    skip_reverify: bool,
    verify_hook: Callable[[], tuple[bool, str]] | None,
    journal: bool,
    allow_partial_wp: bool = False,
    contract_only: bool = False,
    wp_extra_sources: list[str] | None = None,
) -> dict:
    if not is_safe_agent_id(agent_id):
        raise ArtifactError(f"invalid agent_id: {agent_id!r}")
    if role not in ("prover", "architect"):
        raise ArtifactError(f"only 'prover' and 'architect' overlays can be merged (got {role!r})")

    run_dir = run_dir.resolve()
    overlay = (overlay_dir or (run_dir / "workspace")).resolve()
    baseline_dir = overlay / "baseline"
    shared_work = overlay / "work"
    agent_root = run_dir / "agents" / agent_id
    scratch_work = agent_root / "scratch" / "work"
    scratch_base = agent_root / "scratch" / "base"
    artifacts_dir = agent_root / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    if not scratch_work.is_dir() or not scratch_base.is_dir():
        raise OverlayMergeError(f"agent scratch overlay not initialized for {agent_id}")

    norm_c_file = _normalize_work_relpath(c_file) if c_file else None
    norm_header_file = _normalize_work_relpath(header_file) if header_file else None
    header_flags = _module_header_flags(overlay, module, cppflags)
    if norm_header_file:
        if role == "prover":
            norm_header_file = _prover_header(
                run_dir, shared_work, norm_c_file, function, norm_header_file, header_flags
            )
        else:
            norm_header_file = _resolve_include_header(run_dir, shared_work, norm_header_file, header_flags)

    changed_rels = _collect_changed_files(scratch_base, scratch_work)
    allowed_rels = set()
    if role == "architect":
        if not norm_header_file:
            raise ArtifactError("architect merge requires header_file")
        allowed_rels.add(norm_header_file)
    else:
        if not norm_c_file or not function:
            raise ArtifactError("prover merge requires c_file and function")
        allowed_rels.add(norm_c_file)
        if not norm_header_file:
            # Auto-infer sibling or module header when the prover also updated its function prototype contract
            norm_header_file = _changed_prover_header(
                run_dir, overlay, norm_c_file, function, module, header_flags, changed_rels
            )
        if norm_header_file:
            allowed_rels.add(norm_header_file)

    disallowed = [r for r in changed_rels if r not in allowed_rels]
    if disallowed:
        raise ScopeViolationError(
            f"agent {agent_id} ({role}) modified files outside allowed scope {sorted(allowed_rels)}: {disallowed}"
        )

    # Save backup of shared_work files for atomic rollback
    backups: dict[str, bytes] = {}
    new_contents: dict[str, str] = {}
    texts_before: dict[str, tuple[str, str, str]] = {}  # rel -> (agent, agent's base, baseline)
    deduplicated_declarations: list[str] = []

    frame_skel = (
        _facade_attr("_function_frame_skeleton", _function_frame_skeleton)(overlay, module, norm_c_file, function)
        if role == "prover" and function
        else None
    )

    for rel_str in changed_rels:
        try:
            curr_file = shared_work / rel_str
            base_file = scratch_base / rel_str
            agent_file = scratch_work / rel_str
            baseline_file = baseline_dir / rel_str
            if not baseline_file.is_file():
                raise ScopeViolationError(f"{rel_str}: new files cannot be added by overlays; file not in baseline")
            if not curr_file.is_file():
                raise ScopeViolationError(f"{rel_str}: file missing from shared work tree")
            if not base_file.is_file() or not agent_file.is_file():
                raise ScopeViolationError(f"{rel_str}: file missing from agent scratch")
            base_snap_text = base_file.read_text(encoding="utf-8")
            agent_text = agent_file.read_text(encoding="utf-8")
            curr_text = curr_file.read_text(encoding="utf-8")
            baseline_text = baseline_file.read_text(encoding="utf-8")
            backups[rel_str] = curr_file.read_bytes()
        except (ScopeViolationError, OverlayMergeError, AcslError, ArtifactError):
            raise
        except UnicodeDecodeError as exc:
            raise OverlayMergeError(f"{rel_str}: file is not valid UTF-8: {exc}") from exc
        except OSError as exc:
            raise OverlayMergeError(f"{rel_str}: failed reading file: {exc}") from exc

        # Check ACSL-only against baseline first
        acsl_errs = verify_acsl_only(baseline_text, agent_text, path=rel_str)
        if acsl_errs:
            raise AcslError(f"ACSL-only check failed on {rel_str}:\n  " + "\n  ".join(acsl_errs))

        is_hdr = rel_str.endswith(".h")
        if role == "architect":
            if curr_text != base_snap_text:
                spliced = splice_architect_header(
                    base_text=base_snap_text,
                    agent_text=agent_text,
                    current_text=curr_text,
                    path=rel_str,
                )
            else:
                spliced = agent_text
        else:
            spliced = splice_prover_changes(
                base_work_text=base_snap_text,
                agent_work_text=agent_text,
                current_work_text=curr_text,
                function_name=function or "",
                is_header=is_hdr,
                path=rel_str,
                contract_only=contract_only,
            )

        if is_hdr:
            # 1. Detect conflicting predicate profiles across headers and acsl_vocabulary.h
            all_existing = _collect_all_header_declarations_with_metadata(shared_work, {rel_str})
            curr_decls = extract_top_level_acsl_declarations(spliced, path=rel_str)
            conflicts = check_conflicting_acsl_profiles(curr_decls, all_existing, source_path=rel_str)
            if conflicts:
                raise ConflictingProfileError(
                    f"Conflicting ACSL profile(s) detected during merge of {rel_str}:\n  " + "\n  ".join(conflicts)
                )

            # 2. Deduplicate ONLY declarations in acsl_vocabulary.h or transitively included headers
            existing_names = _collect_in_scope_header_declarations(shared_work, rel_str, header_text=spliced)
            spliced, removed_decls = dedup_acsl_declarations(
                spliced,
                existing_names,
                baseline_text=baseline_text,
                path=rel_str,
            )
            for dname in removed_decls:
                if dname not in deduplicated_declarations:
                    deduplicated_declarations.append(dname)

        # Verify merged text against baseline
        merged_errs = verify_acsl_only(baseline_text, spliced, path=rel_str)
        if merged_errs:
            raise AcslError(f"Merged ACSL-only check failed on {rel_str}:\n  " + "\n  ".join(merged_errs))
        new_contents[rel_str] = spliced
        texts_before[rel_str] = (agent_text, base_snap_text, baseline_text)

    contract_changes: dict | None = None
    if role == "prover" and function:
        # The contract the shared tree holds now against the one this merge leaves: an `assigns` clause may be
        # tightened or rewritten, never deleted (libmodbus run-1, modbus_write_register).
        contract_changes = contract_change(
            shared_work,
            _frame_contract_files(
                run_dir, overlay, norm_c_file, function, norm_header_file, module, header_flags, [*new_contents]
            ),
            new_contents,
            function,
        )
        contract_refusal = _contract_refusal(contract_changes)
        if contract_refusal:
            raise AcslError(contract_refusal)
    elif role == "architect" and new_contents:
        # Check every function declared in the modified header so an architect cannot delete an existing `assigns`.
        contract_changes, arch_errors = _architect_contract_changes(shared_work, [*new_contents], new_contents)
        if arch_errors:
            raise AcslError(f"{FRAME_REFUSAL}:\n  " + "\n  ".join(arch_errors))
    baseline_had_assigns = (
        _has_whole_frame(contract_changes, "baseline") if role == "prover" and contract_changes is not None else None
    )

    if frame_skel is not None:
        frame_refusal = _frame_refusal(
            frame_skel, run_dir, overlay, norm_c_file, function, norm_header_file, module, header_flags, new_contents
        )
        if frame_refusal:
            raise AcslError(frame_refusal)

    entry_metas = _untrusted_entry_metas(overlay, module, function, norm_c_file)
    if entry_metas:
        # On an untrusted_surface entry, `requires` may state memory shape only: a value constraint on
        # attacker-controlled bytes or lengths would define the bug away (docs/guides/v2-design.md §6).
        # A link unit has one entry per harness: every one of them is checked.
        tb_errs: list[str] = []
        for entry_meta in entry_metas:
            for rel_str in changed_rels:
                for err in entry_trust_boundary_errors(
                    entry_meta, rel_str, new_contents[rel_str], *texts_before[rel_str]
                ):
                    if err not in tb_errs:
                        tb_errs.append(err)
        if tb_errs:
            raise TrustBoundaryError(
                f"{TRUST_BOUNDARY_REASON} (untrusted_surface entry requires):\n  " + "\n  ".join(tb_errs)
            )

    patch_stem = function if role == "prover" and function else Path(norm_header_file or "header").stem
    patch_path = artifacts_dir / f"{patch_stem}.patch"

    reverifies = not skip_reverify and verify_hook is None
    if reverifies and module and not sources:
        # An API caller that passed no sources (wp_scheduler, the proof-carry replay) gets the module's own, as
        # merge-agent and the batch do: the guardrail must not be skipped because nobody looked them up.
        side_sources = merged_sidecar(module_map_for(overlay), module).get("sources")
        if isinstance(side_sources, list):
            sources = [str(s) for s in side_sources if isinstance(s, str) and s] or None

    # The contract this merge replaces, read before the splice is written: the merge re-check compares
    # the merged contract against it (record_contract_refinement).
    previous_contract = (
        _merged_contract(shared_work, norm_c_file, function, cppflags) if role == "prover" and changed_rels else None
    )

    if journal:
        _write_merge_journal(run_dir, f"merge-agent:{agent_id}", backups)
    try:
        # Write spliced contents to workspace/work/
        for rel_str, text in new_contents.items():
            (shared_work / rel_str).write_text(text, encoding="utf-8")

        # Parent-side re-verification on the merged workspace/work/ tree
        if not skip_reverify:
            reverify_fn = _facade_attr("_run_parent_reverify", _run_parent_reverify)
            if verify_hook is not None:
                ok, reason = verify_hook()
            elif allow_partial_wp:
                ok, reason = reverify_fn(
                    run_dir,
                    agent_id,
                    role,
                    overlay,
                    norm_c_file,
                    function,
                    module,
                    sources,
                    cppflags,
                    ldflags=ldflags,
                    allow_partial_wp=True,
                )
            else:
                reverify_kwargs: dict[str, Any] = {
                    "ldflags": ldflags,
                }
                if baseline_had_assigns is not None and _supports_kwarg(reverify_fn, "baseline_had_assigns"):
                    reverify_kwargs["baseline_had_assigns"] = baseline_had_assigns
                if wp_extra_sources is not None and _supports_kwarg(reverify_fn, "wp_extra_sources"):
                    reverify_kwargs["wp_extra_sources"] = wp_extra_sources
                if role == "architect" and norm_header_file:
                    # The module guardrail checks the header's functions: a failure in other code is
                    # excused as outside them, never this contract's code_fault (mpack run-4).
                    arch_fns = header_function_names(
                        new_contents.get(norm_header_file)
                        or (shared_work / norm_header_file).read_text(encoding="utf-8", errors="replace"),
                        norm_header_file,
                    )
                    if arch_fns and _supports_kwarg(reverify_fn, "reach_functions"):
                        reverify_kwargs["reach_functions"] = arch_fns
                try:
                    ok, reason = reverify_fn(
                        run_dir,
                        agent_id,
                        role,
                        overlay,
                        norm_c_file,
                        function,
                        module,
                        sources,
                        cppflags,
                        **reverify_kwargs,
                    )
                except TypeError as exc:
                    if "wp_extra_sources" in str(exc) and "wp_extra_sources" in reverify_kwargs:
                        reverify_kwargs.pop("wp_extra_sources", None)
                        ok, reason = reverify_fn(
                            run_dir,
                            agent_id,
                            role,
                            overlay,
                            norm_c_file,
                            function,
                            module,
                            sources,
                            cppflags,
                            **reverify_kwargs,
                        )
                    else:
                        raise
            if not ok:
                for rel_str, raw in backups.items():
                    (shared_work / rel_str).write_bytes(raw)
                if journal:
                    _clear_merge_journal(run_dir)
                if patch_path.is_file():
                    try:
                        patch_path.unlink()
                    except OSError:
                        pass
                return {
                    "ok": False,
                    "rolled_back": True,
                    "agent_id": agent_id,
                    "modified_files": changed_rels,
                    "deduplicated_declarations": deduplicated_declarations,
                    "reason": reason,
                }
    except BaseException:
        for rel_str, raw in backups.items():
            (shared_work / rel_str).write_bytes(raw)
        if journal:
            _clear_merge_journal(run_dir)
        raise
    if journal:
        _clear_merge_journal(run_dir)

    # Export unified diff of the agent's change to agents/<agent-id>/artifacts/
    diff_chunks: list[str] = []
    for rel_str in changed_rels:
        before_lines = backups[rel_str].decode("utf-8", errors="replace").splitlines(keepends=True)
        after_lines = new_contents[rel_str].splitlines(keepends=True)
        udiff = list(
            difflib.unified_diff(
                before_lines,
                after_lines,
                fromfile=f"a/{rel_str}",
                tofile=f"b/{rel_str}",
            )
        )
        if udiff:
            diff_chunks.append("".join(udiff))

    patch_path.write_text("\n".join(diff_chunks), encoding="utf-8")

    result = {
        "ok": True,
        "rolled_back": False,
        "agent_id": agent_id,
        "modified_files": changed_rels,
        "deduplicated_declarations": deduplicated_declarations,
        "patch_artifact": patch_path.relative_to(run_dir).as_posix(),
    }
    if contract_changes is not None:
        result["contract_changes"] = contract_changes
    # Whether the dual-oracle guardrail ran is part of the result: a merge on WP alone never looks like a pass.
    if skip_reverify:
        result["guardrail"] = guardrail_not_run("the caller skipped the parent re-check (skip_reverify)")
    elif verify_hook is not None:
        result["guardrail"] = guardrail_not_run("the caller's verify hook replaced the parent re-check")
    else:
        result["guardrail"] = _guardrail_outcome(run_dir, agent_id, function, module, sources)
    if role == "prover" and function and not skip_reverify and verify_hook is None:
        # The report to ingest: written for this agent only, so same-named functions never collide.
        result["parent_wp_report"] = _parent_wp_report_rel(agent_id, function)
        _note_frame_state(run_dir, result)
        if norm_c_file and changed_rels:
            refinement = record_contract_refinement(
                run_dir, overlay, agent_id, norm_c_file, function, cppflags, previous_contract
            )
            if refinement is not None:
                result["contract_refinement"] = refinement
    elif role == "prover" and skip_reverify and previous_contract is not None:
        # A batch splice: the batch re-check runs the comparison once its round passes.
        result["previous_contract"] = previous_contract.to_dict()
    return result


def _note_frame_state(run_dir: Path, result: dict) -> None:
    """
    Add `frame_state` to a prover's merge result: what its parent WP report says about the function's frame
    (`assigns_clause`: present | behaviors_only | absent | unknown, and `assigns_vcs_proven`) and whether the
    contract it replaced had a whole-function `assigns` frame. A function merged without a frame is visible here.
    """
    report = _facade_attr("load_json_optional", load_json_optional)(
        run_dir / str(result.get("parent_wp_report") or ""), {}
    )
    frame = report.get("frame_summary") if isinstance(report, dict) else None
    if not isinstance(frame, dict) or "assigns_clause" not in frame:
        return
    changes = result.get("contract_changes")
    result["frame_state"] = {
        "assigns_clause": frame.get("assigns_clause"),
        "assigns_vcs_proven": frame.get("assigns_vcs_proven"),
        "baseline_had_assigns": _has_whole_frame(changes, "baseline") if isinstance(changes, dict) else False,
    }


def single_merge_build_inputs(
    overlay: Path,
    module: str | None,
    sources: list[str] | None,
    cppflags: str | None,
    ldflags: str | None,
    reverify: bool = True,
) -> tuple[list[str] | None, str, str]:
    """
    (sources, cppflags, ldflags) for one `merge-agent` call: what the caller passed, else the
    module's merged harness sidecar (as `_enrich_batch_entry` does for a batch), else `-I.` and no
    sources. A merge that re-verifies with `module` but resolves no sources is refused: the parent
    re-check would otherwise skip the E-ACSL guardrail without saying so (QCBOR run-6).
    """
    hmeta: dict = merged_sidecar(module_map_for(Path(overlay)), module) if module else {}
    side_sources = hmeta.get("sources")
    out_sources = sources or (
        [str(s) for s in side_sources if isinstance(s, str) and s] if isinstance(side_sources, list) else None
    )
    out_sources = out_sources or None
    out_cppflags = cppflags or str(hmeta.get("cppflags") or "") or "-I."
    out_ldflags = ldflags if ldflags is not None else str(hmeta.get("ldflags") or "")
    if module and reverify and not out_sources:
        raise ArtifactError(
            f"merge-agent --module {module}: no harness sources found for the module, so the parent "
            "re-check cannot run the E-ACSL guardrail; pass --sources (and --cppflags) explicitly"
        )
    return out_sources, out_cppflags, out_ldflags


def _enrich_batch_entry(
    run_dir: Path,
    overlay: Path,
    raw_entry: dict,
    default_role: str | None,
    default_module: str | None,
    default_sources: list[str] | None,
    default_cppflags: str | None,
    default_ldflags: str,
    default_wp_extra_sources: list[str] | None = None,
) -> dict:
    entry = dict(raw_entry)
    agent_id = entry["agent_id"]
    res_path = run_dir / "agents" / agent_id / "scratch" / "result.json"
    agent_res: dict = {}
    if res_path.is_file():
        try:
            agent_res = load_agent_result_json(res_path)
        except Exception:
            agent_res = {}

    role = entry.get("role") or agent_res.get("role") or default_role
    c_file = entry.get("file") or entry.get("c_file") or agent_res.get("file")
    function = entry.get("function") or agent_res.get("function")
    header_file = entry.get("header") or entry.get("header_file") or agent_res.get("header")
    module = entry.get("module") or default_module

    scratch_base = run_dir / "agents" / agent_id / "scratch" / "base"
    scratch_work = run_dir / "agents" / agent_id / "scratch" / "work"
    if scratch_base.is_dir() and scratch_work.is_dir():
        changed = _collect_changed_files(scratch_base, scratch_work)
        if role == "architect" and not header_file:
            hdrs = [c for c in changed if c.endswith(".h")]
            if len(hdrs) == 1:
                header_file = hdrs[0]
        elif role == "prover" and not c_file:
            cs = [c for c in changed if c.endswith(".c")]
            if len(cs) == 1:
                c_file = cs[0]

    if not module and function:
        # Match by file and function: static functions in different files can share a name.
        ledger_units = _facade_attr("load_json_optional", load_json_optional)(run_dir / "coverage-ledger.json", [])
        norm_c = _normalize_work_relpath(c_file) if c_file else None
        matches = [
            u
            for u in ledger_units
            if u.get("function") == function
            and (norm_c is None or _normalize_work_relpath(u.get("file") or "") == norm_c)
        ]
        if len({_normalize_work_relpath(u.get("file") or "") for u in matches}) == 1:
            module = matches[0].get("module")
            if not c_file:
                c_file = matches[0].get("file")

    mm = module_map_for(overlay)
    hmeta: dict = merged_sidecar(mm, module) if module else {}
    sources = entry.get("sources") or default_sources or hmeta.get("sources")
    cppflags = entry.get("cppflags") or default_cppflags or hmeta.get("cppflags") or "-I."
    if role == "prover" and not header_file and isinstance(hmeta, dict) and hmeta.get("header"):
        header_file = _prover_header(
            run_dir,
            overlay / "work",
            c_file,
            function,
            str(hmeta["header"]),
            _module_header_flags(overlay, module, cppflags),
        )
    ldflags = (
        entry.get("ldflags") if entry.get("ldflags") is not None else (default_ldflags or hmeta.get("ldflags") or "")
    )
    wp_extra_sources = entry.get("wp_extra_sources") or default_wp_extra_sources
    if wp_extra_sources is None and module:
        for pfile in (overlay / "build" / "params.json", run_dir / "workspace" / "build" / "params.json"):
            if pfile.is_file():
                try:
                    pdata = json.loads(pfile.read_text(encoding="utf-8"))
                    wp_extra_sources = module_param(pdata.get("modules", {}), mm, module, "wp_extra_sources")
                    if wp_extra_sources is not None:
                        break
                except Exception:
                    pass

    return {
        "agent_id": agent_id,
        "role": role,
        "c_file": c_file,
        "function": function,
        "header_file": header_file,
        "module": module,
        "sources": sources,
        "cppflags": cppflags,
        "ldflags": ldflags,
        "wp_extra_sources": wp_extra_sources,
    }


def _batch_touched_files(run_dir: Path, entries: list[dict]) -> list[str]:
    touched: set[str] = set()
    for e in entries:
        aid = e.get("agent_id") or ""
        if not is_safe_agent_id(aid):
            continue
        scratch = run_dir / "agents" / aid / "scratch"
        if (scratch / "base").is_dir() and (scratch / "work").is_dir():
            touched.update(_collect_changed_files(scratch / "base", scratch / "work"))
    return sorted(touched)


def merge_agent_batch(
    run_dir: Path,
    entries: list[dict],
    overlay_dir: Path | None = None,
    cppflags: str | None = None,
    ldflags: str = "",
    skip_reverify: bool = False,
    verify_hook: Callable[[dict], tuple[bool, str]] | None = None,
    default_role: str | None = None,
    default_module: str | None = None,
    default_sources: list[str] | None = None,
    default_wp_extra_sources: list[str] | None = None,
    wp_extra_sources: list[str] | None = None,
) -> dict:
    """
    Merge a batch of architect or prover overlays onto `workspace/work/`, deduplicating
    shared ACSL declarations across headers and re-checking the combined tree in parallel
    within the job budget: one E-ACSL guardrail per unique module build and one WP run per
    prover. Overlays whose checks fail are rejected, the pre-batch snapshot is restored and
    the passing subset re-spliced and re-verified until a round passes (`bisected`); overlays
    of a module whose shared guardrail failed are then retried one by one on the result.
    Holds the `merge` lock and journals the pre-batch contents of every touched file.
    """
    run_dir = Path(run_dir).resolve()
    with run_lock("merge", run_dir):
        recovered = recover_merge_journal(run_dir, overlay_dir)
        shared_work = (overlay_dir or (run_dir / "workspace")).resolve() / "work"
        journal_backups = {
            rel: (shared_work / rel).read_bytes()
            for rel in _batch_touched_files(run_dir, entries)
            if (shared_work / rel).is_file()
        }
        owner = "merge-batch:" + ",".join(str(e.get("agent_id")) for e in entries)
        _write_merge_journal(run_dir, owner, journal_backups)
        try:
            res = _merge_agent_batch_locked(
                run_dir,
                entries,
                overlay_dir,
                cppflags,
                ldflags,
                skip_reverify,
                verify_hook,
                default_role,
                default_module,
                default_sources,
                default_wp_extra_sources=default_wp_extra_sources or wp_extra_sources,
            )
        except BaseException:
            for rel_str, raw in journal_backups.items():
                (shared_work / rel_str).write_bytes(raw)
            _clear_merge_journal(run_dir)
            raise
        _clear_merge_journal(run_dir)
        if recovered:
            res["recovered_journal"] = recovered
        return res


def _splice_batch(run_dir: Path, overlay: Path, items: list[dict]) -> tuple[list[tuple[dict, dict]], list[dict]]:
    """Splice each item onto workspace/work/ without verification; (spliced (item, result), failures)."""
    spliced: list[tuple[dict, dict]] = []
    failures: list[dict] = []
    merge_fn = _facade_attr("merge_agent_overlay", merge_agent_overlay)
    for item in items:
        try:
            res = merge_fn(
                run_dir=run_dir,
                agent_id=item["agent_id"],
                role=item["role"] or "",
                overlay_dir=overlay,
                c_file=item["c_file"],
                function=item["function"],
                header_file=item["header_file"],
                module=item["module"],
                sources=item["sources"],
                cppflags=item["cppflags"],
                ldflags=item["ldflags"],
                skip_reverify=True,
                journal=False,
                wp_extra_sources=item.get("wp_extra_sources"),
            )
            # For the parent WP check of this item: whether the contract it replaces had a whole-function frame.
            changes = res.get("contract_changes")
            item["baseline_had_assigns"] = (
                _has_whole_frame(changes, "baseline")
                if item.get("role") == "prover" and isinstance(changes, dict)
                else None
            )
            spliced.append((item, res))
        except (OverlayMergeError, AcslError, ScopeViolationError, ArtifactError, UnicodeDecodeError, OSError) as exc:
            failures.append(
                {
                    "ok": False,
                    "rolled_back": True,
                    "agent_id": item.get("agent_id"),
                    "reason": str(exc),
                }
            )
    return spliced, failures


def _verify_batch_round(
    run_dir: Path,
    overlay: Path,
    items: list[dict],
    verify_hook: Callable[[dict], tuple[bool, str]] | None,
) -> list[tuple[list[int], str, bool]]:
    """
    Re-check the spliced tree: one guardrail per unique module build and one WP run per prover,
    run in parallel with workers = min(checks, CPUs) and `-wp-par` = CPUs // workers each.
    Returns the failed checks as (indices of the implicated items, reason, whether the check is a
    module-wide guardrail, which can fail on code none of the implicated items changed).
    """
    if verify_hook is not None:
        failures: list[tuple[list[int], str, bool]] = []
        for i, item in enumerate(items):
            item["guardrail"] = guardrail_not_run("the caller's verify hook replaced the parent re-check")
            ok, reason = verify_hook(item)
            if not ok:
                failures.append(([i], reason, False))
        return failures

    checks: list[tuple[list[int], dict]] = []
    modules: dict[tuple[str, tuple[str, ...], str, str], list[int]] = {}
    for i, item in enumerate(items):
        # Each item's merge result says whether a guardrail checked it (`guardrail`); a module without
        # harness sources has none, and its items say so instead of looking like the others.
        gap = _guardrail_gap(item.get("module"), item.get("sources"))
        item["guardrail"] = guardrail_not_run(gap or "the batch's module guardrail left no report for this item")
        if not gap:
            mod_key = (item["module"], tuple(item["sources"]), item["cppflags"], item["ldflags"])
            modules.setdefault(mod_key, []).append(i)
    # The module guardrail measures the reach of the batch's prover functions, as the single
    # merge-agent path does per function, so their proofs record `limits.dynamic_oracle`.
    reach_by_check: dict[int, list[int]] = {}
    for (mod, srcs, cpp, ld), idxs in modules.items():
        provers = [i for i in idxs if _is_prover_check_item(items[i])]
        # An architect's header functions are checked too (mpack run-4: a known defect in `main` was
        # otherwise the architect's code_fault).
        arch_fns = {
            fn
            for i in idxs
            if items[i].get("role") == "architect"
            for fn in _header_functions_of(run_dir, overlay, mod, items[i].get("header_file"), cpp)
        }
        mod_kwargs: dict[str, Any] = {
            "agent_id": items[idxs[0]]["agent_id"],
            "role": "architect",
            "c_file": None,
            "function": None,
            "module": mod,
            "sources": list(srcs),
            "cppflags": cpp,
            "ldflags": ld,
        }
        if provers or arch_fns:
            mod_kwargs["reach_functions"] = sorted({items[i]["function"] for i in provers} | arch_fns)
        if provers:
            reach_by_check[len(checks)] = provers
        checks.append((idxs, mod_kwargs))
    prover_check: dict[int, int] = {}
    for i, item in enumerate(items):
        if _is_prover_check_item(item):
            prover_check[i] = len(checks)
            chk_kwargs: dict[str, Any] = {
                "agent_id": item["agent_id"],
                "role": "prover",
                "c_file": item["c_file"],
                "function": item["function"],
                "module": None,
                "sources": None,
                "cppflags": item["cppflags"],
                "ldflags": item["ldflags"],
            }
            if item.get("wp_extra_sources") is not None:
                chk_kwargs["wp_extra_sources"] = item["wp_extra_sources"]
            if item.get("baseline_had_assigns") is not None:
                chk_kwargs["baseline_had_assigns"] = item["baseline_had_assigns"]
            # This check runs WP only. The report keeps this note unless the module guardrail of the batch
            # passes and `_record_batch_reach` writes its result over it.
            chk_kwargs["guardrail_note"] = item["guardrail"]
            checks.append(
                (
                    [i],
                    chk_kwargs,
                )
            )
    if not checks:
        return []

    budget = _facade_attr("job_budget", job_budget)()
    cpus = max(1, budget.cpus)
    wp_min_mem = FRAMAC_KERNEL_RESERVE_MB + WP_MEMLIMIT_MB
    has_guardrail = any(kwargs.get("module") and kwargs.get("sources") for _, kwargs in checks)
    req_mem_per_worker = max(wp_min_mem, FUZZ_MIN_MEMORY_MB) if has_guardrail else wp_min_mem
    workers_by_mem = max(1, budget.mem_mb // req_mem_per_worker)
    workers = max(1, min(len(checks), cpus, workers_by_mem))
    per_worker_budget = Budget(
        cpus=max(1, cpus // workers),
        mem_mb=max(256, budget.mem_mb // workers),
        source=budget.source,
    )
    wp_par = wp_parallelism(per_worker_budget)
    reverify_fn = _facade_attr("_run_parent_reverify", _run_parent_reverify)

    def _check(kwargs: dict) -> tuple[bool, str]:
        call_kwargs = dict(kwargs)
        if call_kwargs.get("wp_extra_sources") is None or not _supports_kwarg(reverify_fn, "wp_extra_sources"):
            call_kwargs.pop("wp_extra_sources", None)
        for optional in ("reach_functions", "baseline_had_assigns", "guardrail_note"):
            if optional in call_kwargs and not _supports_kwarg(reverify_fn, optional):
                call_kwargs.pop(optional, None)
        try:
            return reverify_fn(run_dir=run_dir, overlay_dir=overlay, wp_par=wp_par, **call_kwargs)
        except TypeError as exc:
            if "wp_extra_sources" in str(exc) and "wp_extra_sources" in call_kwargs:
                call_kwargs.pop("wp_extra_sources", None)
                return reverify_fn(run_dir=run_dir, overlay_dir=overlay, wp_par=wp_par, **call_kwargs)
            raise

    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="parent-recheck")
    try:
        futures = [pool.submit(_check, kwargs) for _, kwargs in checks]
        outcomes = [f.result() for f in futures]
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown(wait=True)
    for (idxs, kwargs), (ok, _reason) in zip(checks, outcomes, strict=True):
        if ok and kwargs.get("module") and kwargs.get("sources"):
            outcome = _guardrail_outcome(run_dir, kwargs["agent_id"], None, kwargs["module"], kwargs["sources"])
            for i in idxs:
                items[i]["guardrail"] = outcome
    for ci, prover_idxs in reach_by_check.items():
        if not outcomes[ci][0]:
            continue
        mod_kwargs = checks[ci][1]
        guard_json = _parent_guard_json(run_dir, mod_kwargs["agent_id"], None, mod_kwargs["module"])
        guard_report = _facade_attr("load_json_optional", load_json_optional)(guard_json, {})
        if not isinstance(guard_report, dict) or guard_report.get("status") != "passed_dynamic_oracle":
            continue
        for i in prover_idxs:
            if outcomes[prover_check[i]][0]:
                _record_batch_reach(run_dir, overlay, items[i], guard_report)
    return [
        (idxs, reason, bool(kwargs["module"]))
        for (idxs, kwargs), (ok, reason) in zip(checks, outcomes, strict=True)
        if not ok
    ]


def _is_prover_check_item(item: dict) -> bool:
    return item.get("role") == "prover" and bool(item.get("c_file")) and bool(item.get("function"))


def _rejected_result(item: dict, splice_res: dict, reason: str) -> dict:
    return {
        "ok": False,
        "rolled_back": True,
        "agent_id": item["agent_id"],
        "modified_files": splice_res.get("modified_files", []),
        "deduplicated_declarations": splice_res.get("deduplicated_declarations", []),
        "reason": reason,
    }


def _drop_patch(run_dir: Path, splice_res: dict) -> None:
    rel = splice_res.get("patch_artifact")
    if rel:
        try:
            (run_dir / rel).unlink()
        except OSError:
            pass


def _merge_agent_batch_locked(
    run_dir: Path,
    entries: list[dict],
    overlay_dir: Path | None,
    cppflags: str | None,
    ldflags: str,
    skip_reverify: bool,
    verify_hook: Callable[[dict], tuple[bool, str]] | None,
    default_role: str | None,
    default_module: str | None,
    default_sources: list[str] | None,
    default_wp_extra_sources: list[str] | None = None,
) -> dict:
    run_dir = run_dir.resolve()
    overlay = (overlay_dir or (run_dir / "workspace")).resolve()
    shared_work = overlay / "work"
    if not shared_work.is_dir():
        raise ArtifactError(f"shared work directory does not exist: {shared_work}")

    enriched = [
        _enrich_batch_entry(
            run_dir,
            overlay,
            e,
            default_role=default_role,
            default_module=default_module,
            default_sources=default_sources,
            default_cppflags=cppflags,
            default_ldflags=ldflags,
            default_wp_extra_sources=default_wp_extra_sources,
        )
        for e in entries
    ]

    # Snapshot every file a splice may touch, before any splicing
    batch_backups: dict[str, bytes] = {
        rel: (shared_work / rel).read_bytes()
        for rel in _batch_touched_files(run_dir, entries)
        if (shared_work / rel).is_file()
    }

    def _restore_snapshot() -> None:
        for rel_str, raw in batch_backups.items():
            path = shared_work / rel_str
            if not path.is_file() or path.read_bytes() != raw:
                path.write_bytes(raw)

    spliced_entries, failed_results = _splice_batch(run_dir, overlay, enriched)

    def _dedup_union(results: list[dict]) -> list[str]:
        names: list[str] = []
        for r in results:
            for d in r.get("deduplicated_declarations", []):
                if d not in names:
                    names.append(d)
        return names

    if skip_reverify or not spliced_entries:
        merged_results = [r for _, r in spliced_entries]
        for r in merged_results:
            r.pop("previous_contract", None)
        return {
            "ok": len(failed_results) == 0,
            "batch_verified": not skip_reverify,
            "bisected": False,
            "merged": merged_results,
            "failed": failed_results,
            "deduplicated_declarations": _dedup_union(merged_results),
        }

    # Verify the combined tree. Failed checks reject the overlays they implicate, or defer them to a
    # retry alone; the snapshot is restored, the rest re-spliced and re-verified, until a round
    # passes (a fixpoint: dropping a callee's contract can break a caller's proof). Every failing
    # round removes at least one overlay, so this ends within len(spliced_entries) + 1 rounds.
    active = spliced_entries
    deferred: list[tuple[dict, str]] = []
    bisected = False
    batch_fail_reason = ""
    rounds = 0
    while active:
        rounds += 1
        failures = _verify_batch_round(run_dir, overlay, [item for item, _ in active], verify_hook)
        if not failures:
            break
        bisected = True
        batch_fail_reason = batch_fail_reason or failures[0][1]
        hard: dict[int, str] = {}
        ambiguous: dict[int, str] = {}
        for idxs, reason, module_wide in failures:
            for i in idxs:
                (ambiguous if module_wide else hard).setdefault(i, reason)
        for i in hard:
            ambiguous.pop(i, None)
        for i, reason in hard.items():
            item, res = active[i]
            failed_results.append(_rejected_result(item, res, reason))
            _drop_patch(run_dir, res)
        for i, reason in ambiguous.items():
            # A module guardrail failed: it also checks code the overlays did not change, so none can
            # be blamed yet, however many there are. Each is retried alone on the converged tree.
            deferred.append((active[i][0], reason))
            _drop_patch(run_dir, active[i][1])
        remaining = [item for i, (item, _) in enumerate(active) if i not in hard and i not in ambiguous]
        _restore_snapshot()
        active, splice_failures = _splice_batch(run_dir, overlay, remaining)
        failed_results.extend(splice_failures)

    merged_results = []
    for item, r in active:
        # The splice ran without a re-check; the batch's own checks are what this item's guardrail status is.
        r["guardrail"] = item.get("guardrail") or guardrail_not_run("the batch ran no check for this item")
        raw_previous = r.pop("previous_contract", None)
        if verify_hook is None and item["role"] == "prover" and item.get("function"):
            r["parent_wp_report"] = _parent_wp_report_rel(item["agent_id"], item["function"])
            _note_frame_state(run_dir, r)
            if item.get("c_file") and r.get("modified_files"):
                previous = (
                    contract_refinement.FunctionContract.from_dict(raw_previous)
                    if isinstance(raw_previous, dict)
                    else None
                )
                refinement = record_contract_refinement(
                    run_dir,
                    overlay,
                    item["agent_id"],
                    _normalize_work_relpath(item["c_file"]),
                    item["function"],
                    item["cppflags"],
                    previous,
                )
                if refinement is not None:
                    r["contract_refinement"] = refinement
        merged_results.append(r)

    merge_fn = _facade_attr("merge_agent_overlay", merge_agent_overlay)
    for item, batch_reason in deferred:
        indiv_hook = (lambda it=item: verify_hook(it)) if verify_hook is not None else None
        res = merge_fn(
            run_dir=run_dir,
            agent_id=item["agent_id"],
            role=item["role"] or "",
            overlay_dir=overlay,
            c_file=item["c_file"],
            function=item["function"],
            header_file=item["header_file"],
            module=item["module"],
            sources=item["sources"],
            cppflags=item["cppflags"],
            ldflags=item["ldflags"],
            skip_reverify=False,
            verify_hook=indiv_hook,
            journal=False,
            wp_extra_sources=item.get("wp_extra_sources"),
        )
        if res["ok"]:
            merged_results.append(res)
        else:
            res["batch_failure_reason"] = batch_reason
            failed_results.append(res)

    result = {
        "ok": len(failed_results) == 0,
        "batch_verified": True,
        "bisected": bisected,
        "rounds": rounds,
        "merged": merged_results,
        "failed": failed_results,
        "deduplicated_declarations": _dedup_union(merged_results),
    }
    if bisected:
        result["batch_failure_reason"] = batch_fail_reason
    return result
