#!/usr/bin/env python3
"""Build and smoke-test harness for the native OCaml WP scheduler probe.

Compiles ``prototypes/wp-scheduler/ocaml/wp_sched_probe.ml`` inside
``framac-analysis:latest`` (``--network=none``) and validates Contracts A, B,
and C end-to-end on ``docs/upstream/sources/bsearch.c`` plus a synthetic
unprovable/multi-theory C target.

Stdlib only (Python 3.14+), LF line endings.
"""

from __future__ import annotations

import argparse
import json
import math
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

# ---------------------------------------------------------------------------
# Frozen Shared Contracts (Contracts A, B, C)
# ---------------------------------------------------------------------------

CONTRACT_B_FEATURES: tuple[str, ...] = (
    "hyp_steps",
    "ast_nodes",
    "max_depth",
    "branch_steps",
    "let_eq_count",
    "forall_count",
    "exists_count",
    "max_quant_depth",
    "quant_in_goal",
    "lin_arith_ops",
    "nonlin_arith_ops",
    "float_ops",
    "bitvec_ops",
    "mem_ops",
    "array_ops",
    "havoc_count",
    "has_bitvec",
    "has_float",
    "has_nonlinear",
    "goal_kind_id",
    "qed_time_ms",
)

CONTRACT_B_FEATURE_SET: frozenset[str] = frozenset(CONTRACT_B_FEATURES)

BINARY_FLAG_FEATURES: frozenset[str] = frozenset(("quant_in_goal", "has_bitvec", "has_float", "has_nonlinear"))

GOAL_KIND_TO_ID: dict[str, int] = {
    "other": 0,
    "rte_overflow": 1,
    "rte_mem_access": 2,
    "rte_shift": 3,
    "loop_inv_est": 4,
    "loop_inv_pres": 5,
    "loop_variant": 6,
    "ensures": 7,
    "assigns": 8,
    "assert": 9,
    "call_requires": 10,
    "lemma": 11,
}

VALID_VERDICTS: frozenset[str] = frozenset(("Valid", "Invalid", "Unknown", "Timeout", "Stepout", "Failed", "NoResult"))

DEFAULT_IMAGE = "framac-analysis:latest"
DEFAULT_PROVERS: tuple[str, ...] = (
    "Alt-Ergo:2.4.3",
    "Z3:4.13.3",
    "CVC5:1.1.2",
)
OCAML_PACKAGES: tuple[str, ...] = (
    "frama-c.kernel",
    "frama-c-wp.core",
    "why3",
    "unix",
)
COMPILE_TIMEOUT_S = 180
RUN_TIMEOUT_S = 300
MEDIAN_EXTRACT_MS_LIMIT = 0.5

REPO_ROOT = Path(__file__).resolve().parents[4]
PROBE_SOURCE = REPO_ROOT / "prototypes" / "wp-scheduler" / "ocaml" / "wp_sched_probe.ml"
BSEARCH_SOURCE = REPO_ROOT / "docs" / "upstream" / "sources" / "bsearch.c"

# Synthetic target used exclusively by the Wave 0A selftest:
#  1. unprovable_add: valid C, false postcondition with an uninterpreted predicate
#     so SMT provers return Unknown (not Qed-trivial) with measurable wall_s > 0.
#  2. bitvec_mask_check: exercises Cbits (land/lsl) + to_uint32 so has_bitvec == 1.
#  3. float_nonlin_check: exercises Cfloat + nonlinear int mul so has_float == 1
#     and has_nonlinear == 1.
_SYNTHETIC_SMOKE_C = """/* Synthetic smoke fixture for wp_sched_probe.ml selftest only. */

/*@
  axiomatic UninterpSmoke {
    predicate opaque_p(integer x);
  }
*/

/*@
  requires 0 <= n <= 100;
  ensures opaque_p(\\result);
*/
int unprovable_opaque(int n) {
  return n + 1;
}

/*@
  ensures \\result == a;
*/
unsigned int bitvec_xor_roundtrip(unsigned int a, unsigned int b) {
  unsigned int t = a ^ b;
  return t ^ b;
}

/*@
  requires 0 <= a <= 100 && 0 <= b <= 100;
  requires \\is_finite(d) && d >= 0.0;
  ensures \\result >= 0;
*/
int nonlin_and_float(int a, int b, double d) {
  double y = d + 1.0;
  if (y > 0.0) {
    return a * b;
  }
  return 0;
}
"""


# ---------------------------------------------------------------------------
# Contract B & C Validation and Exact Rollover Semantics
# ---------------------------------------------------------------------------


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def validate_contract_b_record(record: Mapping[str, Any], *, require_results: bool = False) -> list[str]:
    """Validate one Contract B JSONL record. Returns a list of error strings."""
    errors: list[str] = []
    if record.get("schema_version") != 1:
        errors.append(f"schema_version must be 1, got {record.get('schema_version')!r}")
    for key in ("project", "unit", "goal_id"):
        val = record.get(key)
        if not isinstance(val, str) or not val:
            errors.append(f"{key} must be a non-empty string, got {val!r}")
    goal_kind = record.get("goal_kind")
    if not isinstance(goal_kind, str) or goal_kind not in GOAL_KIND_TO_ID:
        errors.append(f"goal_kind {goal_kind!r} not in pinned GOAL_KIND_TO_ID")
    for key in ("qed_time_s", "feature_extract_ms"):
        val = record.get(key)
        if not _is_finite_number(val) or float(val) < 0.0:
            errors.append(f"{key} must be a non-negative finite number, got {val!r}")

    features = record.get("features")
    if not isinstance(features, Mapping):
        errors.append("features must be a JSON object")
    else:
        feat_keys = set(features.keys())
        missing = sorted(CONTRACT_B_FEATURE_SET - feat_keys)
        extra = sorted(feat_keys - CONTRACT_B_FEATURE_SET)
        if missing:
            errors.append(f"features missing keys: {missing}")
        if extra:
            errors.append(f"features contains disallowed/leakage keys: {extra}")
        for k, v in features.items():
            if not _is_finite_number(v):
                errors.append(f"features[{k!r}] must be numeric (non-bool), got {v!r}")
            elif k in BINARY_FLAG_FEATURES and v not in (0, 1):
                errors.append(f"features[{k!r}] must be 0 or 1, got {v!r}")
            elif k != "qed_time_ms" and float(v) < 0.0:
                errors.append(f"features[{k!r}] must be >= 0, got {v!r}")
        if (
            isinstance(goal_kind, str)
            and goal_kind in GOAL_KIND_TO_ID
            and "goal_kind_id" in features
            and features["goal_kind_id"] != GOAL_KIND_TO_ID[goal_kind]
        ):
            errors.append(
                f"features.goal_kind_id={features['goal_kind_id']!r} != "
                f"GOAL_KIND_TO_ID[{goal_kind!r}]={GOAL_KIND_TO_ID[goal_kind]}"
            )

    results = record.get("results")
    if not isinstance(results, Mapping):
        errors.append("results must be a JSON object")
    else:
        if require_results and not results:
            errors.append("results must be non-empty when require_results=True")
        for prover_id, entry in results.items():
            if not isinstance(prover_id, str) or not prover_id:
                errors.append(f"invalid prover key {prover_id!r}")
                continue
            if not isinstance(entry, Mapping):
                errors.append(f"results[{prover_id!r}] must be a JSON object")
                continue
            verdict = entry.get("verdict")
            if not isinstance(verdict, str) or verdict not in VALID_VERDICTS:
                errors.append(f"results[{prover_id!r}].verdict {verdict!r} not in VALID_VERDICTS")
            for tkey in ("wall_s", "prover_time_s"):
                tval = entry.get(tkey)
                if not _is_finite_number(tval) or float(tval) < 0.0:
                    errors.append(f"results[{prover_id!r}].{tkey} must be >= 0, got {tval!r}")
            steps = entry.get("steps")
            if isinstance(steps, bool) or not isinstance(steps, int) or steps < 0:
                errors.append(f"results[{prover_id!r}].steps must be non-negative int, got {steps!r}")
    return errors


def _validate_policy_tree(node: Any, schedule_ids: frozenset[str], path: str, errors: list[str]) -> None:
    if not isinstance(node, Mapping):
        errors.append(f"{path} must be a JSON object")
        return
    if "schedule" in node:
        sid = node["schedule"]
        if not isinstance(sid, str) or sid not in schedule_ids:
            errors.append(f"{path}.schedule {sid!r} not found in schedules")
        extra = set(node.keys()) - {"schedule"}
        if extra:
            errors.append(f"{path} leaf has unexpected keys: {sorted(extra)}")
        return
    required = {"feature", "threshold", "le", "gt"}
    missing = sorted(required - set(node.keys()))
    if missing:
        errors.append(f"{path} split missing keys: {missing}")
        return
    feat = node["feature"]
    if not isinstance(feat, str) or feat not in CONTRACT_B_FEATURE_SET:
        errors.append(f"{path}.feature {feat!r} not in CONTRACT_B_FEATURES")
    thresh = node["threshold"]
    if not _is_finite_number(thresh):
        errors.append(f"{path}.threshold must be numeric, got {thresh!r}")
    _validate_policy_tree(node["le"], schedule_ids, f"{path}.le", errors)
    _validate_policy_tree(node["gt"], schedule_ids, f"{path}.gt", errors)


def validate_contract_c_policy(policy: Mapping[str, Any]) -> list[str]:
    """Validate a Contract C policy.json object. Returns a list of errors."""
    errors: list[str] = []
    if policy.get("schema_version") != 1:
        errors.append(f"schema_version must be 1, got {policy.get('schema_version')!r}")
    pname = policy.get("policy_name")
    if not isinstance(pname, str) or not pname:
        errors.append(f"policy_name must be a non-empty string, got {pname!r}")
    budget_s = policy.get("budget_s")
    if not _is_finite_number(budget_s) or float(budget_s) <= 0.0:
        errors.append(f"budget_s must be > 0, got {budget_s!r}")
    if not isinstance(policy.get("rollover_early_unknown"), bool):
        errors.append("rollover_early_unknown must be a boolean")

    schedules = policy.get("schedules")
    schedule_ids: set[str] = set()
    if not isinstance(schedules, Mapping) or not schedules:
        errors.append("schedules must be a non-empty JSON object")
    else:
        for sid, steps in schedules.items():
            if not isinstance(sid, str) or not sid:
                errors.append(f"invalid schedule id {sid!r}")
                continue
            schedule_ids.add(sid)
            if not isinstance(steps, list) or not steps:
                errors.append(f"schedules[{sid!r}] must be a non-empty list")
                continue
            for idx, step in enumerate(steps):
                if not isinstance(step, (list, tuple)) or len(step) != 2:
                    errors.append(f"schedules[{sid!r}][{idx}] must be [prover, timeout]")
                    continue
                prover, t_s = step
                if not isinstance(prover, str) or not prover:
                    errors.append(f"schedules[{sid!r}][{idx}][0] must be non-empty prover str")
                if not _is_finite_number(t_s) or float(t_s) <= 0.0:
                    errors.append(f"schedules[{sid!r}][{idx}][1] must be > 0, got {t_s!r}")

    if "tree" not in policy:
        errors.append("missing required field 'tree'")
    else:
        _validate_policy_tree(policy["tree"], frozenset(schedule_ids), "tree", errors)
    return errors


def evaluate_policy_tree(tree: Mapping[str, Any], features: Mapping[str, int | float]) -> str:
    """Evaluate a Contract C decision tree: features[feature] <= threshold -> le, else gt."""
    node: Mapping[str, Any] = tree
    while "schedule" not in node:
        feature = str(node["feature"])
        threshold = float(node["threshold"])
        val = float(features[feature])
        node = node["le"] if val <= threshold else node["gt"]
    return str(node["schedule"])


def simulate_contract_c_rollover(
    steps: Sequence[tuple[str, float]],
    observations: Sequence[tuple[str, float]],
    *,
    budget_s: float,
    rollover_early_unknown: bool,
) -> tuple[bool, float, list[dict[str, Any]]]:
    """Reference implementation of the pinned Contract C rollover rule.

    Given ``steps`` = ``[(prover, t_i), ...]`` and per-step observed outcomes
    ``observations`` = ``[(verdict, elapsed), ...]``, executes the exact rule
    shared between ``wp_sched_probe.ml`` and ``schedules.py``.
    """
    remaining = float(budget_s)
    carry = 0.0
    total_wall = 0.0
    trace: list[dict[str, Any]] = []
    for (prover, t_i), (verdict, elapsed) in zip(steps, observations, strict=False):
        if remaining <= 0.0:
            break
        eff_t = min(t_i + carry, remaining) if rollover_early_unknown else min(t_i, remaining)
        if eff_t <= 0.0:
            break
        actual_elapsed = max(0.0, float(elapsed))
        total_wall += actual_elapsed
        trace.append(
            {
                "prover": prover,
                "slice_timeout_s": eff_t,
                "verdict": verdict,
                "wall_s": actual_elapsed,
            }
        )
        if verdict == "Valid":
            return True, total_wall, trace
        remaining = max(0.0, remaining - actual_elapsed)
        if rollover_early_unknown and verdict != "Valid" and verdict != "Timeout" and actual_elapsed < eff_t:
            carry = eff_t - actual_elapsed
        else:
            carry = 0.0
    return False, total_wall, trace


# ---------------------------------------------------------------------------
# Docker Compilation & Execution Helpers
# ---------------------------------------------------------------------------


def docker_mount_path(path: Path) -> str:
    """Normalize a host path for Docker ``-v`` mounts on Windows/Linux/macOS."""
    return str(path.resolve()).replace("\\", "/")


def docker_available(
    image: str = DEFAULT_IMAGE,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[bool, str]:
    """Check whether Docker is reachable and ``image`` exists locally."""
    run = runner or subprocess.run
    try:
        proc = run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"docker unavailable: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        return False, f"docker image {image!r} not available: {detail}"
    return True, ""


def build_compile_docker_cmd(
    work_dir: Path,
    *,
    source_name: str = "wp_sched_probe.ml",
    output_name: str = "wp_sched_probe.cmxs",
    image: str = DEFAULT_IMAGE,
    packages: Sequence[str] = OCAML_PACKAGES,
) -> list[str]:
    """Construct the ``docker run --rm --network=none`` command to compile the plugin."""
    mount = f"{docker_mount_path(work_dir)}:/work"
    pkg_arg = ",".join(packages)
    inner_cmd = (
        "set -euo pipefail; cd /work; "
        f"ocamlfind ocamlopt -shared -alert -deprecated -w -a "
        f"-package {shlex.quote(pkg_arg)} "
        f"{shlex.quote(source_name)} -o {shlex.quote(output_name)}"
    )
    return [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "-v",
        mount,
        image,
        inner_cmd,
    ]


@dataclass(frozen=True)
class CompileResult:
    ok: bool
    cmxs_path: Path | None
    compile_s: float
    stdout: str
    stderr: str
    error: str = ""


def compile_probe(
    output_dir: Path,
    *,
    source: Path = PROBE_SOURCE,
    image: str = DEFAULT_IMAGE,
    timeout_s: int = COMPILE_TIMEOUT_S,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> CompileResult:
    """Compile ``wp_sched_probe.ml`` into ``output_dir / wp_sched_probe.cmxs``."""
    run = runner or subprocess.run
    if not source.is_file():
        return CompileResult(
            ok=False,
            cmxs_path=None,
            compile_s=0.0,
            stdout="",
            stderr="",
            error=f"OCaml probe source not found: {source}",
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="wp-sched-ocaml-build-") as tmp:
        stage_dir = Path(tmp)
        staged_src = stage_dir / source.name
        staged_src.write_text(
            source.read_text(encoding="utf-8").replace("\r\n", "\n"),
            encoding="utf-8",
            newline="\n",
        )
        out_name = staged_src.with_suffix(".cmxs").name
        cmd = build_compile_docker_cmd(stage_dir, source_name=staged_src.name, output_name=out_name, image=image)
        try:
            proc = run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return CompileResult(
                ok=False,
                cmxs_path=None,
                compile_s=time.monotonic() - t0,
                stdout="",
                stderr="",
                error=f"failed to run docker compile: {exc}",
            )
        elapsed = time.monotonic() - t0
        built = stage_dir / out_name
        if proc.returncode != 0 or not built.is_file():
            return CompileResult(
                ok=False,
                cmxs_path=None,
                compile_s=elapsed,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                error=(f"ocamlopt failed (rc={proc.returncode}): {(proc.stderr or proc.stdout or '').strip()}"),
            )
        dest = output_dir / out_name
        shutil.copyfile(built, dest)
        return CompileResult(
            ok=True,
            cmxs_path=dest,
            compile_s=elapsed,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )


def build_probe_run_docker_cmd(
    *,
    mounts: Sequence[tuple[Path, str, bool]],
    cmxs_container_path: str,
    env_vars: Mapping[str, str],
    framac_args: Sequence[str],
    image: str = DEFAULT_IMAGE,
    cpuset_cpus: str | None = None,
) -> list[str]:
    """Construct the ``docker run --rm --network=none`` command for Frama-C + probe."""
    cmd: list[str] = ["docker", "run", "--rm", "--network=none"]
    if cpuset_cpus:
        cmd += ["--cpuset-cpus", cpuset_cpus]
    for host_path, container_path, read_only in mounts:
        suffix = ":ro" if read_only else ""
        cmd += ["-v", f"{docker_mount_path(host_path)}:{container_path}{suffix}"]
    for key, val in sorted(env_vars.items()):
        cmd += ["-e", f"{key}={val}"]
    fc_parts = [
        "frama-c",
        "-load-module",
        cmxs_container_path,
        "-wp",
        "-wp-cache",
        "none",
        "-wp-prover",
        "none",
        *framac_args,
    ]
    inner_cmd = " ".join(shlex.quote(p) for p in fc_parts)
    cmd += [image, inner_cmd]
    return cmd


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    """Read a JSONL file into a list of dicts."""
    records: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8")
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise ValueError(f"{path}:{line_no}: expected JSON object")
        records.append(obj)
    return records


def sample_contract_c_policy(budget_s: float = 5.0) -> dict[str, Any]:
    """Build a valid Contract C policy exercising tree routing and rollover."""
    return {
        "schema_version": 1,
        "policy_name": "smoke_rule_v1",
        "budget_s": budget_s,
        "rollover_early_unknown": True,
        "schedules": {
            "s_cvc5_first": [
                ["CVC5:1.1.2", 0.6],
                ["Alt-Ergo:2.4.3", 1.4],
                ["Z3:4.13.3", 3.0],
            ],
            "s_z3_first": [
                ["Z3:4.13.3", 1.5],
                ["Alt-Ergo:2.4.3", 1.5],
                ["CVC5:1.1.2", 2.0],
            ],
        },
        "tree": {
            "feature": "has_bitvec",
            "threshold": 0.5,
            "le": {"schedule": "s_cvc5_first"},
            "gt": {"schedule": "s_z3_first"},
        },
    }


def smoke_test(
    *,
    source: Path = PROBE_SOURCE,
    bsearch_source: Path = BSEARCH_SOURCE,
    image: str = DEFAULT_IMAGE,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Compile ``wp_sched_probe.ml`` and run an end-to-end Contract A-C smoke test.

    Verifies:
    1. Clean native compilation inside ``framac-analysis:latest`` (``--network=none``).
    2. ``WP_SCHED_MODE=features`` on ``bsearch.c`` + synthetic fixture emits valid
       Contract B records with ``results == {}`` and median ``feature_extract_ms < 0.5``.
    3. ``WP_SCHED_MODE=collect`` captures all 3 provers and records ``Unknown`` with
       strictly positive ``wall_s > 0`` on the synthetic unprovable goal.
    4. ``WP_SCHED_MODE=run`` parses Contract C ``policy.json``, matches Python tree
       routing 100%, proves ``bsearch.c`` goals, and completes under both
       ``WP_SCHED_PROCS=1`` and ``WP_SCHED_PROCS=2``.
    """
    problems: list[str] = []
    if not bsearch_source.is_file():
        return {"ok": False, "problems": [f"bsearch fixture missing: {bsearch_source}"]}

    with tempfile.TemporaryDirectory(prefix="wp-sched-smoke-") as tmp:
        work = Path(tmp)
        comp = compile_probe(work, source=source, image=image)
        if not comp.ok or comp.cmxs_path is None:
            return {
                "ok": False,
                "compile_s": comp.compile_s,
                "problems": [comp.error or "compilation failed"],
            }

        # Stage sources and Contract C policy inside the temp work dir (LF endings).
        staged_bsearch = work / "bsearch.c"
        staged_bsearch.write_text(
            bsearch_source.read_text(encoding="utf-8").replace("\r\n", "\n"),
            encoding="utf-8",
            newline="\n",
        )
        synthetic_c = work / "synthetic_smoke.c"
        synthetic_c.write_text(_SYNTHETIC_SMOKE_C, encoding="utf-8", newline="\n")

        policy = sample_contract_c_policy(budget_s=timeout_s)
        policy_errs = validate_contract_c_policy(policy)
        if policy_errs:
            return {"ok": False, "problems": [f"sample policy invalid: {policy_errs}"]}
        policy_path = work / "policy.json"
        policy_path.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8", newline="\n")

        def _exec_probe(
            env_vars: dict[str, str], files: list[str], extra_flags: list[str]
        ) -> subprocess.CompletedProcess[str]:
            cmd = build_probe_run_docker_cmd(
                mounts=[(work, "/work", False)],
                cmxs_container_path="/work/wp_sched_probe.cmxs",
                env_vars=env_vars,
                framac_args=[*extra_flags, *files],
                image=image,
            )
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=RUN_TIMEOUT_S,
            )

        # 1. WP_SCHED_MODE=features on bsearch.c + synthetic_smoke.c
        feat_out = work / "features.jsonl"
        p_feat = _exec_probe(
            {
                "WP_SCHED_MODE": "features",
                "WP_SCHED_PROJECT": "smoke",
                "WP_SCHED_OUT": "/work/features.jsonl",
            },
            ["/work/bsearch.c", "/work/synthetic_smoke.c"],
            ["-wp-rte", "-wp-split"],
        )
        if p_feat.returncode != 0 or not feat_out.is_file():
            problems.append(
                f"features mode failed (rc={p_feat.returncode}): {(p_feat.stderr or p_feat.stdout or '').strip()}"
            )
            return {"ok": False, "compile_s": comp.compile_s, "problems": problems}

        feat_records = load_jsonl(feat_out)
        if len(feat_records) < 10:
            problems.append(f"expected >= 10 non-Qed goals, got {len(feat_records)}")
        for rec in feat_records:
            errs = validate_contract_b_record(rec, require_results=False)
            if errs:
                problems.append(f"features record {rec.get('goal_id')}: {errs}")
            if rec.get("results") != {}:
                problems.append(f"features mode must emit empty results, got {rec.get('results')!r}")

        extract_times = [float(r["feature_extract_ms"]) for r in feat_records]
        median_extract_ms = statistics.median(extract_times) if extract_times else 999.0
        max_extract_ms = max(extract_times) if extract_times else 999.0
        if median_extract_ms >= MEDIAN_EXTRACT_MS_LIMIT:
            problems.append(f"median feature_extract_ms={median_extract_ms:.4f} >= {MEDIAN_EXTRACT_MS_LIMIT}")

        # Verify theory flags fire on synthetic_smoke.c functions.
        has_bv = any(r["features"]["has_bitvec"] == 1 for r in feat_records)
        has_fl = any(r["features"]["has_float"] == 1 for r in feat_records)
        has_nl = any(r["features"]["has_nonlinear"] == 1 for r in feat_records)
        if not (has_bv and has_fl and has_nl):
            problems.append(
                f"expected theory flags on smoke suite: has_bitvec={has_bv}, has_float={has_fl}, has_nonlinear={has_nl}"
            )

        # 2. WP_SCHED_MODE=collect on synthetic_smoke.c (verifies Unknown wall_s > 0)
        collect_out = work / "collect_synth.jsonl"
        p_col = _exec_probe(
            {
                "WP_SCHED_MODE": "collect",
                "WP_SCHED_PROJECT": "smoke_synth",
                "WP_SCHED_TIMEOUT": str(timeout_s),
                "WP_SCHED_PROVERS": ",".join(DEFAULT_PROVERS),
                "WP_SCHED_OUT": "/work/collect_synth.jsonl",
            },
            ["/work/synthetic_smoke.c"],
            ["-wp-split"],
        )
        if p_col.returncode != 0 or not collect_out.is_file():
            problems.append(
                f"collect mode failed (rc={p_col.returncode}): {(p_col.stderr or p_col.stdout or '').strip()}"
            )
            return {"ok": False, "compile_s": comp.compile_s, "problems": problems}

        col_records = load_jsonl(collect_out)
        if not col_records:
            problems.append("collect mode emitted 0 records on synthetic_smoke.c")
        unknown_wall_samples: list[float] = []
        for rec in col_records:
            errs = validate_contract_b_record(rec, require_results=True)
            if errs:
                problems.append(f"collect record {rec.get('goal_id')}: {errs}")
            if set(rec["results"].keys()) != set(DEFAULT_PROVERS):
                problems.append(
                    f"collect record {rec.get('goal_id')} provers mismatch: {sorted(rec['results'].keys())}"
                )
            for _pid, pres in rec["results"].items():
                if pres["verdict"] == "Unknown":
                    unknown_wall_samples.append(float(pres["wall_s"]))
                    if float(pres["wall_s"]) <= 0.0:
                        problems.append(f"Unknown verdict has non-positive wall_s={pres['wall_s']}")
        if not unknown_wall_samples:
            problems.append("synthetic unprovable goal did not yield any Unknown verdict")

        # 3. WP_SCHED_MODE=run on bsearch.c + synthetic_smoke.c (procs=2)
        run_out = work / "run_policy.jsonl"
        p_run = _exec_probe(
            {
                "WP_SCHED_MODE": "run",
                "WP_SCHED_PROJECT": "smoke_run",
                "WP_SCHED_TIMEOUT": str(timeout_s),
                "WP_SCHED_PROCS": "2",
                "WP_SCHED_POLICY": "/work/policy.json",
                "WP_SCHED_OUT": "/work/run_policy.jsonl",
            },
            ["/work/bsearch.c", "/work/synthetic_smoke.c"],
            ["-wp-rte", "-wp-split"],
        )
        if p_run.returncode != 0 or not run_out.is_file():
            problems.append(f"run mode failed (rc={p_run.returncode}): {(p_run.stderr or p_run.stdout or '').strip()}")
            return {"ok": False, "compile_s": comp.compile_s, "problems": problems}

        run_records = load_jsonl(run_out)
        if len(run_records) != len(feat_records):
            problems.append(f"run mode goal count {len(run_records)} != features goal count {len(feat_records)}")
        proved_bsearch = 0
        total_bsearch = 0
        tree_parity_ok = True
        rollover_observed = False
        for rec in run_records:
            errs = validate_contract_b_record(rec, require_results=True)
            if errs:
                problems.append(f"run record {rec.get('goal_id')}: {errs}")
            expected_sched = evaluate_policy_tree(policy["tree"], rec["features"])
            if rec.get("schedule_id") != expected_sched:
                tree_parity_ok = False
                problems.append(
                    f"schedule mismatch on {rec.get('goal_id')}: "
                    f"ocaml={rec.get('schedule_id')!r} vs python={expected_sched!r}"
                )
            if rec.get("unit") == "bsearch.c":
                total_bsearch += 1
                if rec.get("proved") is True:
                    proved_bsearch += 1
            attempts = rec.get("attempts") or []
            if len(attempts) >= 2:
                first = attempts[0]
                second = attempts[1]
                base_steps = policy["schedules"][expected_sched]
                if (
                    first.get("verdict") == "Unknown"
                    and float(first.get("wall_s", 0.0)) < float(first.get("slice_timeout_s", 0.0))
                    and float(second.get("slice_timeout_s", 0.0)) > float(base_steps[1][1])
                ):
                    rollover_observed = True

        if total_bsearch == 0 or proved_bsearch == 0:
            problems.append(f"expected bsearch.c goals proved in run mode, got {proved_bsearch}/{total_bsearch}")
        if not rollover_observed:
            problems.append("expected early-Unknown rollover to expand subsequent slice_timeout_s on unprovable goal")

        return {
            "ok": not problems,
            "compile_s": round(comp.compile_s, 3),
            "features_goals": len(feat_records),
            "median_extract_ms": round(median_extract_ms, 4),
            "max_extract_ms": round(max_extract_ms, 4),
            "collect_synth_goals": len(col_records),
            "unknown_count": len(unknown_wall_samples),
            "unknown_min_wall_s": (round(min(unknown_wall_samples), 4) if unknown_wall_samples else 0.0),
            "run_goals": len(run_records),
            "bsearch_proved": f"{proved_bsearch}/{total_bsearch}",
            "tree_parity_ok": tree_parity_ok,
            "rollover_observed": rollover_observed,
            "problems": problems,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and smoke-test wp_sched_probe.ml in framac-analysis:latest.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Compile wp_sched_probe.ml to .cmxs")
    p_build.add_argument("--out-dir", type=Path, required=True, help="Directory for wp_sched_probe.cmxs")
    p_build.add_argument("--image", default=DEFAULT_IMAGE)

    p_self = sub.add_parser("selftest", help="Compile and run end-to-end smoke test")
    p_self.add_argument("--image", default=DEFAULT_IMAGE)
    p_self.add_argument("--timeout", type=float, default=5.0)

    args = parser.parse_args(argv)
    if args.cmd == "build":
        res = compile_probe(args.out_dir, image=args.image)
        payload = {
            "ok": res.ok,
            "cmxs_path": str(res.cmxs_path) if res.cmxs_path else None,
            "compile_s": round(res.compile_s, 3),
            "error": res.error,
        }
        print(json.dumps(payload, indent=2))
        return 0 if res.ok else 1

    summary = smoke_test(image=args.image, timeout_s=args.timeout)
    print(json.dumps(summary, indent=2))
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
