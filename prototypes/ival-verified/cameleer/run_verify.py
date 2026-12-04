#!/usr/bin/env python3
"""Headless Cameleer + Why3 + Zarith verification runner for Track A (Ival_core)."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

IVAL_CORE_SIG_CHECK_ML = """\
module type IVAL_CORE = sig
  type itv = { min : Z.t option; max : Z.t option; rem : Z.t; modu : Z.t }
  type 'a or_bottom = Bottom | Value of 'a
  type relation = Lt | Le | Gt | Ge | Eq | Ne
  type truth = True | False | Unknown

  val top : itv
  val inject_singleton : Z.t -> itv
  val inject_range : Z.t option -> Z.t option -> itv
  val make : Z.t option -> Z.t option -> Z.t -> Z.t -> itv or_bottom
  val mem : Z.t -> itv -> bool
  val is_included : itv -> itv -> bool
  val join : itv -> itv -> itv
  val narrow : itv -> itv -> itv or_bottom
  val widen : Z.t list -> itv -> itv -> itv
  val neg : itv -> itv
  val abs : itv -> itv
  val add_singleton_int : Z.t -> itv -> itv
  val add : itv -> itv -> itv
  val sub : itv -> itv -> itv
  val scale : Z.t -> itv -> itv
  val mul : itv -> itv -> itv
  val div : itv -> itv -> itv or_bottom
  val ediv : itv -> itv -> itv or_bottom
  val c_rem : itv -> itv -> itv or_bottom
  val complement_under : Z.t -> Z.t -> itv -> itv or_bottom
  val cast : Z.t -> bool -> itv -> itv
  val forward_comp : relation -> itv -> itv -> truth
  val backward_comp_left : relation -> itv -> itv -> itv or_bottom
  val backward_mult_int_left : itv -> itv -> itv option or_bottom
  val bitwise_signed_not : itv -> itv
  val bitwise_unsigned_not : Z.t -> itv -> itv
  val bitwise_and : itv -> itv -> itv
  val bitwise_or : itv -> itv -> itv
  val bitwise_xor : itv -> itv -> itv
  val shift_left : itv -> itv -> itv or_bottom
  val shift_right : itv -> itv -> itv or_bottom
  val extract_bits : Z.t -> Z.t -> itv -> itv
end

module Check : IVAL_CORE = Ival_core
"""

NEGATIVE_WITNESSES = [
    ("negative_witnesses/bug_complement_under.ml", "Bug_complement_under", "complement_under_buggy'vc"),
    ("negative_witnesses/bug_c_rem.ml", "Bug_c_rem", "c_rem_buggy'vc"),
    ("negative_witnesses/bug_backward_mult.ml", "Bug_backward_mult", "backward_mult_int_left_buggy'vc"),
]


def run_cmd(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)


def parse_why3_blocks(stdout: str) -> list[tuple[str, str]]:
    matches = re.findall(
        r"(File [^\n]+\n(?:Sub-goal|Goal) [^\n]+\nProver result is: (\w+)[^\n]*)",
        stdout,
    )
    return [(m[0], m[1]) for m in matches]


def try_prove_split(
    work_dir: Path,
    target: Path,
    mod_name: str,
    goal: str,
    split_mode: str,
    provers: list[str],
    timeout_s: int,
) -> tuple[bool, int, int, dict[str, int], list[str]]:
    per_prover: dict[str, list[tuple[str, str]]] = {}
    total = 0
    for prover in provers:
        p = run_cmd(
            [
                "why3",
                "prove",
                "-L",
                str(work_dir),
                "-a",
                split_mode,
                "-P",
                prover,
                "-t",
                str(timeout_s),
                str(target),
                "-T",
                mod_name,
                "-G",
                goal,
            ]
        )
        blocks = parse_why3_blocks(p.stdout)
        per_prover[prover] = blocks
        total = max(total, len(blocks))
        if blocks and all(st == "Valid" for _, st in blocks):
            return (True, len(blocks), len(blocks), {prover: len(blocks)}, [])

    if total == 0:
        return (False, 0, 0, {}, [f"no VCs parsed for {goal} ({split_mode})"])

    proved = 0
    prover_counts: dict[str, int] = {}
    failed_msgs: list[str] = []
    for idx in range(total):
        solved_by: str | None = None
        for prover in provers:
            blks = per_prover.get(prover, [])
            if idx < len(blks) and blks[idx][1] == "Valid":
                solved_by = prover
                break
        if solved_by is not None:
            proved += 1
            prover_counts[solved_by] = prover_counts.get(solved_by, 0) + 1
        else:
            ae_blks = per_prover.get(provers[0], [])
            msg = ae_blks[idx][0].replace("\n", " | ") if idx < len(ae_blks) else f"subgoal #{idx}"
            failed_msgs.append(msg)

    return (proved == total, proved, total, prover_counts, failed_msgs)


def prove_positive_goal(
    work_dir: Path,
    target: Path,
    mod_name: str,
    goal: str,
    timeout_s: int,
) -> dict[str, object]:
    fast_t = min(2, timeout_s)
    ok, nv, nt, pcounts, _ = try_prove_split(
        work_dir, target, mod_name, goal, "split_vc", ["alt-ergo", "cvc5"], fast_t
    )
    if ok:
        return {
            "goal": goal,
            "proved": True,
            "split": "split_vc",
            "vcs_proved": nv,
            "vcs_total": nt,
            "prover_counts": pcounts,
            "failures": [],
        }

    ok1b, nv1b, nt1b, pcounts1b, _ = try_prove_split(
        work_dir, target, mod_name, goal, "split_vc", ["alt-ergo", "cvc5"], timeout_s
    )
    if ok1b:
        return {
            "goal": goal,
            "proved": True,
            "split": "split_vc",
            "vcs_proved": nv1b,
            "vcs_total": nt1b,
            "prover_counts": pcounts1b,
            "failures": [],
        }

    ok2, nv2, nt2, pcounts2, fmsgs2 = try_prove_split(
        work_dir, target, mod_name, goal, "split_all_full", ["alt-ergo", "cvc5"], timeout_s
    )
    if ok2:
        return {
            "goal": goal,
            "proved": True,
            "split": "split_all_full",
            "vcs_proved": nv2,
            "vcs_total": nt2,
            "prover_counts": pcounts2,
            "failures": [],
        }

    ok3, nv3, nt3, pcounts3, fmsgs3 = try_prove_split(
        work_dir, target, mod_name, goal, "split_all_full", ["alt-ergo", "cvc5", "z3"], timeout_s
    )
    return {
        "goal": goal,
        "proved": ok3,
        "split": "split_all_full",
        "vcs_proved": nv3,
        "vcs_total": nt3,
        "prover_counts": pcounts3,
        "failures": fmsgs3,
    }


def check_negative_witness(
    work_dir: Path,
    rel_path: str,
    mod_name: str,
    goal: str,
    timeout_s: int,
) -> dict[str, object]:
    target = work_dir / rel_path
    prover_results: dict[str, dict[str, object]] = {}
    all_rejected = True
    for prover in ["alt-ergo", "cvc5", "z3"]:
        p = run_cmd(
            [
                "why3",
                "prove",
                "-L",
                str(work_dir),
                "-a",
                "split_vc",
                "-P",
                prover,
                "-t",
                str(timeout_s),
                str(target),
                "-T",
                mod_name,
                "-G",
                goal,
            ]
        )
        blocks = parse_why3_blocks(p.stdout)
        statuses = [st for _, st in blocks]
        valid_count = sum(1 for st in statuses if st == "Valid")
        non_valid_count = len(statuses) - valid_count
        rejected = len(statuses) > 0 and non_valid_count > 0
        if not rejected:
            all_rejected = False
        prover_results[prover] = {
            "vcs_total": len(statuses),
            "vcs_valid": valid_count,
            "vcs_non_valid": non_valid_count,
            "rejected": rejected,
            "statuses": statuses,
        }
    return {
        "file": rel_path,
        "goal": goal,
        "rejected": all_rejected,
        "provers": prover_results,
    }


def check_ocamlopt_compile(work_dir: Path) -> dict[str, object]:
    ver = run_cmd(["ocamlopt", "-version"]).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="ival_ocamlopt_") as td:
        tmp = Path(td)
        src = work_dir / "ival_core.ml"
        dst = tmp / "ival_core.ml"
        dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        c1 = run_cmd(
            ["ocamlfind", "ocamlopt", "-package", "zarith", "-w", "+a-4-42-70", "-c", str(dst)],
            cwd=tmp,
        )
        sig_file = tmp / "check_sig.ml"
        sig_file.write_text(IVAL_CORE_SIG_CHECK_ML, encoding="utf-8", newline="\n")
        c2 = run_cmd(
            [
                "ocamlfind",
                "ocamlopt",
                "-package",
                "zarith",
                "-I",
                str(tmp),
                "-w",
                "+a-4-42-70",
                "-c",
                str(sig_file),
            ],
            cwd=tmp,
        )
        return {
            "ok": c1.returncode == 0 and c2.returncode == 0,
            "ocaml_version": ver,
            "compile_exit": c1.returncode,
            "compile_stderr": c1.stderr.strip(),
            "signature_check_ok": c2.returncode == 0,
            "signature_stderr": c2.stderr.strip(),
        }


def detect_versions() -> dict[str, str]:
    info: dict[str, str] = {}
    info["ocaml"] = run_cmd(["ocamlopt", "-version"]).stdout.strip()
    info["why3"] = run_cmd(["why3", "--version"]).stdout.strip()
    info["alt-ergo"] = run_cmd(["alt-ergo", "--version"]).stdout.strip()
    info["cvc5"] = run_cmd(["cvc5", "--version"]).stdout.splitlines()[0].strip() if run_cmd(["cvc5", "--version"]).stdout else ""
    info["z3"] = run_cmd(["z3", "--version"]).stdout.strip()
    return info


def main() -> int:
    neg_only = "--neg-only" in sys.argv[1:]
    pos_args = [a for a in sys.argv[1:] if not a.startswith("--")]
    work_dir = Path(pos_args[0]).resolve() if pos_args else Path(__file__).resolve().parent
    timeout_s = int(os.environ.get("WHY3_TIMEOUT", "6"))
    workers = int(os.environ.get("WHY3_WORKERS", str(min(4, os.cpu_count() or 4))))
    t_start = time.time()

    if neg_only:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            neg_results = list(
                ex.map(
                    lambda w: check_negative_witness(work_dir, w[0], w[1], w[2], timeout_s),
                    NEGATIVE_WITNESSES,
                )
            )
        for nr in neg_results:
            print(json.dumps(nr), flush=True)
        return 0 if all(nr["rejected"] for nr in neg_results) else 1

    versions = detect_versions()
    print(f"[cameleer] Versions: {versions}", flush=True)

    # 1. Type-check z_spec.mli
    z_spec = work_dir / "z_spec.mli"
    p_zspec = run_cmd(["why3", "prove", "-L", str(work_dir), "--type-only", str(z_spec)])
    z_spec_ok = p_zspec.returncode == 0
    print(f"[cameleer] z_spec.mli typecheck: {'OK' if z_spec_ok else 'FAIL'}", flush=True)
    if not z_spec_ok:
        print(p_zspec.stderr, flush=True)

    # 2. Positive proof of ival_core.ml
    ival_core = work_dir / "ival_core.ml"
    t_pos0 = time.time()
    p_theory = run_cmd(["why3", "prove", "-L", str(work_dir), "--print-theory", str(ival_core)])
    if p_theory.returncode != 0:
        print("[cameleer] ERROR: why3 failed to parse/typecheck ival_core.ml", flush=True)
        print(p_theory.stderr, flush=True)
        return 1
    goals = re.findall(r"^  (?:goal|lemma) ([^\s:]+)", p_theory.stdout, re.M)
    print(
        f"[cameleer] Proving {len(goals)} goals in ival_core.ml "
        f"(workers={workers}, timeout={timeout_s}s)...",
        flush=True,
    )

    goal_results: list[dict[str, object]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        fut_map = {
            ex.submit(prove_positive_goal, work_dir, ival_core, "Ival_core", g, timeout_s): g
            for g in goals
        }
        done_count = 0
        res_by_goal: dict[str, dict[str, object]] = {}
        for fut in concurrent.futures.as_completed(fut_map):
            res = fut.result()
            res_by_goal[str(res["goal"])] = res
            done_count += 1
            if done_count % 25 == 0 or done_count == len(goals) or not res["proved"]:
                status = "OK" if res["proved"] else "FAIL"
                print(
                    f"[cameleer] [{done_count}/{len(goals)}] {status} {res['goal']} "
                    f"({res['vcs_proved']}/{res['vcs_total']})",
                    flush=True,
                )
        goal_results = [res_by_goal[g] for g in goals]
    t_pos = round(time.time() - t_pos0, 2)

    goals_proved = sum(1 for r in goal_results if r["proved"])
    goals_failed = len(goal_results) - goals_proved
    vcs_total = sum(int(r["vcs_total"]) for r in goal_results)
    vcs_proved = sum(int(r["vcs_proved"]) for r in goal_results)
    prover_totals: dict[str, int] = {"alt-ergo": 0, "cvc5": 0, "z3": 0}
    for r in goal_results:
        for pr, cnt in dict(r["prover_counts"]).items():
            prover_totals[pr] = prover_totals.get(pr, 0) + int(cnt)
    failed_goals = [r for r in goal_results if not r["proved"]]
    print(
        f"[cameleer] Positive proof: goals={goals_proved}/{len(goals)}, "
        f"split_vcs={vcs_proved}/{vcs_total}, provers={prover_totals}, wall={t_pos}s"
    )
    for fg in failed_goals:
        print(f"  FAIL {fg['goal']} ({fg['vcs_proved']}/{fg['vcs_total']}): {fg['failures'][:2]}")

    # 3. Negative witnesses (3/3 must fail on all 3 provers)
    t_neg0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        neg_results = list(
            ex.map(
                lambda w: check_negative_witness(work_dir, w[0], w[1], w[2], timeout_s),
                NEGATIVE_WITNESSES,
            )
        )
    t_neg = round(time.time() - t_neg0, 2)
    neg_rejected = sum(1 for r in neg_results if r["rejected"])
    print(f"[cameleer] Negative witnesses rejected: {neg_rejected}/{len(neg_results)} (wall={t_neg}s)")
    for nr in neg_results:
        print(f"  {'REJECTED' if nr['rejected'] else 'UNEXPECTED_PASS'} {nr['file']} ({nr['goal']})")

    # 4. Native OCaml + Zarith compilation and signature check
    ocaml_res = check_ocamlopt_compile(work_dir)
    print(
        f"[cameleer] ocamlopt + IVAL_CORE signature check: "
        f"{'OK' if ocaml_res['ok'] else 'FAIL'} (OCaml {ocaml_res['ocaml_version']})"
    )
    if not ocaml_res["ok"]:
        print(ocaml_res["compile_stderr"])
        print(ocaml_res["signature_stderr"])

    total_wall = round(time.time() - t_start, 2)
    all_passed = (
        z_spec_ok
        and goals_failed == 0
        and vcs_proved == vcs_total
        and vcs_total > 0
        and neg_rejected == len(NEGATIVE_WITNESSES)
        and bool(ocaml_res["ok"])
    )

    report = {
        "track": "cameleer",
        "image": "ival-cameleer:local",
        "versions": versions,
        "z_spec_typecheck": z_spec_ok,
        "positive_proof": {
            "file": "ival_core.ml",
            "goals_total": len(goals),
            "goals_proved": goals_proved,
            "goals_failed": goals_failed,
            "vcs_total": vcs_total,
            "vcs_proved": vcs_proved,
            "prover_counts": prover_totals,
            "wall_time_s": t_pos,
            "failed_goals": [
                {"goal": fg["goal"], "vcs_proved": fg["vcs_proved"], "vcs_total": fg["vcs_total"]}
                for fg in failed_goals
            ],
        },
        "negative_witnesses": {
            "total": len(neg_results),
            "rejected": neg_rejected,
            "wall_time_s": t_neg,
            "witnesses": neg_results,
        },
        "ocamlopt_compile": ocaml_res,
        "wall_time_s": total_wall,
        "all_passed": all_passed,
    }

    report_path = work_dir / "cameleer_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"[cameleer] Wrote {report_path} (all_passed={all_passed}, total_wall={total_wall}s)")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
