"""Deterministic unit tests for Wave 2 Alt-Ergo 2.6.4 drift check and Dockerfile.ae26-trial."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_PROTO_ROOT = Path(__file__).resolve().parents[1]
_PROTO_SRC = _PROTO_ROOT / "src"
if str(_PROTO_SRC) not in sys.path:
    sys.path.insert(0, str(_PROTO_SRC))

from wp_scheduler.ae26_check import (  # noqa: E402
    DEFAULT_AE24_PROVER,
    DEFAULT_AE26_PROVER,
    DEFAULT_CVC5_PROVER,
    DEFAULT_SUBSET_UNITS,
    DEFAULT_Z3_PROVER,
    AlignedGoalPair,
    align_step0_and_ae26,
    collect_ae26_subset,
    compute_drift_report,
    export_drift_artifacts,
    filter_manifest_to_units,
    format_drift_markdown,
    load_units_from_summary,
    parse_unit_spec,
)
from wp_scheduler.collect import CorpusProject, CorpusUnit, load_manifest  # noqa: E402
from wp_scheduler.dataset import GOAL_KIND_TO_ID, GoalRecord, parse_goal_record  # noqa: E402
from wp_scheduler.schedules import GateDecision, load_policy  # noqa: E402

_MANIFEST_PATH = _PROTO_ROOT / "corpus" / "manifest.json"
_DOCKERFILE_PATH = _PROTO_ROOT / "docker" / "Dockerfile.ae26-trial"


def _make_features(
    *,
    has_bitvec: int = 0,
    has_float: int = 0,
    has_nonlinear: int = 0,
    goal_kind: str = "ensures",
) -> dict[str, int | float]:
    return {
        "hyp_steps": 12,
        "ast_nodes": 150,
        "max_depth": 8,
        "branch_steps": 1,
        "let_eq_count": 7,
        "forall_count": 1,
        "exists_count": 0,
        "max_quant_depth": 1,
        "quant_in_goal": 0,
        "lin_arith_ops": 14,
        "nonlin_arith_ops": 2 if has_nonlinear else 0,
        "float_ops": 2 if has_float else 0,
        "bitvec_ops": 3 if has_bitvec else 0,
        "mem_ops": 8,
        "array_ops": 4,
        "havoc_count": 1,
        "has_bitvec": has_bitvec,
        "has_float": has_float,
        "has_nonlinear": has_nonlinear,
        "goal_kind_id": GOAL_KIND_TO_ID[goal_kind],
        "qed_time_ms": 1.5,
    }


def _make_raw_goal(
    *,
    project: str,
    unit: str,
    goal_id: str,
    ae_prover: str,
    ae_res: tuple[str, float, float, int],
    z3_res: tuple[str, float, float, int],
    cvc5_res: tuple[str, float, float, int],
    has_bitvec: int = 0,
    has_float: int = 0,
    has_nonlinear: int = 0,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "project": project,
        "unit": unit,
        "goal_id": goal_id,
        "goal_kind": "ensures",
        "qed_time_s": 0.0015,
        "feature_extract_ms": 0.02,
        "features": _make_features(
            has_bitvec=has_bitvec,
            has_float=has_float,
            has_nonlinear=has_nonlinear,
        ),
        "results": {
            ae_prover: {
                "verdict": ae_res[0],
                "wall_s": ae_res[1],
                "prover_time_s": ae_res[2],
                "steps": ae_res[3],
            },
            DEFAULT_Z3_PROVER: {
                "verdict": z3_res[0],
                "wall_s": z3_res[1],
                "prover_time_s": z3_res[2],
                "steps": z3_res[3],
            },
            DEFAULT_CVC5_PROVER: {
                "verdict": cvc5_res[0],
                "wall_s": cvc5_res[1],
                "prover_time_s": cvc5_res[2],
                "steps": cvc5_res[3],
            },
        },
    }


def _to_record(raw: dict[str, Any]) -> GoalRecord:
    return parse_goal_record(raw, require_results=True)


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(json.dumps(r, separators=(",", ":")) for r in records) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


# ---------------------------------------------------------------------------
# 1. Subset Unit Filtering
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_parse_unit_spec_and_default_subset_filtering() -> None:
    assert parse_unit_spec("minmea/minmea_parsers_core") == ("minmea", "minmea_parsers_core")
    with pytest.raises(ValueError, match="Invalid unit spec"):
        parse_unit_spec("missing_slash")
    with pytest.raises(ValueError, match="non-empty"):
        parse_unit_spec("proj/")

    manifest = load_manifest(_MANIFEST_PATH)
    filtered = filter_manifest_to_units(manifest, DEFAULT_SUBSET_UNITS)
    assert len(filtered) == 6
    selected_specs = [f"{p.project}/{u.unit_id}" for p in filtered for u in p.units]
    assert len(selected_specs) == 16
    assert set(selected_specs) == set(DEFAULT_SUBSET_UNITS)


@pytest.mark.unit
def test_filter_manifest_rejects_unknown_and_duplicate_units() -> None:
    manifest = load_manifest(_MANIFEST_PATH)
    with pytest.raises(ValueError, match="Duplicate unit spec"):
        filter_manifest_to_units(manifest, ["minmea/minmea_parsers_core", "minmea/minmea_parsers_core"])
    with pytest.raises(ValueError, match="Unknown project"):
        filter_manifest_to_units(manifest, ["no_such_project/u1"])
    with pytest.raises(ValueError, match="Unknown unit"):
        filter_manifest_to_units(manifest, ["minmea/no_such_unit"])
    with pytest.raises(ValueError, match="non-empty"):
        filter_manifest_to_units(manifest, [])


@pytest.mark.unit
def test_load_units_from_summary(tmp_path: Path) -> None:
    summary_path = tmp_path / "summary.json"
    summary_path.write_text(
        json.dumps({"config": {"cold_units": ["minmea/minmea_parsers_core", "libmnl/nlmsg_core"]}}),
        encoding="utf-8",
        newline="\n",
    )
    assert load_units_from_summary(summary_path) == ("minmea/minmea_parsers_core", "libmnl/nlmsg_core")

    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps({"config": {"cold_units": []}}), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="cold_units"):
        load_units_from_summary(bad_path)


# ---------------------------------------------------------------------------
# 2. Step 0 <-> AE 2.6.4 Alignment (Tier 1 & Tier 2)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_align_step0_and_ae26_tier1_and_tier2_with_duplicate_goal_ids(tmp_path: Path) -> None:
    manifest_projects = [
        CorpusProject(
            project="minmea",
            category="real_c_slice",
            host_dir=str(tmp_path),
            container_mount="/corpus/minmea",
            wp_flags=("-wp",),
            units=(
                CorpusUnit(unit_id="minmea_parsers_core", files=("minmea.c",)),
                CorpusUnit(unit_id="minmea_time", files=("minmea.c",)),
            ),
        ),
        CorpusProject(
            project="acsl-by-example",
            category="proved_suite",
            host_dir=str(tmp_path),
            container_mount="/corpus/abe",
            wp_flags=("-wp",),
            units=(
                CorpusUnit(unit_id="binary_search", files=("bs.c",)),
                CorpusUnit(unit_id="make_heap", files=("make_heap.c",)),
                CorpusUnit(unit_id="sort_heap", files=("sort_heap.c",)),
            ),
        ),
    ]

    step0_dir = tmp_path / "step0"
    ae26_dir = tmp_path / "ae26"

    # Tier 1 project: minmea has explicit per-unit_id counts in step0/metadata.json.
    m_core_1_24 = _make_raw_goal(
        project="minmea",
        unit="minmea.c",
        goal_id="g_core_1",
        ae_prover=DEFAULT_AE24_PROVER,
        ae_res=("Timeout", 10.0, 0.0, 0),
        z3_res=("Valid", 0.12, 0.10, 100),
        cvc5_res=("Valid", 0.15, 0.11, 80),
    )
    m_time_1_24 = _make_raw_goal(
        project="minmea",
        unit="minmea.c",
        goal_id="g_time_1",
        ae_prover=DEFAULT_AE24_PROVER,
        ae_res=("Valid", 0.11, 0.09, 50),
        z3_res=("Valid", 0.11, 0.09, 50),
        cvc5_res=("Valid", 0.11, 0.09, 50),
    )
    _write_jsonl(step0_dir / "minmea.jsonl", [m_core_1_24, m_time_1_24])

    # Tier 2 project: acsl-by-example lacks per-unit_id counts and shares Heap.acsl across make_heap & sort_heap!
    bs_24 = _make_raw_goal(
        project="acsl-by-example",
        unit="bs.c",
        goal_id="g_bs",
        ae_prover=DEFAULT_AE24_PROVER,
        ae_res=("Valid", 0.10, 0.08, 40),
        z3_res=("Valid", 0.10, 0.08, 40),
        cvc5_res=("Valid", 0.10, 0.08, 40),
    )
    mh_heap_24 = _make_raw_goal(
        project="acsl-by-example",
        unit="Heap.acsl",
        goal_id="typed_lemma_HeapCompatible_Update",
        ae_prover=DEFAULT_AE24_PROVER,
        ae_res=("Valid", 1.47, 1.40, 200),
        z3_res=("Timeout", 10.0, 0.0, 0),
        cvc5_res=("Unknown", 0.21, 0.0, 0),
    )
    mh_c_24 = _make_raw_goal(
        project="acsl-by-example",
        unit="make_heap.c",
        goal_id="g_mh",
        ae_prover=DEFAULT_AE24_PROVER,
        ae_res=("Valid", 0.15, 0.12, 90),
        z3_res=("Valid", 0.18, 0.14, 100),
        cvc5_res=("Valid", 0.20, 0.15, 110),
    )
    sh_heap_24 = _make_raw_goal(
        project="acsl-by-example",
        unit="Heap.acsl",
        goal_id="typed_lemma_HeapCompatible_Update",
        ae_prover=DEFAULT_AE24_PROVER,
        ae_res=("Valid", 1.42, 1.35, 195),
        z3_res=("Failed", 9.69, 0.0, 0),
        cvc5_res=("Unknown", 0.22, 0.0, 0),
    )
    sh_c_24 = _make_raw_goal(
        project="acsl-by-example",
        unit="sort_heap.c",
        goal_id="g_sh",
        ae_prover=DEFAULT_AE24_PROVER,
        ae_res=("Valid", 0.16, 0.13, 92),
        z3_res=("Valid", 0.19, 0.15, 105),
        cvc5_res=("Valid", 0.21, 0.16, 115),
    )
    _write_jsonl(step0_dir / "acsl-by-example.jsonl", [bs_24, mh_heap_24, mh_c_24, sh_heap_24, sh_c_24])

    step0_meta = {
        "schema_version": 1,
        "projects": {
            "minmea": {"units": {"minmea_parsers_core": 1, "minmea_time": 1}, "total_goals": 2},
            "acsl-by-example": {"units_by_source_file": {"bs.c": 1}, "total_goals": 5},
        },
    }
    (step0_dir / "metadata.json").write_text(json.dumps(step0_meta), encoding="utf-8", newline="\n")

    # Write per-unit AE 2.6.4 files for the selected 3 units.
    m_core_1_26 = _make_raw_goal(
        project="minmea",
        unit="minmea.c",
        goal_id="g_core_1",
        ae_prover=DEFAULT_AE26_PROVER,
        ae_res=("Valid", 0.18, 0.15, 70),
        z3_res=("Valid", 0.12, 0.10, 100),
        cvc5_res=("Valid", 0.15, 0.11, 80),
    )
    mh_heap_26 = _make_raw_goal(
        project="acsl-by-example",
        unit="Heap.acsl",
        goal_id="typed_lemma_HeapCompatible_Update",
        ae_prover=DEFAULT_AE26_PROVER,
        ae_res=("Valid", 0.85, 0.80, 180),
        z3_res=("Timeout", 10.0, 0.0, 0),
        cvc5_res=("Unknown", 0.20, 0.0, 0),
    )
    mh_c_26 = _make_raw_goal(
        project="acsl-by-example",
        unit="make_heap.c",
        goal_id="g_mh",
        ae_prover=DEFAULT_AE26_PROVER,
        ae_res=("Valid", 0.12, 0.10, 88),
        z3_res=("Valid", 0.18, 0.14, 100),
        cvc5_res=("Valid", 0.20, 0.15, 110),
    )
    sh_heap_26 = _make_raw_goal(
        project="acsl-by-example",
        unit="Heap.acsl",
        goal_id="typed_lemma_HeapCompatible_Update",
        ae_prover=DEFAULT_AE26_PROVER,
        ae_res=("Valid", 0.82, 0.77, 175),
        z3_res=("Failed", 9.60, 0.0, 0),
        cvc5_res=("Unknown", 0.21, 0.0, 0),
    )
    sh_c_26 = _make_raw_goal(
        project="acsl-by-example",
        unit="sort_heap.c",
        goal_id="g_sh",
        ae_prover=DEFAULT_AE26_PROVER,
        ae_res=("Valid", 0.13, 0.11, 90),
        z3_res=("Valid", 0.19, 0.15, 105),
        cvc5_res=("Valid", 0.21, 0.16, 115),
    )
    _write_jsonl(ae26_dir / "units" / "minmea__minmea_parsers_core.jsonl", [m_core_1_26])
    _write_jsonl(ae26_dir / "units" / "acsl-by-example__make_heap.jsonl", [mh_heap_26, mh_c_26])
    _write_jsonl(ae26_dir / "units" / "acsl-by-example__sort_heap.jsonl", [sh_heap_26, sh_c_26])

    pairs, log = align_step0_and_ae26(
        manifest_projects=manifest_projects,
        unit_specs=[
            "minmea/minmea_parsers_core",
            "acsl-by-example/make_heap",
            "acsl-by-example/sort_heap",
        ],
        step0_dir=step0_dir,
        ae26_dir=ae26_dir,
    )

    assert len(pairs) == 5
    assert log["total_aligned_goals"] == 5
    assert log["projects"]["minmea"]["alignment_tier"] == "tier1_metadata_manifest_slice"
    assert log["projects"]["acsl-by-example"]["alignment_tier"] == "tier2_contiguous_sequence_match"

    # Verify the duplicate Heap.acsl goal in make_heap vs sort_heap matched its exact distinct Step 0 instance.
    heap_pairs = [p for p in pairs if p.goal_id == "typed_lemma_HeapCompatible_Update"]
    assert len(heap_pairs) == 2
    assert heap_pairs[0].manifest_unit_id == "make_heap"
    assert heap_pairs[0].ae24_record.results[DEFAULT_AE24_PROVER].wall_s == pytest.approx(1.47)
    assert heap_pairs[1].manifest_unit_id == "sort_heap"
    assert heap_pairs[1].ae24_record.results[DEFAULT_AE24_PROVER].wall_s == pytest.approx(1.42)


# ---------------------------------------------------------------------------
# 3. Drift Computation, Complementarity, Verdict Shift & LOPO Ranking
# ---------------------------------------------------------------------------


def _build_synthetic_6project_pairs() -> list[AlignedGoalPair]:
    """Construct a deterministic 6-project dataset exercising complementarity, shifts, and LOPO."""
    pairs: list[AlignedGoalPair] = []

    def _add(
        project: str,
        unit_id: str,
        src: str,
        gid: str,
        ae24: tuple[str, float, float, int],
        ae26: tuple[str, float, float, int],
        z3: tuple[str, float, float, int],
        cvc5: tuple[str, float, float, int],
        *,
        has_bitvec: int = 0,
        has_float: int = 0,
        has_nonlinear: int = 0,
    ) -> None:
        r24 = _to_record(
            _make_raw_goal(
                project=project,
                unit=src,
                goal_id=gid,
                ae_prover=DEFAULT_AE24_PROVER,
                ae_res=ae24,
                z3_res=z3,
                cvc5_res=cvc5,
                has_bitvec=has_bitvec,
                has_float=has_float,
                has_nonlinear=has_nonlinear,
            )
        )
        r26 = _to_record(
            _make_raw_goal(
                project=project,
                unit=src,
                goal_id=gid,
                ae_prover=DEFAULT_AE26_PROVER,
                ae_res=ae26,
                z3_res=z3,
                cvc5_res=cvc5,
                has_bitvec=has_bitvec,
                has_float=has_float,
                has_nonlinear=has_nonlinear,
            )
        )
        pairs.append(
            AlignedGoalPair(
                project=project,
                manifest_unit_id=unit_id,
                source_unit=src,
                goal_id=gid,
                ae24_record=r24,
                ae26_record=r26,
            )
        )

    # 1. acsl-by-example: AE-unique slow goals + fast shared + unprovable
    _add(
        "acsl-by-example",
        "make_heap",
        "Heap.acsl",
        "typed_lemma_HeapCompatible_Update",
        ae24=("Valid", 1.50, 1.40, 200),
        ae26=("Valid", 0.25, 0.20, 150),
        z3=("Timeout", 10.0, 0.0, 0),
        cvc5=("Unknown", 0.20, 0.0, 0),
    )
    _add(
        "acsl-by-example",
        "insertion_sort",
        "insertion_sort.c",
        "typed_insertion_sort_assert_reorder_4",
        ae24=("Valid", 0.90, 0.80, 180),
        ae26=("Valid", 0.55, 0.50, 140),
        z3=("Timeout", 10.0, 0.0, 0),
        cvc5=("Timeout", 10.0, 0.0, 0),
    )
    for i in range(4):
        _add(
            "acsl-by-example",
            "make_heap",
            "make_heap.c",
            f"g_abe_fast_{i}",
            ae24=("Valid", 0.12, 0.09, 50),
            ae26=("Valid", 0.10, 0.08, 45),
            z3=("Valid", 0.15, 0.12, 500),
            cvc5=("Valid", 0.16, 0.12, 400),
        )
    for i in range(3):
        _add(
            "acsl-by-example",
            "make_heap",
            "make_heap.c",
            f"g_abe_unprov_{i}",
            ae24=("Timeout", 10.0, 0.0, 0),
            ae26=("Unknown", 0.18, 0.0, 0),
            z3=("Timeout", 10.0, 0.0, 0),
            cvc5=("Unknown", 0.12, 0.0, 0),
        )

    # 2. minmea: AE 2.4.3 misses goals that Z3/CVC5 solve; AE 2.6.4 recovers half of them.
    for i in range(6):
        ae26_outcome = ("Valid", 0.20, 0.15, 90) if i < 3 else ("Timeout", 10.0, 0.0, 0)
        _add(
            "minmea",
            "minmea_parsers_core",
            "minmea.c",
            f"g_minmea_smt_{i}",
            ae24=("Timeout", 10.0, 0.0, 0),
            ae26=ae26_outcome,
            z3=("Valid", 0.18, 0.15, 400),
            cvc5=("Valid", 0.14, 0.11, 300),
            has_nonlinear=1,
        )
    for i in range(4):
        _add(
            "minmea",
            "minmea_parsers_core",
            "minmea.c",
            f"g_minmea_unprov_{i}",
            ae24=("Timeout", 10.0, 0.0, 0),
            ae26=("Timeout", 10.0, 0.0, 0),
            z3=("Timeout", 10.0, 0.0, 0),
            cvc5=("Unknown", 0.11, 0.0, 0),
        )

    # 3-6. Remaining 4 projects: mix of shared, bitvec/float, and unprovable goals.
    for proj, uid, src, bv, flt in (
        ("frama-c-wp-tests", "acsl_float_compare", "float_compare.i", 0, 1),
        ("libmnl", "nlmsg_core", "nlmsg.c", 1, 0),
        ("verker", "hex2bin", "hex2bin.c", 1, 0),
        ("x509-parser", "x509_common_sigs", "x509-common.c", 1, 0),
    ):
        for i in range(4):
            _add(
                proj,
                uid,
                src,
                f"g_{proj}_ok_{i}",
                ae24=("Valid", 0.14, 0.10, 60),
                ae26=("Valid", 0.11, 0.08, 55),
                z3=("Valid", 0.13, 0.10, 300),
                cvc5=("Valid", 0.15, 0.11, 250),
                has_bitvec=bv,
                has_float=flt,
            )
        for i in range(3):
            _add(
                proj,
                uid,
                src,
                f"g_{proj}_unprov_{i}",
                ae24=("Timeout", 10.0, 0.0, 0),
                ae26=("Unknown", 0.16, 0.0, 0) if i == 0 else ("Timeout", 10.0, 0.0, 0),
                z3=("Timeout", 10.0, 0.0, 0),
                cvc5=("Unknown", 0.12, 0.0, 0),
                has_bitvec=bv,
                has_float=flt,
            )

    return pairs


@pytest.mark.unit
def test_compute_drift_report_and_export_artifacts(tmp_path: Path) -> None:
    pairs = _build_synthetic_6project_pairs()
    summary, oss_ae26, oss4_ae26, rule3_ae26 = compute_drift_report(
        pairs,
        budgets=(2.0, 5.0, 10.0),
        primary_budget_s=10.0,
    )

    comp = summary["comparison"]
    assert comp["total_goals"] == len(pairs)
    assert len(comp["projects"]) == 6

    # Verify minmea gained 3 solves in AE 2.6.4 while still keeping complementarity <= 95%.
    minmea_row = next(r for r in comp["per_project_drift"] if r["project"] == "minmea")
    assert minmea_row["ae24_ae_solved"] == 0
    assert minmea_row["ae26_ae_solved"] == 3
    assert minmea_row["ae_solved_delta"] == 3
    assert comp["max_prover_share_le_95pct_ae26"] is True

    # Verify verdict shift and Unknown wall_s stats captured AE 2.6.4 Timeout -> Unknown & Timeout -> Valid.
    vshift = comp["alt_ergo_verdict_shift_primary"]
    assert vshift["delta_ae26_minus_ae24"]["Valid"] == 3
    assert vshift["delta_ae26_minus_ae24"]["Unknown"] == 7  # 3 in acsl-by-example + 4 across remaining 4 projects
    assert vshift["delta_ae26_minus_ae24"]["Timeout"] == -10
    assert vshift["ae26_unknown_wall_s"]["count"] == 7
    assert vshift["ae26_unknown_wall_s"]["median"] == pytest.approx(0.16)

    # Verify transition matrix and slow acsl-by-example tracking.
    trans10 = comp["alt_ergo_transitions_by_budget"]["10"]
    assert trans10["transition_matrix"]["Timeout"]["Valid"] == 3
    assert trans10["transition_matrix"]["Timeout"]["Unknown"] == 7
    assert trans10["net_valid_delta"] == 3
    assert len(trans10["acsl_slow_ae_unique_goals"]) == 2
    assert trans10["both_valid_speedup_ae24_over_ae26"]["median"] > 1.0

    # Verify LOPO across all 3 budgets + 3-step & 4-step OSS variants + Three-Way Gate.
    for b_key in ("2", "5", "10"):
        assert b_key in summary["ae24"]["gates_by_budget"]
        assert b_key in summary["ae26"]["gates_by_budget"]
        assert summary["ae26"]["gates_by_budget"][b_key]["decision"] in {d.value for d in GateDecision}
        assert summary["ae26"]["oss_variants_by_budget"][b_key]["oss_3step"]["step_count"] == 3
        assert summary["ae26"]["oss_variants_by_budget"][b_key]["oss_4step"]["step_count"] == 4
        assert b_key in comp["schedule_drift_by_budget"]

    # Verify OSS beats Stock Parallel on CPU under AE 2.6.4 and OSS-4step achieves full completeness.
    rc26 = comp["ranking_checks_ae26_primary"]
    assert rc26["oss_beats_parallel_cpu"] is True
    assert rc26["oss_cpu_delta_vs_parallel_pct"] < -20.0
    assert rc26["oss_4step_all_proved"] >= rc26["oss_3step_all_proved"]

    # Verify artifact export + round-trip Contract C policy validation + Markdown formatting.
    exported = export_drift_artifacts(
        summary=summary,
        oss_policy=oss_ae26,
        oss_4step_policy=oss4_ae26,
        rule3_policy=rule3_ae26,
        out_dir=tmp_path / "out",
    )
    for path in exported.values():
        assert path.is_file()
        raw_bytes = path.read_bytes()
        assert b"\r\n" not in raw_bytes

    assert load_policy(exported["oss_ae26_policy"]).to_dict() == oss_ae26.to_dict()
    assert load_policy(exported["oss_4step_ae26_policy"]).to_dict() == oss4_ae26.to_dict()
    assert load_policy(exported["rule3_ae26_policy"]).to_dict() == rule3_ae26.to_dict()

    md_text = format_drift_markdown(summary)
    assert "Alt-Ergo 2.4.3 -> 2.6.4" in md_text
    assert "Slow `acsl-by-example` `Alt-Ergo`-Unique Goals Check" in md_text
    assert "Strict LOPO Schedule & Gate Comparison" in md_text


# ---------------------------------------------------------------------------
# 4. Parallel Collection Mock & Dry-Run Checks
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_collect_ae26_subset_disjoint_cpu_validation_and_mock_run(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "a.c").write_text("int f(int x) { return x; }\n", encoding="utf-8", newline="\n")
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "projects": [
                    {
                        "project": "demo",
                        "category": "proved_suite",
                        "host_dir": str(src_dir),
                        "container_mount": "/corpus/demo",
                        "wp_flags": ["-wp", "-wp-rte", "-wp-split"],
                        "units": [
                            {"unit_id": "u1", "files": ["a.c"], "cppflags": [], "wp_fct": []},
                            {"unit_id": "u2", "files": ["a.c"], "cppflags": [], "wp_fct": []},
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
        newline="\n",
    )
    cmxs_path = tmp_path / "wp_sched_probe.cmxs"
    cmxs_path.write_bytes(b"fake-cmxs")

    with pytest.raises(ValueError, match="disjoint"):
        collect_ae26_subset(
            manifest_path=manifest_path,
            out_dir=tmp_path / "out_bad",
            unit_specs=["demo/u1"],
            cpuset_pool=("0", "0"),
            cmxs_path=cmxs_path,
            dry_run=True,
        )

    recorded_cmds: list[list[str]] = []

    def _fake_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(cmd))
        if "-wp-list-provers" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "[wp] Prover Alt-Ergo   2.6.4  [Alt-Ergo:2.6.4] (alt-ergo)\n"
                    "[wp] Prover CVC5       1.1.2  [CVC5:1.1.2] (cvc5)\n"
                    "[wp] Prover Z3         4.13.3 [Z3:4.13.3] (z3)\n"
                ),
                stderr="",
            )
        if "--version" in cmd and "alt-ergo" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="v2.6.4\n", stderr="")
        if "image" in cmd and "inspect" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout='sha256:abc|["framac-analysis@sha256:abc"]\n', stderr="")
        if cmd[0] == "git":
            return subprocess.CompletedProcess(cmd, 0, stdout="deadbeef\n", stderr="")

        # Unit collection container: find mounted /wp-sched-out host path and emit one valid Contract B record.
        out_host: Path | None = None
        unit_file: str | None = None
        for idx, tok in enumerate(cmd):
            if tok == "-v" and idx + 1 < len(cmd) and ":/wp-sched-out:rw" in cmd[idx + 1]:
                out_host = Path(cmd[idx + 1].split(":/wp-sched-out:rw", 1)[0])
            if tok.startswith("WP_SCHED_OUT=/wp-sched-out/"):
                unit_file = tok.split("/wp-sched-out/", 1)[1]
        assert out_host is not None and unit_file is not None
        unit_id = unit_file.removesuffix(".jsonl")
        rec = _make_raw_goal(
            project="demo",
            unit="a.c",
            goal_id=f"typed_{unit_id}_ensures",
            ae_prover=DEFAULT_AE26_PROVER,
            ae_res=("Valid", 0.09, 0.07, 40),
            z3_res=("Valid", 0.11, 0.08, 300),
            cvc5_res=("Unknown", 0.12, 0.0, 0),
        )
        _write_jsonl(out_host / unit_file, [rec])
        return subprocess.CompletedProcess(cmd, 0, stdout="[wp] Proved goals: 1 / 1\n", stderr="")

    out_dir = tmp_path / "out_ok"
    meta = collect_ae26_subset(
        manifest_path=manifest_path,
        out_dir=out_dir,
        unit_specs=["demo/u1", "demo/u2"],
        cpuset_pool=("0", "2"),
        cmxs_path=cmxs_path,
        runner=_fake_runner,
    )

    assert meta["total_goals"] == 2
    assert meta["alt_ergo_version"] == "v2.6.4"
    assert meta["projects"]["demo"]["units"] == {"u1": 1, "u2": 1}
    assert (out_dir / "demo.jsonl").is_file()
    assert (out_dir / "units" / "demo__u1.jsonl").is_file()
    assert (out_dir / "units" / "demo__u2.jsonl").is_file()

    # Check merged project JSONL preserves exact manifest order (u1 before u2) and Docker isolation flags.
    merged_lines = [json.loads(line) for line in (out_dir / "demo.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [r["goal_id"] for r in merged_lines] == ["typed_u1_ensures", "typed_u2_ensures"]
    unit_cmds = [c for c in recorded_cmds if "WP_SCHED_MODE=collect" in c]
    assert len(unit_cmds) == 2
    for ucmd in unit_cmds:
        assert "--network=none" in ucmd
        assert "WP_SCHED_PROCS=1" in ucmd
        assert "-wp-cache" in ucmd and "none" in ucmd
        assert "-wp-memlimit" in ucmd and "1000" in ucmd
        assert "--cpuset-cpus" in ucmd


# ---------------------------------------------------------------------------
# 5. Dockerfile.ae26-trial Structural Validation
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_dockerfile_ae26_trial_structure() -> None:
    assert _DOCKERFILE_PATH.is_file(), f"Missing {_DOCKERFILE_PATH}"
    raw = _DOCKERFILE_PATH.read_bytes()
    assert b"\r\n" not in raw, "Dockerfile.ae26-trial must use LF line endings"
    text = raw.decode("utf-8")

    assert "ARG BASE_IMAGE=framac-analysis:34.0-beta-stock" in text
    assert "FROM ${BASE_IMAGE}" in text
    assert "ARG ALT_ERGO_VERSION=2.6.4" in text
    assert "alt-ergo-free" in text
    assert "alt-ergo.${ALT_ERGO_VERSION}" in text
    assert "why3 config detect" in text
    assert "frama-c -wp-list-provers" in text
    assert "Alt-Ergo:${ALT_ERGO_VERSION}" in text
    assert "CVC5:1.1.2" in text
    assert "Z3:4.13.3" in text
