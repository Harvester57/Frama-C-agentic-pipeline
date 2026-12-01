"""Unit tests for prototypes/wp-scheduler/src/wp_scheduler/collect.py and corpus/manifest.json."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_PROTO_ROOT = Path(__file__).resolve().parents[1]
_COLLECT_FILE = _PROTO_ROOT / "src" / "wp_scheduler" / "collect.py"
_MANIFEST_PATH = _PROTO_ROOT / "corpus" / "manifest.json"


def _load_collect_module() -> Any:
    """Load prototypes/wp-scheduler/src/wp_scheduler/collect.py without colliding with scripts/wp_scheduler.py."""
    mod_name = "wp_scheduler_proto_collect"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, _COLLECT_FILE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


collect: Any = _load_collect_module()


def _sample_features(goal_kind_id: int = 7) -> dict[str, int | float]:
    return {
        "hyp_steps": 14,
        "ast_nodes": 182,
        "max_depth": 9,
        "branch_steps": 2,
        "let_eq_count": 11,
        "forall_count": 1,
        "exists_count": 0,
        "max_quant_depth": 1,
        "quant_in_goal": 0,
        "lin_arith_ops": 18,
        "nonlin_arith_ops": 0,
        "float_ops": 0,
        "bitvec_ops": 3,
        "mem_ops": 12,
        "array_ops": 6,
        "havoc_count": 1,
        "has_bitvec": 1,
        "has_float": 0,
        "has_nonlinear": 0,
        "goal_kind_id": goal_kind_id,
        "qed_time_ms": 2.1,
    }


def _sample_record(project: str = "demo", unit: str = "u1.c", goal_id: str = "typed_f_ensures") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "project": project,
        "unit": unit,
        "goal_id": goal_id,
        "goal_kind": "ensures",
        "qed_time_s": 0.0021,
        "feature_extract_ms": 0.18,
        "features": _sample_features(goal_kind_id=7),
        "results": {
            "Alt-Ergo:2.4.3": {"verdict": "Valid", "wall_s": 0.031, "prover_time_s": 0.019, "steps": 131},
            "Z3:4.13.3": {"verdict": "Valid", "wall_s": 0.025, "prover_time_s": 0.013, "steps": 42636},
            "CVC5:1.1.2": {"verdict": "Unknown", "wall_s": 0.472, "prover_time_s": 0.0, "steps": 0},
        },
    }


def _write_synthetic_manifest(tmp_path: Path, src_dir: Path) -> Path:
    manifest = {
        "schema_version": 1,
        "projects": [
            {
                "project": "alpha",
                "category": "proved_suite",
                "host_dir": str(src_dir),
                "container_mount": "/corpus/alpha",
                "wp_flags": ["-wp", "-wp-rte", "-wp-split"],
                "units": [
                    {"unit_id": "u1", "files": ["a.c"], "cppflags": ["-I/corpus/alpha"], "wp_fct": []},
                    {"unit_id": "u2", "files": ["b.c"], "cppflags": [], "wp_fct": ["foo", "bar"]},
                ],
            },
            {
                "project": "beta",
                "category": "real_c_slice",
                "host_dir": str(src_dir),
                "container_mount": "/corpus/beta",
                "wp_flags": ["-wp", "-wp-rte", "-wp-split", "-wp-prover", "alt-ergo", "-wp-cache", "update"],
                "units": [
                    {"unit_id": "u3", "files": ["c.c"], "cppflags": ["-DTEST=1"], "wp_fct": []},
                ],
            },
            {
                "project": "gamma",
                "category": "real_c_slice",
                "host_dir": str(src_dir),
                "container_mount": "/corpus/gamma",
                "wp_flags": ["-wp", "-wp-rte", "-wp-split"],
                "units": [
                    {"unit_id": "u4", "files": ["d.c"], "cppflags": [], "wp_fct": []},
                ],
            },
            {
                "project": "upstream-smoke",
                "category": "smoke_only",
                "host_dir": "docs/upstream/sources",
                "container_mount": "/corpus/smoke",
                "wp_flags": ["-wp", "-wp-rte", "-wp-split"],
                "units": [
                    {"unit_id": "bsearch", "files": ["bsearch.c"], "cppflags": [], "wp_fct": []},
                ],
            },
        ],
    }
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest_file


def test_pinned_contract_constants() -> None:
    assert len(collect.FEATURE_KEYS) == 21
    assert collect.GOAL_KIND_IDS == {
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
    assert collect.VALID_VERDICTS == {"Valid", "Invalid", "Unknown", "Timeout", "Stepout", "Failed", "NoResult"}


def test_real_corpus_manifest_meets_contract_d_and_project_floor() -> None:
    projects = collect.load_manifest(_MANIFEST_PATH)
    smoke = [p for p in projects if p.category == "smoke_only"]
    non_smoke = [p for p in projects if p.category != "smoke_only"]
    proved = [p for p in non_smoke if p.category == "proved_suite"]
    real_c = [p for p in non_smoke if p.category == "real_c_slice"]

    assert len(non_smoke) >= 6, f"Expected >= 6 non-smoke projects, got {len(non_smoke)}"
    assert len(proved) >= 2, f"Expected >= 2 proved_suite projects, got {len(proved)}"
    assert len(real_c) >= 3, f"Expected >= 3 real_c_slice projects, got {len(real_c)}"

    assert len(smoke) == 1
    assert smoke[0].host_dir.replace("\\", "/").endswith("docs/upstream/sources")
    smoke_files = {f for u in smoke[0].units for f in u.files}
    assert {"bsearch.c", "euclid.c", "find.i"}.issubset(smoke_files)

    for p in non_smoke:
        assert "docs/upstream/sources" not in p.host_dir.replace("\\", "/")
        assert len(p.units) >= 1
        assert p.expected_non_qed_vcs is not None and p.expected_non_qed_vcs > 0

    total_expected_non_qed = sum(p.expected_non_qed_vcs or 0 for p in non_smoke)
    assert total_expected_non_qed >= 1500


def test_manifest_validation_rejects_bad_entries(tmp_path: Path) -> None:
    bad_cat = tmp_path / "bad_cat.json"
    bad_cat.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "projects": [
                    {
                        "project": "p1",
                        "category": "invalid_cat",
                        "host_dir": str(tmp_path),
                        "container_mount": "/c/p1",
                        "wp_flags": ["-wp"],
                        "units": [{"unit_id": "u1", "files": ["a.c"], "cppflags": [], "wp_fct": []}],
                    }
                ],
            }
        ),
        encoding="utf-8",
        newline="\n",
    )
    with pytest.raises(ValueError, match="category"):
        collect.load_manifest(bad_cat)

    dup_proj = tmp_path / "dup.json"
    entry = {
        "project": "dup",
        "category": "proved_suite",
        "host_dir": str(tmp_path),
        "container_mount": "/c/dup",
        "wp_flags": ["-wp"],
        "units": [{"unit_id": "u1", "files": ["a.c"], "cppflags": [], "wp_fct": []}],
    }
    dup_proj.write_text(json.dumps({"schema_version": 1, "projects": [entry, entry]}), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="duplicate project"):
        collect.load_manifest(dup_proj)


def test_parse_shard_and_deterministic_partition(tmp_path: Path) -> None:
    manifest_file = _write_synthetic_manifest(tmp_path, tmp_path)
    projects = collect.load_manifest(manifest_file)

    default_sel = collect.select_projects(projects)
    assert [p.project for p in default_sel] == ["alpha", "beta", "gamma"]

    explicit_smoke = collect.select_projects(projects, requested_projects=["upstream-smoke"])
    assert [p.project for p in explicit_smoke] == ["upstream-smoke"]

    all_with_smoke = collect.select_projects(projects, include_smoke=True)
    assert len(all_with_smoke) == 4

    with pytest.raises(ValueError, match="Unknown project"):
        collect.select_projects(projects, requested_projects=["does-not-exist"])

    shard1 = collect.select_projects(projects, shard=collect.parse_shard("1/2"))
    shard2 = collect.select_projects(projects, shard=collect.parse_shard("2/2"))
    s1_names = [p.project for p in shard1]
    s2_names = [p.project for p in shard2]
    assert s1_names == ["alpha", "gamma"]
    assert s2_names == ["beta"]
    assert set(s1_names).isdisjoint(s2_names)
    assert set(s1_names) | set(s2_names) == {"alpha", "beta", "gamma"}

    for bad_spec in ("0/3", "4/3", "1/0", "abc", "1/2/3"):
        with pytest.raises(ValueError):
            collect.parse_shard(bad_spec)


def test_contract_b_validation_and_anti_leakage() -> None:
    rec = _sample_record()
    validated = collect.validate_contract_b_record(
        rec,
        expected_project="demo",
        expected_provers=["Alt-Ergo:2.4.3", "Z3:4.13.3", "CVC5:1.1.2"],
    )
    assert validated["goal_id"] == "typed_f_ensures"

    # Leakage key in features must be rejected.
    leaked = _sample_record()
    leaked["features"]["file_path"] = "/src/foo.c"
    with pytest.raises(collect.CollectionError, match="key mismatch"):
        collect.validate_contract_b_record(leaked)

    # Boolean feature value must be rejected.
    bool_feat = _sample_record()
    bool_feat["features"]["has_bitvec"] = True
    with pytest.raises(collect.CollectionError, match="numeric"):
        collect.validate_contract_b_record(bool_feat)

    # Mismatched goal_kind_id must be rejected.
    bad_kind = _sample_record()
    bad_kind["features"]["goal_kind_id"] = 1
    with pytest.raises(collect.CollectionError, match="goal_kind_id"):
        collect.validate_contract_b_record(bad_kind)

    # Invalid verdict must be rejected.
    bad_verdict = _sample_record()
    bad_verdict["results"]["Z3:4.13.3"]["verdict"] = "Maybe"
    with pytest.raises(collect.CollectionError, match="invalid verdict"):
        collect.validate_contract_b_record(bad_verdict)


def test_build_unit_docker_command_enforces_contract_a(tmp_path: Path) -> None:
    manifest_file = _write_synthetic_manifest(tmp_path, tmp_path)
    projects = {p.project: p for p in collect.load_manifest(manifest_file)}
    beta = projects["beta"]
    cmxs = tmp_path / "probe" / "wp_sched_probe.cmxs"
    out_dir = tmp_path / "out"

    cmd = collect.build_unit_docker_command(
        project=beta,
        unit=beta.units[0],
        host_dir=tmp_path,
        cmxs_path=cmxs,
        unit_out_dir=out_dir,
        cpuset_cpus="2",
        timeout_s=10.0,
        provers="Alt-Ergo:2.4.3,Z3:4.13.3,CVC5:1.1.2",
        memlimit=1000,
    )

    assert "--network=none" in cmd
    assert "--cpuset-cpus" in cmd and cmd[cmd.index("--cpuset-cpus") + 1] == "2"
    assert "--entrypoint" in cmd and cmd[cmd.index("--entrypoint") + 1] == "frama-c"
    assert "WP_SCHED_MODE=collect" in cmd
    assert "WP_SCHED_PROCS=1" in cmd
    assert "WP_SCHED_PROJECT=beta" in cmd
    assert "WP_SCHED_OUT=/wp-sched-out/u3.jsonl" in cmd
    assert "-cpp-extra-args=-DTEST=1" in cmd
    # Conflicting -wp-prover alt-ergo and -wp-cache update from project wp_flags must be stripped and replaced.
    assert "alt-ergo" not in cmd
    assert "update" not in cmd
    assert cmd[cmd.index("-wp-cache") + 1] == "none"
    assert cmd[cmd.index("-wp-prover") + 1] == "none"
    assert cmd[cmd.index("-wp-memlimit") + 1] == "1000"
    assert cmd[-1] == "/corpus/beta/c.c"
    # Verify Windows slashes are normalized in -v mounts.
    mounts = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "-v"]
    assert all("\\" not in m for m in mounts)

    # Verify -wp-fct is forwarded for units that specify it.
    alpha = projects["alpha"]
    cmd_alpha_u2 = collect.build_unit_docker_command(
        project=alpha,
        unit=alpha.units[1],
        host_dir=tmp_path,
        cmxs_path=cmxs,
        unit_out_dir=out_dir,
    )
    assert "--cpuset-cpus" not in cmd_alpha_u2
    assert cmd_alpha_u2[cmd_alpha_u2.index("-wp-fct") + 1] == "foo,bar"


def test_collect_corpus_sharded_atomic_outputs_and_metadata_merge(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    cmxs = tmp_path / "wp_sched_probe.cmxs"
    cmxs.write_bytes(b"fake-cmxs")
    manifest_file = _write_synthetic_manifest(tmp_path, src_dir)
    out_dir = tmp_path / "step0_out"

    def fake_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout='sha256:deadbeef|["framac-analysis@sha256:abc"]\n', stderr=""
            )
        if "-wp-list-provers" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="[wp] Prover Alt-Ergo 2.4.3 [Alt-Ergo:2.4.3]\n[wp] Prover Z3 4.13.3 [Z3:4.13.3]\n",
                stderr="",
            )
        if cmd[0] == "git":
            return subprocess.CompletedProcess(cmd, 0, stdout="0123456789abcdef\n", stderr="")

        # Unit collection command: locate mounted /wp-sched-out host dir and write Contract B JSONL.
        proj_slug = next(tok.split("=", 1)[1] for tok in cmd if tok.startswith("WP_SCHED_PROJECT="))
        out_env = next(tok.split("=", 1)[1] for tok in cmd if tok.startswith("WP_SCHED_OUT="))
        out_name = Path(out_env).name
        host_out_dir = ""
        for idx, tok in enumerate(cmd):
            if tok == "-v" and cmd[idx + 1].endswith(":/wp-sched-out:rw"):
                host_out_dir = cmd[idx + 1][: -len(":/wp-sched-out:rw")]
                break
        assert host_out_dir
        rec = _sample_record(project=proj_slug, unit=out_name.replace(".jsonl", ".c"), goal_id=f"typed_{out_name}_g1")
        (Path(host_out_dir) / out_name).write_text(json.dumps(rec) + "\n", encoding="utf-8", newline="\n")
        return subprocess.CompletedProcess(cmd, 0, stdout="[wp] Running WP plugin...\n", stderr="")

    s1 = collect.collect_corpus(
        manifest_path=manifest_file,
        cmxs_path=cmxs,
        out_dir=out_dir,
        shard=collect.parse_shard("1/2"),
        cpuset_cpus="0",
        repo_root=tmp_path,
        runner=fake_runner,
    )
    s2 = collect.collect_corpus(
        manifest_path=manifest_file,
        cmxs_path=cmxs,
        out_dir=out_dir,
        shard=collect.parse_shard("2/2"),
        cpuset_cpus="2",
        repo_root=tmp_path,
        runner=fake_runner,
    )

    assert s1.projects_run == ("alpha", "gamma")
    assert s1.total_goals == 3  # alpha has 2 units + gamma has 1 unit
    assert s2.projects_run == ("beta",)
    assert s2.total_goals == 1

    # Verify LF-only atomic JSONL files exist and parse cleanly.
    alpha_bytes = (out_dir / "alpha.jsonl").read_bytes()
    assert b"\r\n" not in alpha_bytes
    alpha_lines = [json.loads(line) for line in alpha_bytes.decode("utf-8").splitlines()]
    assert len(alpha_lines) == 2
    assert all(r["project"] == "alpha" for r in alpha_lines)

    # Verify merged metadata.json contains both shards and all 3 projects.
    meta = json.loads((out_dir / "metadata.json").read_text(encoding="utf-8"))
    assert set(meta["shards"].keys()) == {"1/2", "2/2"}
    assert set(meta["projects"].keys()) == {"alpha", "beta", "gamma"}
    assert meta["git_sha"] == "0123456789abcdef"
    assert meta["image_id"] == "sha256:deadbeef"
    assert len(meta["frama_c_provers"]) == 2


def test_collect_corpus_aborts_on_parse_failure(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    cmxs = tmp_path / "wp_sched_probe.cmxs"
    cmxs.write_bytes(b"fake-cmxs")
    manifest_file = _write_synthetic_manifest(tmp_path, src_dir)

    def failing_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["docker", "image", "inspect"] or "-wp-list-provers" in cmd or cmd[0] == "git":
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="[kernel] Frama-C aborted: invalid user input.\n",
            stderr="",
        )

    with pytest.raises(collect.CollectionError, match="Frama-C WP failed"):
        collect.collect_corpus(
            manifest_path=manifest_file,
            cmxs_path=cmxs,
            out_dir=tmp_path / "out",
            requested_projects=["beta"],
            repo_root=tmp_path,
            runner=failing_runner,
        )


def test_collect_corpus_dry_run_makes_zero_docker_calls(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    manifest_file = _write_synthetic_manifest(tmp_path, src_dir)
    calls: list[list[str]] = []

    def spy_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    summary = collect.collect_corpus(
        manifest_path=manifest_file,
        cmxs_path=tmp_path / "nonexistent.cmxs",
        out_dir=tmp_path / "dry_out",
        dry_run=True,
        repo_root=tmp_path,
        runner=spy_runner,
    )
    assert calls == []
    assert summary.projects_run == ("alpha", "beta", "gamma")
    assert len(summary.unit_results) == 4
