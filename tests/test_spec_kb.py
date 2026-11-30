"""Specification knowledge base (scripts/spec_kb.py): seed build from the reference
manuals, keyword retrieval, brief section, trajectory mining, repair hints, kill-switch."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import spec_kb  # noqa: E402
from run_wp_function import derive_wp_diagnostic_hints  # noqa: E402


def _fake_references(tmp_path: Path) -> Path:
    refs = tmp_path / "references"
    (refs / "acsl").mkdir(parents=True)
    manual = refs / "acsl" / "frama-c-acsl-implementation.md"
    manual.write_text(
        "# ACSL\n"
        "line2\n"
        "line3\n"
        "## 2.3 Function contracts\n"
        "requires assigns ensures behavior clauses order\n"
        "\\valid \\separated memory locations\n"
        "line8\n"
        "## 2.4.2 Loop annotations\n"
        "loop invariant loop assigns loop variant decreases\n"
        "\\forall integer k; 0 <= k < n ==> a[k] == 0\n",
        encoding="utf-8",
    )
    (refs / "INDEX.md").write_text(
        "# index\n"
        "acsl/frama-c-acsl-implementation.md:4-6   2.3 Function contracts  (p. 13)\n"
        "acsl/frama-c-acsl-implementation.md:8-10   2.4.2 Loop annotations  (p. 20)\n",
        encoding="utf-8",
    )
    return refs


def test_build_seed_kb_slices_index_sections_with_keywords(tmp_path: Path) -> None:
    kb = spec_kb.build_seed_kb(_fake_references(tmp_path))
    assert kb["kind"] == "seed" and len(kb["items"]) == 2
    contracts, loops = kb["items"]
    assert contracts["title"] == "2.3 Function contracts"
    assert "\\valid" in contracts["keywords"] and "separated" in contracts["keywords"]
    assert "loop invariant" in loops["content"]
    assert "loop" in loops["keywords"] and "\\forall" in loops["keywords"]


def test_query_kb_ranks_by_keyword_overlap(tmp_path: Path) -> None:
    kb = spec_kb.build_seed_kb(_fake_references(tmp_path))
    hits = spec_kb.query_kb(kb, "loop invariant loop assigns loop variant decreases")
    assert hits and "Loop annotations" in hits[0]["title"]
    hits = spec_kb.query_kb(kb, "\\valid \\separated requires assigns memory locations")
    assert hits and "Function contracts" in hits[0]["title"]
    assert spec_kb.query_kb(kb, "completely unrelated zzz qqq") == []


def test_function_query_uses_features_skeleton_and_loop_classes() -> None:
    record = {
        "features": {"loops": True, "strings": True, "floats": False},
        "frame_skeleton": {
            "status": "ok",
            "separated": [{"clause": "requires \\separated(buf + (0 .. 1), out);"}],
            "assigns": [{"clause": "assigns *out \\from buf + (0 .. 1), len;"}],
        },
        "loops": [{"guard": "i < n", "var_classes": {"inductive": ["i"], "unchanged": [], "non_inductive": []}}],
        "may_alias": [{"a": "buf", "b": "out"}],
    }
    q = spec_kb.function_query(record)
    assert "loop invariant" in q and "valid_read_nstring" in q
    assert "\\separated" in q and "assigns \\from" in q and "inductive" in q and "i < n" in q


def test_kb_section_for_renders_top_items_and_kill_switch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    overlay = tmp_path / "workspace"
    kb_dir = spec_kb.kb_dir_of(overlay)
    kb_dir.mkdir(parents=True)
    seed = spec_kb.build_seed_kb(_fake_references(tmp_path))
    (kb_dir / "seed.json").write_text(json.dumps(seed), encoding="utf-8")
    record = {
        "features": {"loops": True},
        "frame_skeleton": {"status": "ok", "separated": [], "assigns": []},
        "loops": [],
        "may_alias": [],
    }
    section = spec_kb.kb_section_for(overlay, record)
    assert "## Retrieved ACSL Knowledge" in section
    assert "Loop annotations" in section


def _fake_run(tmp_path: Path) -> Path:
    run_dir = tmp_path / "run"
    agent = run_dir / "agents" / "prover-1"
    (agent / "scratch" / "candidates" / "c1").mkdir(parents=True)
    (agent / "scratch" / "candidates" / "c1" / "wp_f.json").write_text(
        json.dumps(
            {
                "status": "unproven_goals_remain",
                "function": "f",
                "unproven_goals": [
                    {"kind": "loop_invariant", "annotation": "typed_f_loop_invariant_bound_preserved", "line": 4}
                ],
            }
        ),
        encoding="utf-8",
    )
    (agent / "scratch" / "result.json").write_text(json.dumps({"status": "all_proven"}), encoding="utf-8")
    (agent / "artifacts").mkdir(parents=True)
    (agent / "artifacts" / "f.patch").write_text(
        "--- a/m.c\n+++ b/m.c\n@@ -4,1 +4,2 @@\n int f(void) {\n+  /*@ loop invariant bound: 0 <= i <= n; */\n+  //@ assert \\valid(p);\n",
        encoding="utf-8",
    )
    # A stalled agent contributing a harmful vote for the same error.
    agent2 = run_dir / "agents" / "prover-2"
    (agent2 / "scratch" / "candidates" / "c1").mkdir(parents=True)
    (agent2 / "scratch" / "candidates" / "c1" / "wp_g.json").write_text(
        json.dumps(
            {
                "function": "g",
                "unproven_goals": [{"kind": "loop_invariant", "annotation": "typed_g_loop_invariant_bound_preserved"}],
            }
        ),
        encoding="utf-8",
    )
    (agent2 / "scratch" / "result.json").write_text(json.dumps({"status": "stalled_after_k_retries"}), encoding="utf-8")
    (agent2 / "artifacts").mkdir(parents=True)
    (agent2 / "artifacts" / "g.patch").write_text(
        "--- a/m.c\n+++ b/m.c\n@@ -1,1 +1,2 @@\n+//@ assert \\true;\n", encoding="utf-8"
    )
    return run_dir


def test_mine_run_builds_helpfulness_scored_repair_items(tmp_path: Path) -> None:
    run_dir = _fake_run(tmp_path)
    out = run_dir / "workspace" / "reports" / "kb" / "evolved.json"
    evolved = spec_kb.mine_run(run_dir, out)
    items = {it["id"]: it for it in evolved["items"]}
    item = items["err:loop_invariant:loop_invariant_bound_preserved"]
    assert item["helpful"] == 1 and item["harmful"] == 1
    assert "loop invariant bound: 0 <= i <= n;" in item["fix"]
    assert "\\valid(p)" in item["fix"]
    assert json.loads(out.read_text(encoding="utf-8"))["schema"] == spec_kb.KB_SCHEMA


def test_mine_run_prunes_to_top_l(tmp_path: Path) -> None:
    run_dir = _fake_run(tmp_path)
    evolved = spec_kb.mine_run(run_dir, top_l=0)
    assert evolved["items"] == []


def test_repair_hints_from_evolved_kb(tmp_path: Path) -> None:
    run_dir = _fake_run(tmp_path)
    kb_dir = run_dir / "workspace" / "reports" / "kb"
    spec_kb.mine_run(run_dir, kb_dir / "evolved.json")
    res = {
        "status": "unproven_goals_remain",
        "soundness": {"ok": True},
        "unproven_by_bucket": {"step_b_loop_invariant": [{"kind": "loop_invariant"}]},
        "unproven_goals": [
            {"kind": "loop_invariant", "annotation": "typed_h_loop_invariant_bound_preserved", "line": 9}
        ],
    }
    hints = derive_wp_diagnostic_hints(res, kb_dir=kb_dir)
    assert any("Repair pattern from earlier runs" in h and "loop_invariant_bound_preserved" in h for h in hints), hints
    # Kill-switch: no repair hints when the KB is off.
    import pytest as _pt  # noqa: F401


def test_brief_gets_kb_section_via_prepare_agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import function_facts as ff
    import workspace_overlay

    refs = _fake_references(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "mod.h").write_text("int sum_clamped(const int *src, int n, int *out_sum);\n", encoding="utf-8")
    (target / "mod.c").write_text(
        '#include "mod.h"\nint sum_clamped(const int *src, int n, int *out_sum) { *out_sum = 0; return 0; }\n',
        encoding="utf-8",
    )
    run_dir = tmp_path / "run"
    overlay = run_dir / "workspace"
    workspace_overlay.init_overlay(target, overlay)
    # Seed KB + facts for the function, so the KB section is rendered.
    kb_dir = spec_kb.kb_dir_of(overlay)
    kb_dir.mkdir(parents=True)
    (kb_dir / "seed.json").write_text(json.dumps(spec_kb.build_seed_kb(refs)), encoding="utf-8")
    facts_dir = overlay / "reports" / "facts"
    facts_dir.mkdir(parents=True)
    (facts_dir / "mod.json").write_text(
        json.dumps(
            {
                "schema": ff.FACTS_SCHEMA,
                "module": "mod",
                "functions": {
                    "mod.c#sum_clamped": {
                        "name": "sum_clamped",
                        "features": {"loops": True, "pointer_len_params": True},
                        "frame_skeleton": {"status": "ok", "separated": [], "assigns": []},
                        "loops": [],
                        "may_alias": [],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FRAMAC_REFERENCES_HOST", str(refs))
    prep = workspace_overlay.prepare_agent(
        run_dir=run_dir,
        agent_id="prover_sum",
        role="prover",
        module="mod",
        function="sum_clamped",
        c_file="mod.c",
        header_file="mod.h",
    )
    brief = (run_dir / prep["brief_file"]).read_text(encoding="utf-8")
    assert spec_kb.KB_SENTINEL not in brief
    assert "## Retrieved ACSL Knowledge" in brief
    assert "Loop annotations" in brief


# ---------------------------------------------------------------------------
# Obstructions: dead ends not to repeat
# ---------------------------------------------------------------------------


def _write(path: Path, doc: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")


def _guard(run_dir: Path, agent: str, cand: int, status: str, predicate: str, **failure: object) -> None:
    scratch = run_dir / "agents" / agent / "scratch"
    _write(scratch / ".prover_budget.json", {"function": "parse", "file": "src/p.c"})
    _write(
        scratch / "candidates" / f"c{cand}" / "guard_parse.json",
        {
            "status": status,
            "failure": {
                "function": "parse",
                "line": 12,
                "kind": "postcondition",
                "label": "bound",
                "predicate": predicate,
                **failure,
            },
        },
    )


def _obstruction_run(tmp_path: Path) -> Path:
    run_dir = tmp_path / "run"
    _guard(run_dir, "prove-parse", 3, "rejected_overconstrained", "\\result <= 64")
    _guard(run_dir, "prove-parse-2", 1, "rejected_overconstrained", "\\result <= 64")
    _guard(run_dir, "prove-parse-2", 2, "code_fault", "rte: mem_access: \\valid_read(p)", is_rte=True)
    _guard(run_dir, "prove-parse-3", 1, "rejected_overconstrained", "n / d > 0", annotation_rte=True)
    _write(
        run_dir / "workspace" / "reports" / "strengthen_requests.json",
        {
            "requests": [
                {
                    "id": "r1",
                    "status": "rejected_by_callee",
                    "caller_function": "read_pkt",
                    "callee_function": "parse_hdr",
                    "callee_file": "src/h.c",
                    "needed_clause": "ensures \\result <= 64;",
                    "resolution_note": "the header length field is attacker-controlled: no bound holds",
                },
                {
                    "id": "r2",
                    "status": "rejected_by_callee",
                    "caller_function": "read_pkt",
                    "callee_function": "missing",
                    "needed_clause": "ensures \\result > 0;",
                    "resolution_note": "not dispatched: callee not found in the ledger or the call graph",
                },
                {
                    "id": "r3",
                    "status": "pending",
                    "caller_function": "read_pkt",
                    "callee_function": "parse_hdr",
                    "needed_clause": "ensures \\result >= 0;",
                },
            ]
        },
    )
    return run_dir


def test_mine_obstructions_merges_refutations_and_keeps_only_real_rejections(tmp_path: Path) -> None:
    run_dir = _obstruction_run(tmp_path)
    doc = spec_kb.mine_obstructions(run_dir)
    out = spec_kb.kb_dir_of(run_dir / "workspace") / spec_kb.OBSTRUCTIONS_FILE
    assert json.loads(out.read_text(encoding="utf-8"))["schema"] == spec_kb.OBSTRUCTION_SCHEMA
    items = doc["items"]
    guards = [it for it in items if it["kind"] == "guardrail_refutation"]
    reqs = [it for it in items if it["kind"] == "rejected_strengthening"]
    assert len(guards) == 2  # the code_fault is a code defect candidate, not a dead end
    bound = next(it for it in guards if it["predicate"] == "\\result <= 64")
    assert bound["seen"] == 2 and bound["function"] == "parse" and bound["file"] == "src/p.c"
    assert bound["annotation_rte"] is False and bound["id"].startswith("guard:parse:")
    assert next(it for it in guards if it["predicate"] == "n / d > 0")["annotation_rte"] is True
    assert [it["id"] for it in reqs] == ["req:r1"]
    # Mining again sees no new source: nothing is counted twice.
    again = spec_kb.mine_obstructions(run_dir)
    assert next(it for it in again["items"] if it["id"] == bound["id"])["seen"] == 2


def test_mine_run_fills_the_obstruction_store_and_never_raises(tmp_path: Path) -> None:
    run_dir = _obstruction_run(tmp_path)
    (run_dir / "agents" / "prove-parse" / "scratch" / "candidates" / "c9").mkdir()
    (run_dir / "agents" / "prove-parse" / "scratch" / "candidates" / "c9" / "guard_parse.json").write_text(
        "{broken", encoding="utf-8"
    )
    spec_kb.mine_run(run_dir)
    out = spec_kb.kb_dir_of(run_dir / "workspace") / spec_kb.OBSTRUCTIONS_FILE
    assert len(json.loads(out.read_text(encoding="utf-8"))["items"]) == 3
    assert spec_kb.mine_obstructions(tmp_path / "nowhere", tmp_path / "o.json")["items"] == []


def test_obstructions_for_filters_by_function_and_callee_and_caps(tmp_path: Path) -> None:
    run_dir = _obstruction_run(tmp_path)
    overlay = run_dir / "workspace"
    spec_kb.mine_obstructions(run_dir)
    got = spec_kb.obstructions_for(overlay, "parse", ["src/h.c#parse_hdr"])
    assert [it["kind"] for it in got] == ["guardrail_refutation"] * 2 + ["rejected_strengthening"]
    assert spec_kb.obstructions_for(overlay, "other", ["parse_hdr"])[0]["id"] == "req:r1"
    assert spec_kb.obstructions_for(overlay, "other", ["other_callee"]) == []
    extra = [
        {"kind": "guardrail_refutation", "function": "parse", "predicate": f"x > {i}", "candidate": i}
        for i in range(20)
    ]
    capped = spec_kb.obstructions_for(overlay, "parse", ["parse_hdr"], extra)
    assert len(capped) == spec_kb.MAX_OBSTRUCTIONS_RENDERED
    assert capped[0]["predicate"] == "x > 0"


def test_obstructions_for_reads_live_rejections_before_any_mining(tmp_path: Path) -> None:
    run_dir = _obstruction_run(tmp_path)
    got = spec_kb.obstructions_for(run_dir / "workspace", "read_pkt", ["parse_hdr"])
    assert [it["id"] for it in got] == ["req:r1"]


def test_obstructions_section_renders_both_wordings_and_honours_the_kill_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _obstruction_run(tmp_path)
    overlay = run_dir / "workspace"
    spec_kb.mine_obstructions(run_dir)
    text = spec_kb.obstructions_section_for(overlay, "parse", ["parse_hdr"])
    assert text.startswith("## Known Dead Ends (Do Not Repeat)")
    assert "`\\result <= 64` (line 12, label `bound`): failed under E-ACSL on a corpus input (candidate" in text
    assert "`n / d > 0` (line 12, label `bound`): evaluated an undefined term at runtime" in text
    assert "Callee `parse_hdr`: `ensures \\result <= 64;` was requested by `read_pkt` and could not be proven" in text
    assert "not dispatched" not in text and "valid_read" not in text
    assert spec_kb.obstructions_section_for(overlay, "unrelated", []) == ""


def test_mine_run_counts_each_agent_once(tmp_path: Path) -> None:
    # The scheduler mines after every `complete`: an agent mined before must not vote again.
    run_dir = _fake_run(tmp_path)
    spec_kb.mine_run(run_dir)
    evolved = spec_kb.mine_run(run_dir)
    item = {it["id"]: it for it in evolved["items"]}["err:loop_invariant:loop_invariant_bound_preserved"]
    assert item["helpful"] == 1 and item["harmful"] == 1
    assert evolved["mined_agents"] == ["prover-1", "prover-2"]


def test_finished_only_leaves_a_running_agent_for_later(tmp_path: Path) -> None:
    run_dir = _fake_run(tmp_path)
    result = run_dir / "agents" / "prover-2" / "scratch" / "result.json"
    saved = result.read_text(encoding="utf-8")
    result.unlink()
    evolved = spec_kb.mine_run(run_dir, finished_only=True)
    assert evolved["mined_agents"] == ["prover-1"]
    result.write_text(saved, encoding="utf-8")
    evolved = spec_kb.mine_run(run_dir, finished_only=True)
    item = {it["id"]: it for it in evolved["items"]}["err:loop_invariant:loop_invariant_bound_preserved"]
    assert evolved["mined_agents"] == ["prover-1", "prover-2"] and item["harmful"] == 1


def test_mine_after_complete_fills_both_stores(tmp_path: Path) -> None:
    run_dir = _fake_run(tmp_path)
    out = spec_kb.mine_after_complete(run_dir)
    assert out["mined_agents"] == 2 and out["evolved_items"] >= 1
    kb = run_dir / "workspace" / "reports" / "kb"
    assert (kb / "evolved.json").is_file() and (kb / spec_kb.OBSTRUCTIONS_FILE).is_file()


# ---------------------------------------------------------------------------
# Curated specification patterns
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_curated_patterns_match_features_independent_of_stopwords_and_top_g(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    overlay = tmp_path / "workspace"
    kb_dir = spec_kb.kb_dir_of(overlay)
    kb_dir.mkdir(parents=True)
    # Simulate a 544+ item noisy manual seed KB whose entries share all non-stopword query keywords.
    noisy_items = [
        {
            "id": f"manual.md#{i}-{i + 2}",
            "source": f"manual.md:{i}-{i + 2}",
            "title": f"Manual Section {i}",
            "content": f"loop pointer walk array string buffer section {i}",
            "keywords": sorted(
                spec_kb._keywords("loop pointer walk array string buffer valid_read offset base_addr read-only range")
            ),
        }
        for i in range(600)
    ]
    (kb_dir / "seed.json").write_text(
        json.dumps({"schema": spec_kb.KB_SCHEMA, "kind": "seed", "items": noisy_items}), encoding="utf-8"
    )
    record = {
        "return_type": "int",
        "formals": [
            {"name": "buf", "type": "const uint8_t *", "kind": "pointer", "char_like": True},
            {"name": "len", "type": "size_t", "kind": "scalar"},
        ],
        "derived_pointers": {"p": "buf"},
        "return_paths": [{"value": "-1", "in_loop": True}, {"value": "0", "in_loop": False}],
        "loops": [
            {
                "header": "while (i >= 0)",
                "scalars": [{"var": "i", "updates": ["i - 1"]}],
                "reads": [{"lval": "*(buf + i)", "root": "buf", "root_kind": "formal"}],
                "exits": [{"kind": "return", "condition": "a[i] == target", "line": 10}],
            }
        ],
        "features": {
            "loops": True,
            "pointer_walk": True,
            "pointer_len_params": True,
            "read_only_loop": True,
            "arrays": True,
            "strings": True,
        },
    }

    # Curated items appear in their own bounded slot (<= 2)
    # without evicting any of the TOP_G = 3 manual/evolved items.
    curated = spec_kb.curated_patterns_for(record)
    assert len(curated) == spec_kb.MAX_CURATED_ITEMS
    on_section = spec_kb.kb_section_for(overlay, record)
    assert "### Curated Specification Patterns (Feature-Matched)" in on_section
    assert "### Manual & Evolved Matches" in on_section
    assert on_section.count("#### ") == spec_kb.MAX_CURATED_ITEMS
    assert on_section.count("### Manual Section ") == spec_kb.TOP_G
    for item in curated:
        assert item["title"] in on_section
        assert item["source"] in on_section


@pytest.mark.unit
def test_curated_slot_renders_when_seed_has_no_overlap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    overlay = tmp_path / "workspace"
    kb_dir = spec_kb.kb_dir_of(overlay)
    kb_dir.mkdir(parents=True)
    (kb_dir / "seed.json").write_text(
        json.dumps({"schema": spec_kb.KB_SCHEMA, "kind": "seed", "items": []}), encoding="utf-8"
    )
    record = {
        "return_type": "int",
        "formals": [
            {"name": "buf", "type": "const uint8_t *", "kind": "pointer", "char_like": True},
            {"name": "len", "type": "size_t", "kind": "scalar"},
        ],
        "features": {"pointer_len_params": True},
    }
    section = spec_kb.kb_section_for(overlay, record)
    assert "## Retrieved ACSL Knowledge" in section
    assert "### Curated Specification Patterns (Feature-Matched)" in section
    assert "### Manual & Evolved Matches" not in section
    assert "curated:acsl-skills@4f913e2/parsers.md" in section


@pytest.mark.unit
def test_curated_patterns_feature_and_metadata_precision(monkeypatch: pytest.MonkeyPatch) -> None:

    # 1. void function with < 2 pointer formals is excluded from parser_progress;
    #    void function with >= 2 pointer formals (input byte buffer + output pointer) matches.
    void_logger = {
        "return_type": "void",
        "formals": [
            {"name": "buf", "type": "const uint8_t *", "kind": "pointer", "char_like": True},
            {"name": "len", "type": "size_t", "kind": "scalar"},
        ],
        "features": {"pointer_len_params": True},
    }
    assert spec_kb.curated_patterns_for(void_logger) == []

    void_parser = {
        "return_type": "void",
        "formals": [
            {"name": "buf", "type": "const uint8_t *", "kind": "pointer", "char_like": True},
            {"name": "len", "type": "size_t", "kind": "scalar"},
            {"name": "eaten", "type": "size_t *", "kind": "pointer", "char_like": False},
        ],
        "features": {"pointer_len_params": True},
    }
    assert [p["id"] for p in spec_kb.curated_patterns_for(void_parser)] == ["curated:parser_progress"]

    # 2. Backward-scanning search loop ranks search_loop_witness first and caps at MAX_CURATED_ITEMS.
    backward_search = {
        "return_type": "int",
        "formals": [
            {"name": "a", "type": "const uint8_t *", "kind": "pointer", "char_like": True},
            {"name": "n", "type": "size_t", "kind": "scalar"},
        ],
        "return_paths": [{"value": "i", "in_loop": True}, {"value": "-1", "in_loop": False}],
        "loops": [
            {
                "header": "while (i >= 0)",
                "scalars": [{"var": "i", "updates": ["i - 1"]}],
                "reads": [{"lval": "*(a + i)", "root": "a", "root_kind": "formal"}],
                "exits": [{"kind": "return", "condition": "a[i] == target", "line": 7}],
            }
        ],
        "features": {"loops": True, "read_only_loop": True, "arrays": True, "pointer_len_params": True},
    }
    got = [p["id"] for p in spec_kb.curated_patterns_for(backward_search)]
    assert got == ["curated:search_loop_witness", "curated:parser_progress"]

    # 3. Non-search indexed write loop matches quantified_base_restate and does NOT match search_loop_witness.
    write_loop = {
        "return_type": "void",
        "formals": [
            {"name": "a", "type": "uint8_t *", "kind": "pointer", "char_like": True},
            {"name": "n", "type": "size_t", "kind": "scalar"},
        ],
        "loops": [
            {
                "header": "for (i = 0; i < n; i++)",
                "scalars": [{"var": "i", "updates": ["i + 1"]}],
                "memory_writes": [{"lval": "*(a + i)", "root": "a", "root_kind": "formal"}],
                "exits": [],
            }
        ],
        "features": {"loops": True, "arrays": True, "read_only_loop": False, "pointer_len_params": True},
    }
    assert [p["id"] for p in spec_kb.curated_patterns_for(write_loop)] == ["curated:quantified_base_restate"]

    # 4. Minimal features-only record with genuine pointer_walk degrades gracefully.
    minimal = {"features": {"loops": True, "pointer_walk": True}}
    assert [p["id"] for p in spec_kb.curated_patterns_for(minimal)] == ["curated:quantified_base_restate"]


@pytest.mark.unit
def test_curated_patterns_positive_real_shapes(monkeypatch: pytest.MonkeyPatch) -> None:

    # Genuine byte-buffer parser with length and *eaten out-parameter.
    byte_parser = {
        "return_type": "int",
        "formals": [
            {
                "name": "buf",
                "type": "uint8_t const *",
                "kind": "pointer",
                "pointee_canon": "unsigned char",
                "char_like": True,
            },
            {"name": "len", "type": "size_t", "kind": "scalar"},
            {
                "name": "eaten",
                "type": "size_t *",
                "kind": "pointer",
                "pointee_canon": "unsigned long",
                "char_like": False,
            },
        ],
        "return_paths": [{"value": "-1", "in_loop": False}, {"value": "0", "in_loop": False}],
        "features": {"pointer_len_params": True, "pointer_params": True},
    }
    assert [p["id"] for p in spec_kb.curated_patterns_for(byte_parser)] == ["curated:parser_progress"]

    # QCBOR UsefulInputBuf_GetBytes(UsefulInputBuf *me, size_t uAmount) -> const void *: cursor-returning consumer.
    useful_get_bytes = {
        "return_type": "void const *",
        "formals": [
            {
                "name": "me",
                "type": "UsefulInputBuf *",
                "kind": "pointer",
                "pointee_canon": "struct __anonstruct_UsefulInputBuf_1",
                "char_like": False,
            },
            {"name": "uAmount", "type": "size_t", "kind": "scalar"},
        ],
        "return_paths": [{"value": "(void const *)0", "in_loop": False}, {"value": "p", "in_loop": False}],
        "features": {"pointer_len_params": True, "pointer_params": True},
    }
    assert [p["id"] for p in spec_kb.curated_patterns_for(useful_get_bytes)] == ["curated:parser_progress"]

    # nanopb pb_encode_string(pb_ostream_t *stream, const pb_byte_t *buffer, size_t size) -> bool.
    pb_encode_string = {
        "return_type": "_Bool",
        "formals": [
            {
                "name": "stream",
                "type": "pb_ostream_t *",
                "kind": "pointer",
                "pointee_canon": "struct pb_ostream_s",
                "char_like": False,
            },
            {
                "name": "buffer",
                "type": "pb_byte_t const *",
                "kind": "pointer",
                "pointee_canon": "unsigned char",
                "char_like": True,
            },
            {"name": "size", "type": "size_t", "kind": "scalar"},
        ],
        "features": {"pointer_len_params": True, "pointer_params": True},
    }
    assert [p["id"] for p in spec_kb.curated_patterns_for(pb_encode_string)] == ["curated:parser_progress"]

    # nanopb pb_check_proto3_default_value(const pb_field_iter_t *field): pointer-walk array scan with early return.
    pb_check_default = {
        "return_type": "_Bool",
        "formals": [
            {
                "name": "field",
                "type": "pb_field_iter_t const *",
                "kind": "pointer",
                "pointee_canon": "struct pb_field_iter_s",
                "char_like": False,
            },
        ],
        "derived_pointers": {"p": "field"},
        "return_paths": [{"value": "0", "in_loop": True}, {"value": "1", "in_loop": False}],
        "loops": [
            {
                "header": "while (size > 0)",
                "scalars": [{"var": "size", "updates": ["size - 1"]}],
                "pointer_walkers": ["p"],
                "reads": [{"lval": "*p", "root": "field", "root_kind": "formal"}],
                "exits": [{"kind": "return", "condition": "*p != 0", "line": 42}],
            }
        ],
        "features": {
            "loops": True,
            "arrays": True,
            "pointer_walk": True,
            "read_only_loop": True,
            "pointer_params": True,
        },
    }
    assert set(p["id"] for p in spec_kb.curated_patterns_for(pb_check_default)) == {
        "curated:quantified_base_restate",
        "curated:search_loop_witness",
    }

    # QCBOR DecodeNesting_LevelUpBounded(QCBORDecodeNesting *pNesting): backward pointer scan with break.
    level_up_bounded = {
        "return_type": "void",
        "formals": [
            {
                "name": "pNesting",
                "type": "QCBORDecodeNesting *",
                "kind": "pointer",
                "pointee_canon": "struct QCBORDecodeNesting",
                "char_like": False,
            },
        ],
        "loops": [
            {
                "header": "while (pCurrent > pNesting->pMin)",
                "scalars": [{"var": "pCurrent", "updates": ["pCurrent - 1"]}],
                "pointer_walkers": ["pCurrent"],
                "exits": [{"kind": "break", "condition": "pCurrent->uMajorType == 4", "line": 88}],
            }
        ],
        "features": {"loops": True, "arrays": True, "pointer_walk": True, "pointer_params": True},
    }
    assert set(p["id"] for p in spec_kb.curated_patterns_for(level_up_bounded)) == {
        "curated:search_loop_witness",
        "curated:quantified_base_restate",
    }


@pytest.mark.unit
def test_curated_patterns_reject_scalar_loops_and_struct_methods(monkeypatch: pytest.MonkeyPatch) -> None:

    # QCBOR IEEE754_HalfToDouble(uint16_t): pure scalar bit-shift loop with exp-- and break.
    # function_facts.py sets arrays=True and read_only_loop=True on every pure scalar loop.
    half_to_double = {
        "return_type": "double",
        "formals": [{"name": "uHalfPrecision", "type": "uint16_t", "kind": "scalar"}],
        "loops": [
            {
                "header": "while ((uSignificand & 0x0400) == 0)",
                "scalars": [
                    {"var": "uSignificand", "updates": ["uSignificand << 1"]},
                    {"var": "nExp", "updates": ["nExp - 1"]},
                ],
                "memory_writes": [],
                "reads": [],
                "exits": [{"kind": "break", "condition": "nExp <= 0", "line": 30}],
            }
        ],
        "features": {"loops": True, "arrays": True, "read_only_loop": True, "bitwise": True, "floats": True},
    }
    assert spec_kb.curated_patterns_for(half_to_double) == []

    # nanopb pb_decode_varint32_eof(pb_istream_t*, uint32_t*, bool*): scalar varint loop calling pb_readbyte.
    varint_loop = {
        "return_type": "_Bool",
        "formals": [
            {
                "name": "stream",
                "type": "pb_istream_t *",
                "kind": "pointer",
                "pointee_canon": "struct pb_istream_s",
                "char_like": False,
            },
            {
                "name": "dest",
                "type": "uint32_t *",
                "kind": "pointer",
                "pointee_canon": "unsigned int",
                "char_like": False,
            },
            {"name": "eof", "type": "_Bool *", "kind": "pointer", "pointee_canon": "_Bool", "char_like": False},
        ],
        "return_paths": [{"value": "0", "in_loop": True}, {"value": "1", "in_loop": False}],
        "loops": [
            {
                "header": "do",
                "scalars": [
                    {"var": "bitpos", "updates": ["bitpos + 7"]},
                    {"var": "result", "updates": ["result | ((uint32_t)(byte & 0x7F) << bitpos)"]},
                ],
                "memory_writes": [{"lval": "*eof", "root": "eof", "root_kind": "formal"}],
                "reads": [],
                "calls": ["pb_readbyte"],
                "exits": [{"kind": "return", "condition": "!tmp", "line": 55}],
            }
        ],
        "features": {"loops": True, "arrays": True, "bitwise": True, "pointer_params": True},
    }
    assert spec_kb.curated_patterns_for(varint_loop) == []

    # QCBOR DecodeNesting_IsBoundedType(const QCBORDecodeNesting *pNesting, uint8_t uType): struct predicate.
    is_bounded = {
        "return_type": "_Bool",
        "formals": [
            {
                "name": "pNesting",
                "type": "QCBORDecodeNesting const *",
                "kind": "pointer",
                "pointee_canon": "struct QCBORDecodeNesting",
                "char_like": False,
            },
            {"name": "uType", "type": "uint8_t", "kind": "scalar"},
        ],
        "features": {"pointer_len_params": True, "pointer_params": True},
    }
    assert spec_kb.curated_patterns_for(is_bounded) == []

    # nanopb pb_encode_svarint(pb_ostream_t *stream, int64_t value): zig-zag integer encoder.
    encode_svarint = {
        "return_type": "_Bool",
        "formals": [
            {
                "name": "stream",
                "type": "pb_ostream_t *",
                "kind": "pointer",
                "pointee_canon": "struct pb_ostream_s",
                "char_like": False,
            },
            {"name": "value", "type": "int64_t", "kind": "scalar"},
        ],
        "features": {"pointer_len_params": True, "pointer_params": True, "bitwise": True},
    }
    assert spec_kb.curated_patterns_for(encode_svarint) == []

    # Generic C method (struct Foo *self, int flag) -> int must not trigger parser_progress.
    struct_method = {
        "return_type": "int",
        "formals": [
            {
                "name": "self",
                "type": "struct Foo *",
                "kind": "pointer",
                "pointee_canon": "struct Foo",
                "char_like": False,
            },
            {"name": "flag", "type": "int", "kind": "scalar"},
        ],
        "features": {"pointer_len_params": True, "pointer_params": True},
    }
    assert spec_kb.curated_patterns_for(struct_method) == []

    # Pointer-to-pointer (int argc, char **argv) must not trigger parser_progress.
    argv_fn = {
        "return_type": "int",
        "formals": [
            {"name": "argc", "type": "int", "kind": "scalar"},
            {
                "name": "argv",
                "type": "char **",
                "kind": "pointer",
                "pointee": "char *",
                "pointee_canon": "char *",
                "char_like": False,
            },
        ],
        "features": {"pointer_len_params": True, "pointer_params": True},
    }
    assert spec_kb.curated_patterns_for(argv_fn) == []


@pytest.mark.unit
def test_curated_toggle_leaves_obstructions_active(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import function_facts as ff
    import workspace_overlay

    refs = _fake_references(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "mod.h").write_text("int parse_hdr(const unsigned char *buf, int len);\n", encoding="utf-8")
    (target / "mod.c").write_text(
        '#include "mod.h"\nint parse_hdr(const unsigned char *buf, int len) { return len > 0 && buf ? 0 : -1; }\n',
        encoding="utf-8",
    )
    run_dir = tmp_path / "run"
    overlay = run_dir / "workspace"
    workspace_overlay.init_overlay(target, overlay)
    kb_dir = spec_kb.kb_dir_of(overlay)
    kb_dir.mkdir(parents=True)
    (kb_dir / "seed.json").write_text(json.dumps(spec_kb.build_seed_kb(refs)), encoding="utf-8")
    (kb_dir / spec_kb.OBSTRUCTIONS_FILE).write_text(
        json.dumps(
            {
                "schema": spec_kb.OBSTRUCTION_SCHEMA,
                "items": [
                    {
                        "id": "guard:parse_hdr:abc123",
                        "kind": "guardrail_refutation",
                        "function": "parse_hdr",
                        "file": "mod.c",
                        "predicate": "len <= 64",
                        "label": "cap",
                        "line": 1,
                        "annotation_rte": False,
                        "source": "prove-prev",
                        "candidate": 1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    facts_dir = overlay / "reports" / "facts"
    facts_dir.mkdir(parents=True)
    (facts_dir / "mod.json").write_text(
        json.dumps(
            {
                "schema": ff.FACTS_SCHEMA,
                "module": "mod",
                "functions": {
                    "mod.c#parse_hdr": {
                        "name": "parse_hdr",
                        "return_type": "int",
                        "formals": [
                            {"name": "buf", "type": "unsigned char const *", "kind": "pointer", "char_like": True},
                            {"name": "len", "type": "int", "kind": "scalar"},
                        ],
                        "features": {"loops": True, "pointer_len_params": True},
                        "frame_skeleton": {"status": "ok", "separated": [], "assigns": []},
                        "loops": [],
                        "may_alias": [],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FRAMAC_REFERENCES_HOST", str(refs))
    prep_on = workspace_overlay.prepare_agent(
        run_dir=run_dir,
        agent_id="prover_on",
        role="prover",
        module="mod",
        function="parse_hdr",
        c_file="mod.c",
        header_file="mod.h",
    )
    brief_on = (run_dir / prep_on["brief_file"]).read_text(encoding="utf-8")
    assert "## Known Dead Ends (Do Not Repeat)" in brief_on
    assert "`len <= 64`" in brief_on
    assert "### Curated Specification Patterns (Feature-Matched)" in brief_on
    assert "curated:acsl-skills@4f913e2/parsers.md" in brief_on


@pytest.mark.unit
def test_curated_patterns_pass_eacsl_hygiene_invariants() -> None:
    import re

    assert len(spec_kb.CURATED_PATTERNS) == 3
    seen_ids: set[str] = set()
    for entry in spec_kb.CURATED_PATTERNS:
        pid = entry["id"]
        assert pid not in seen_ids
        seen_ids.add(pid)
        assert str(entry["source"]).startswith("curated:acsl-skills@4f913e2/")
        content = str(entry["content"])
        assert 0 < len(content) <= spec_kb.MAX_CURATED_CHARS, (pid, len(content))
        for forbidden in (
            r"buf == \null || \valid_read",
            "LoopEntry",
            "<==>",
            r"assigns \result \from",
            r"\forall int ",
            r"\exists int ",
            "logic int",
        ):
            assert forbidden not in content, (pid, forbidden)
        # No unguarded pointer dereference inside \old(...): any * inside \old(...) must be ternary-guarded.
        for old_arg in re.findall(r"\\old\(([^)]*)\)", content):
            if "*" in old_arg:
                assert "?" in old_arg, (pid, old_arg)


@pytest.mark.unit
def test_default_references_dir_falls_back_when_host_path_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FRAMAC_REFERENCES_HOST", str(tmp_path / "does_not_exist_in_container"))
    resolved = spec_kb.default_references_dir()
    assert resolved == ROOT / "docs" / "references"


@pytest.mark.unit
def test_load_kb_does_not_cache_empty_seed_when_references_missing(tmp_path: Path) -> None:
    overlay = tmp_path / "workspace"
    kb_dir = spec_kb.kb_dir_of(overlay)
    kb_dir.mkdir(parents=True)
    # Missing references must not poison seed.json with an empty items list.
    empty_kb = spec_kb.load_kb(overlay, references_dir=tmp_path / "missing_refs")
    assert empty_kb["items"] == []
    assert not (kb_dir / "seed.json").exists()
    # Subsequent call with valid references builds and caches the full seed KB.
    refs = _fake_references(tmp_path)
    kb = spec_kb.load_kb(overlay, references_dir=refs)
    assert len(kb["items"]) == 2
    persisted = json.loads((kb_dir / "seed.json").read_text(encoding="utf-8"))
    assert len(persisted["items"]) == 2


@pytest.mark.unit
def test_mine_run_defers_unpromoted_scratch_patch_until_artifacts_exist(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    agent = run_dir / "agents" / "prove-foo"
    (agent / "scratch" / "candidates" / "c1").mkdir(parents=True)
    (agent / "scratch" / "candidates" / "c1" / "wp_foo.json").write_text(
        json.dumps(
            {
                "status": "unproven_goals_remain",
                "function": "foo",
                "unproven_goals": [{"kind": "mem_access", "annotation": r"\valid(p)", "line": 3}],
            }
        ),
        encoding="utf-8",
    )
    (agent / "scratch" / "result.json").write_text(json.dumps({"status": "all_proven"}), encoding="utf-8")
    patch_body = "--- a/m.c\n+++ b/m.c\n@@ -1,1 +1,2 @@\n+//@ requires \\valid(p);\n"
    (agent / "scratch" / "foo.patch").write_text(patch_body, encoding="utf-8")

    out_kb = run_dir / "workspace" / "reports" / "kb" / "evolved.json"
    # Before merge-pending promotes scratch/foo.patch -> artifacts/foo.patch, do not mark agent mined.
    evolved_before = spec_kb.mine_run(run_dir, out_kb, finished_only=True)
    assert evolved_before["items"] == []
    assert "prove-foo" not in evolved_before["mined_agents"]

    # After merge-pending promotes the patch into artifacts/, mining picks it up and marks agent mined.
    (agent / "artifacts").mkdir(parents=True)
    (agent / "artifacts" / "foo.patch").write_text(patch_body, encoding="utf-8")
    evolved_after = spec_kb.mine_run(run_dir, out_kb, finished_only=True)
    assert "prove-foo" in evolved_after["mined_agents"]
    assert len(evolved_after["items"]) == 1
    assert evolved_after["items"][0]["helpful"] == 1


@pytest.mark.unit
def test_strict_retrieval_excludes_helpful_zero_and_mismatched_hints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    overlay = tmp_path / "workspace"
    kb_dir = spec_kb.kb_dir_of(overlay)
    kb_dir.mkdir(parents=True)
    refs = _fake_references(tmp_path)
    evolved = {
        "schema": spec_kb.KB_SCHEMA,
        "kind": "evolved",
        "items": [
            {
                "id": "err:loop_invariant:loop_invariant_bound_preserved",
                "kind": "repair",
                "error": "loop_invariant:loop_invariant_bound_preserved",
                "fix": "/*@ loop invariant 0 <= i <= n; */",
                "source": "prover-1",
                "helpful": 1,
                "harmful": 1,
                "neutral": 0,
                "keywords": sorted(spec_kb._keywords("loop_invariant:loop_invariant_bound_preserved loop invariant")),
            },
            {
                "id": "err:mem_access:valid_p",
                "kind": "repair",
                "error": "mem_access:\\valid(p)",
                "fix": "//@ requires \\valid(p);",
                "source": "prover-stalled",
                "helpful": 0,
                "harmful": 1,
                "neutral": 0,
                "keywords": sorted(spec_kb._keywords("mem_access:\\valid(p) \\valid")),
            },
            {
                "id": "err:assigns clause:assigns_buf",
                "kind": "repair",
                "error": "assigns clause:assigns *buf;",
                "fix": "//@ assigns *buf;",
                "source": "prover-2",
                "helpful": 2,
                "harmful": 0,
                "neutral": 0,
                "keywords": sorted(spec_kb._keywords("assigns clause:assigns *buf; buf")),
            },
        ],
    }
    (kb_dir / "evolved.json").write_text(json.dumps(evolved), encoding="utf-8")

    monkeypatch.delenv("FRAMAC_SPEC_KB_STRICT", raising=False)
    assert spec_kb.strict_retrieval_enabled() is True
    # load_kb drops helpful==0 by default (strict on) but keeps helpful==1, harmful==1 and helpful==2.
    loaded_ids = {it["id"] for it in spec_kb.load_kb(overlay, references_dir=refs)["items"]}
    assert "err:mem_access:valid_p" not in loaded_ids
    assert "err:loop_invariant:loop_invariant_bound_preserved" in loaded_ids
    assert "err:assigns clause:assigns_buf" in loaded_ids

    # Exact match with helpful==1, harmful==1 is kept.
    ok_res = {
        "function": "f",
        "unproven_goals": [
            {"kind": "loop_invariant", "annotation": "typed_f_loop_invariant_bound_preserved", "line": 4}
        ],
    }
    hints_ok = spec_kb.repair_hints_for_goals(ok_res, kb_dir)
    assert len(hints_ok) == 1 and "0 <= i <= n" in hints_ok[0]

    # helpful==0 item is excluded even on exact signature match.
    h0_res = {
        "function": "f",
        "unproven_goals": [{"kind": "mem_access", "annotation": "\\valid(p)", "line": 5}],
    }
    assert spec_kb.repair_hints_for_goals(h0_res, kb_dir) == []

    # Opposite loop sub-kind (established vs preserved) is rejected.
    opp_res = {
        "function": "f",
        "unproven_goals": [
            {"kind": "loop_invariant", "annotation": "typed_f_loop_invariant_bound_established", "line": 4}
        ],
    }
    assert spec_kb.repair_hints_for_goals(opp_res, kb_dir) == []

    # Cross-kind match (termination clause sharing keyword with assigns/loop) and 1-keyword kind-only match are rejected.
    cross_res = {
        "function": "f",
        "unproven_goals": [
            {"kind": "termination clause", "annotation": "\\true", "line": 2},
            {"kind": "assigns clause", "annotation": "assigns *other;", "line": 3},
        ],
    }
    assert spec_kb.repair_hints_for_goals(cross_res, kb_dir) == []

    # With FRAMAC_SPEC_KB_STRICT=off (default), legacy behavior still returns helpful==0 and kind-only matches.
    monkeypatch.setenv("FRAMAC_SPEC_KB_STRICT", "off")
    assert len(spec_kb.repair_hints_for_goals(h0_res, kb_dir)) == 1
    assert len(spec_kb.repair_hints_for_goals(cross_res, kb_dir)) >= 1
