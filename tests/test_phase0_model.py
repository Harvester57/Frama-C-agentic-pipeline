"""
Phase 0 model (plan step I3): scripts/phase0_model.py merges Frama-C dumps (scripts/phase0_dump.ml) of
each link unit into one inventory and call graph. Unit tests feed recorded dumps; the Docker-backed
tests run the build capture and the model on the reproducers and the features fixture.
"""

import json
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

import phase0_model as pm
import resources
from conftest import ANALYSIS_IMAGE, BUILD_IMAGE, ROOT, require_docker_images

FIXTURES = ROOT / "tests" / "fixtures" / "phase0"
TREE = "/framac-scratch/tree"


def _fn(kernel, name, file, line, calls=(), static=False, signature="int(int)", **extra):
    return {
        "kernel_name": kernel,
        "name": name,
        "loc": f"{file}:{line}",
        "first_line": line,
        "last_line": line + 2,
        "static": static,
        "inline": extra.pop("inline", False),
        "signature": signature,
        "loops": extra.pop("loops", 0),
        "cyclomatic": extra.pop("cyclomatic", 1),
        "calls": list(calls),
    }


def _call(kernel, name=None, args=()):
    return {"kernel_name": kernel, "name": name or kernel, "indirect": False, "function_args": list(args), "loc": "x"}


def _indirect(signature="int(int)", expr="f"):
    return {"indirect": True, "expr": expr, "signature": signature, "loc": "x"}


def _builder(units):
    return pm.ModelBuilder({"units": units}, TREE)


LIB_EXE = {
    "libkv.a": {"kind": "static_lib", "files": ["src/lexer.c", "src/emit.c"], "links": []},
    "kvfmt": {"kind": "executable", "files": ["tools/main.c"], "links": ["libkv.a"]},
}


@pytest.mark.unit
def test_same_named_statics_stay_apart_and_calls_resolve_to_the_file_local_one():
    b = _builder(LIB_EXE)
    b.add_dump(
        ["libkv.a"],
        {
            "functions": [
                _fn("skip_ws", "skip_ws", "src/lexer.c", 3, static=True),
                _fn("kv_next", "kv_next", "src/lexer.c", 9, [_call("skip_ws")]),
                _fn("skip_ws_0", "skip_ws", "src/emit.c", 2, static=True),
                _fn("kv_emit", "kv_emit", "src/emit.c", 8, [_call("skip_ws_0", "skip_ws")]),
                _fn("fopen", "fopen", "FRAMAC_SHARE/libc/stdio.h", 40),  # Frama-C's libc: not the project
            ],
            "address_taken": [],
        },
    )
    b.add_dump(
        ["kvfmt"],
        {
            "functions": [
                _fn("main", "main", f"{TREE}/tools/main.c", 5, [_call("kv_next"), _call("kv_emit"), _call("fopen")]),
            ],
            "address_taken": [],
        },
    )
    b.resolve()
    assert set(b.functions) == {"src/lexer.c#skip_ws", "src/lexer.c#kv_next", "src/emit.c#skip_ws",
                                "src/emit.c#kv_emit", "tools/main.c#main"}  # fmt: skip
    assert b.functions["src/emit.c#skip_ws"]["kernel_names"] == {"libkv.a": "skip_ws_0"}
    assert set(b.edges) == {
        ("src/lexer.c#kv_next", "src/lexer.c#skip_ws", "direct"),
        ("src/emit.c#kv_emit", "src/emit.c#skip_ws", "direct"),
        ("tools/main.c#main", "src/lexer.c#kv_next", "direct"),  # resolved in the library main links
        ("tools/main.c#main", "src/emit.c#kv_emit", "direct"),
    }
    assert b.externals == {"fopen"}
    assert b.functions["src/lexer.c#kv_next"]["source"] == "frama-c-kernel"


@pytest.mark.unit
def test_dump_schema_6_address_flow_becomes_ids_resolved_across_parses():
    """docs/plans/unit-split-address-flow.md: who takes which address, and what globals name."""
    b = _builder(LIB_EXE)
    reg = _fn("register_0", "register", "src/lexer.c", 1, static=True)
    reg.update(address_refs=["on_key", "fopen"], global_refs=["handlers", "errno"])
    b.add_dump(
        ["libkv.a"],
        {
            "schema": 6,
            "functions": [reg, _fn("on_key", "on_key", "src/emit.c", 3)],
            "globals": [
                {"name": "handlers", "kernel_name": "handlers", "loc": "src/emit.c:9", "static": False,
                 "type": "int (*[2])(int)", "init_functions": ["on_key"], "init_globals": ["defaults"]},
                {"name": "defaults", "kernel_name": "defaults", "loc": "src/emit.c:8", "static": False,
                 "type": "int", "init_functions": [], "init_globals": []},
            ],
        },
    )  # fmt: skip
    main = _fn("main", "main", "tools/main.c", 5)
    main.update(address_refs=[], global_refs=["handlers"])  # an `extern` the parse only declares
    b.add_dump(["kvfmt"], {"schema": 6, "functions": [main], "globals": []})
    b.resolve()
    f = b.functions
    assert f["src/lexer.c#register"]["address_refs"] == ["src/emit.c#on_key"]  # fopen: libc
    assert f["src/lexer.c#register"]["global_refs"] == ["src/emit.c#handlers"]  # errno: libc
    assert f["tools/main.c#main"]["global_refs"] == ["src/emit.c#handlers"]
    g = b.global_vars["src/emit.c#handlers"]
    assert g["init_functions"] == ["src/emit.c#on_key"] and g["init_globals"] == ["src/emit.c#defaults"]
    assert pm.model_features({"functions": f})["address_flow"]
    # A dump before schema 6 records none of it, and the feature is missing.
    old = _builder(LIB_EXE)
    old.add_dump(["libkv.a"], {"functions": [reg]})
    old.resolve()
    assert "address_refs" not in old.functions["src/lexer.c#register"]
    assert "address_flow" in pm.missing_features({"schema_version": 2, "functions": old.functions})


@pytest.mark.unit
def test_a_declared_global_two_programs_define_is_recorded_unresolved():
    """A library names `shared`, which each program linking it defines: the reach cannot know which."""
    units = {
        **LIB_EXE,
        "kvtool": {"kind": "executable", "files": ["tools/tool.c"], "links": ["libkv.a"]},
    }
    b = _builder(units)
    reg = _fn("register", "register", "src/lexer.c", 1)
    reg.update(address_refs=[], global_refs=["shared"])
    b.add_dump(["libkv.a"], {"schema": 6, "functions": [reg], "globals": []})
    for unit, file in (("kvfmt", "tools/main.c"), ("kvtool", "tools/tool.c")):
        main = _fn("main", "main", file, 1)
        main.update(address_refs=[], global_refs=[])
        shared = {"name": "shared", "kernel_name": "shared", "loc": f"{file}:9", "static": False, "type": "int",
                  "init_functions": [], "init_globals": []}  # fmt: skip
        b.add_dump([unit], {"schema": 6, "functions": [main], "globals": [shared]})
    b.resolve()
    rec = b.functions["src/lexer.c#register"]
    assert rec["global_refs"] == [] and rec["unresolved_global_refs"] == ["shared"]


@pytest.mark.unit
def test_cross_parse_address_refs_size_constructor_and_fallback_globals():
    """C1: B1 cross-parse address_refs, B5 global size, B8 constructor and gcc_fallback globals."""
    units = {
        "libcore.a": {"kind": "static_lib", "files": ["lib/core.c"], "links": []},
        "libbad.a": {"kind": "static_lib", "files": ["lib/bad.c"], "links": []},
        "prog": {"kind": "executable", "files": ["src/app.c"], "links": ["libcore.a"]},
        "prog_bad": {"kind": "executable", "files": ["src/app_bad.c"], "links": ["libbad.a"]},
    }
    b = _builder(units)
    lib_cb = _fn("lib_cb", "lib_cb", "lib/core.c", 1)
    lib_cb.update(address_refs=[], global_refs=[], constructor=False)
    b.add_dump(
        ["libcore.a"],
        {
            "schema": 6,
            "functions": [lib_cb],
            "globals": [
                {
                    "name": "g_buf",
                    "kernel_name": "g_buf",
                    "loc": "lib/core.c:10",
                    "static": False,
                    "type": "unsigned char [64]",
                    "size": 64,
                    "init_functions": [],
                    "init_globals": [],
                }
            ],
            "address_taken": [],
        },
    )
    app_take = _fn("app_take", "app_take", "src/app.c", 5)
    app_take.update(address_refs=["lib_cb"], global_refs=["g_buf"], constructor=True)
    b.add_dump(
        ["prog"],
        {
            "schema": 6,
            "functions": [app_take],
            "globals": [
                {
                    "name": "g_ops",
                    "kernel_name": "g_ops",
                    "loc": "src/app.c:2",
                    "static": False,
                    "type": "int (*[1])(int)",
                    "size": 8,
                    "init_functions": ["lib_cb"],
                    "init_globals": [],
                }
            ],
            "address_taken": ["lib_cb"],
        },
    )
    # libbad.a fell back to GCC: prog_bad's unknown global ref cannot be assumed external/libc.
    b.add_gcc(["libbad.a"], {"functions": {}, "indirect": [], "edges": []})
    app_bad = _fn("app_bad", "app_bad", "src/app_bad.c", 3)
    app_bad.update(address_refs=[], global_refs=["missing_from_bad"])
    b.add_dump(["prog_bad"], {"schema": 6, "functions": [app_bad], "globals": []})
    b.resolve()
    assert b.functions["src/app.c#app_take"]["address_refs"] == ["lib/core.c#lib_cb"]
    assert b.functions["src/app.c#app_take"]["constructor"] is True
    assert b.functions["lib/core.c#lib_cb"]["constructor"] is False
    assert b.functions["lib/core.c#lib_cb"]["address_taken"] is True
    assert b.global_vars["src/app.c#g_ops"]["init_functions"] == ["lib/core.c#lib_cb"]
    assert b.global_vars["src/app.c#g_ops"]["size"] == 8
    assert b.global_vars["lib/core.c#g_buf"]["size"] == 64
    assert b.functions["src/app_bad.c#app_bad"]["unresolved_global_refs"] == ["missing_from_bad"]
    # Validate the resulting model shape against phase0_model.schema.json.
    model = {
        "schema_version": pm.SCHEMA_VERSION,
        "generated_at": "2026-11-20T00:00:00Z",
        "status": "ok",
        "capture": "workspace/reports/build_capture.json",
        "warnings": [],
        "functions": {fid: {**rec, "external_calls": []} for fid, rec in sorted(b.functions.items())},
        "global_variables": dict(sorted(b.global_vars.items())),
    }
    assert pm.validate_model(model) == []


@pytest.mark.unit
def test_a_library_call_to_a_function_its_consumer_defines_resolves_there():
    b = _builder(LIB_EXE)
    b.add_dump(["libkv.a"], {"functions": [_fn("kv_next", "kv_next", "src/lexer.c", 1, [_call("user_hook")])]})
    b.add_dump(["kvfmt"], {"functions": [_fn("user_hook", "user_hook", "tools/main.c", 1)]})
    b.resolve()
    assert ("src/lexer.c#kv_next", "tools/main.c#user_hook", "direct") in b.edges
    assert not b.externals


@pytest.mark.unit
def test_indirect_sites_match_address_taken_functions_of_the_same_signature_across_the_program():
    b = _builder(LIB_EXE)
    b.add_dump(
        ["libkv.a"],
        {
            "functions": [
                _fn("dispatch", "dispatch", "src/lexer.c", 1, [_indirect("int(int)")]),
                _fn("lib_cb", "lib_cb", "src/lexer.c", 5),
            ],
            "address_taken": ["lib_cb"],
        },
    )
    b.add_dump(
        ["kvfmt"],
        {
            "functions": [
                _fn("on_line", "on_line", "tools/main.c", 1),
                _fn("on_text", "on_text", "tools/main.c", 4, signature="void(char *)"),
                _fn("unused", "unused", "tools/main.c", 8),  # same signature, address never taken
            ],
            "address_taken": ["on_line", "on_text"],
        },
    )
    b.resolve()
    site = b.indirect_sites[0]
    assert site["candidates"] == ["src/lexer.c#lib_cb", "tools/main.c#on_line"]
    assert ("src/lexer.c#dispatch", "tools/main.c#on_line", "indirect") in b.edges
    assert b.edges[("src/lexer.c#dispatch", "tools/main.c#on_line", "indirect")] == {"type-match"}
    assert (
        b.functions["tools/main.c#on_line"]["address_taken"] and not b.functions["tools/main.c#unused"]["address_taken"]
    )


@pytest.mark.unit
def test_param_sizes_aggregate_what_the_callers_pass_in_and_across_units():
    b = _builder(LIB_EXE)
    key = {**_call("kv_seal"), "arg_sizes": {"0": 32, "2": 24}, "loc": "src/emit.c:3"}
    b.add_dump(
        ["libkv.a"],
        {
            "functions": [
                _fn("kv_seal", "kv_seal", "src/lexer.c", 1),
                _fn("kv_emit", "kv_emit", "src/emit.c", 2, [key]),
            ]
        },
    )
    # resolved across units: the executable's call reaches the library's function
    far = {**_call("kv_seal"), "arg_sizes": {"0": 64, "1": 0}, "loc": "tools/main.c:7"}
    b.add_dump(["kvfmt"], {"functions": [_fn("main", "main", "tools/main.c", 5, [far, _call("kv_seal")])]})
    b.resolve()
    assert b.param_sizes("src/lexer.c#kv_seal") == {
        "0": {"min": 32, "max": 64, "sites": 2},
        "2": {"min": 24, "max": 24, "sites": 1},
    }
    assert b.param_sizes("src/emit.c#kv_emit") == {}


def _alias_report(sites_by_caller, status="ok"):
    return {
        "schema": 1,
        "status": status,
        "error": "" if status == "ok" else "boom",
        "seconds": 0.01,
        "functions": [{"kernel_name": k, "sites": sites} for k, sites in sites_by_caller.items()],
    }


def _alias_site(status, targets=(), expr="f", loc="x"):
    site = {"expr": expr, "loc": loc, "status": status}
    if targets:
        site["targets"] = list(targets)
    return site


ALIAS_UNITS = {"libcb.a": {"kind": "static_lib", "files": ["src/cb.c"], "links": []}}


def _alias_dump():
    """fire: one site; disp: two sites with the same expression at different lines. a, b, c: int(int)."""
    return {
        "functions": [
            _fn("a", "a", "src/cb.c", 1),
            _fn("b", "b", "src/cb.c", 2),
            _fn("c", "c", "src/cb.c", 3),
            _fn("fire", "fire", "src/cb.c", 5, [_indirect(expr="g")]),
            _fn(
                "disp",
                "disp",
                "src/cb.c",
                9,
                [{**_indirect(expr="t.f"), "loc": "l10"}, {**_indirect(expr="t.f"), "loc": "l11"}],
            ),  # fmt: skip
        ],
        "address_taken": ["a", "b", "c"],
    }


def _sites(b):
    return {(s["caller"], s.get("loc")): s for s in b.indirect_sites}


@pytest.mark.unit
def test_alias_narrows_the_type_match_and_records_why_each_site_kept_or_lost_candidates():
    b = _builder(ALIAS_UNITS)
    report = _alias_report(
        {
            "fire": [_alias_site("targets", ["a"], expr="g")],
            # Reported out of order: matched by location and expression, not position.
            "disp": [
                _alias_site("no_targets", expr="t.f", loc="l11"),
                _alias_site("targets", ["b", "c"], expr="t.f", loc="l10"),
            ],  # fmt: skip
        }
    )
    b.add_dump(["libcb.a"], _alias_dump(), report)
    b.resolve()
    s = _sites(b)
    fire = s[("src/cb.c#fire", "x")]
    assert fire["candidates"] == ["src/cb.c#a"] and fire["narrowing"] == "alias"
    assert fire["dropped"] == ["src/cb.c#b", "src/cb.c#c"]
    assert s[("src/cb.c#disp", "l10")]["candidates"] == ["src/cb.c#b", "src/cb.c#c"]
    kept = s[("src/cb.c#disp", "l11")]
    assert kept["narrowing"] == "none" and kept["narrowing_reason"] == "no_targets" and len(kept["candidates"]) == 3
    assert b.edges[("src/cb.c#fire", "src/cb.c#a", "indirect")] == {"type-match", "alias"}
    assert ("src/cb.c#fire", "src/cb.c#b", "indirect") not in b.edges
    # disp's second site keeps a through the type match alone.
    assert b.edges[("src/cb.c#disp", "src/cb.c#a", "indirect")] == {"type-match"}


@pytest.mark.unit
@pytest.mark.parametrize("status", ["failed", "timeout", "crashed", "unavailable"])
def test_alias_failure_keeps_every_type_match_with_the_reason(status):
    b = _builder(ALIAS_UNITS)
    b.add_dump(["libcb.a"], _alias_dump(), {"status": status, "error": "boom"})
    b.resolve()
    for site in b.indirect_sites:
        assert site["narrowing"] == "none" and site["narrowing_reason"] == f"alias_{status}"
        assert len(site["candidates"]) == 3 and site["dropped"] == []


@pytest.mark.unit
def test_alias_sites_that_do_not_match_or_name_no_candidate_keep_the_type_match():
    b = _builder(ALIAS_UNITS)
    report = _alias_report(
        {
            "fire": [_alias_site("targets", ["printf_like"], expr="g")],  # outside the type match: a cast
            "disp": [_alias_site("no_state", expr="t.f", loc="l10")],  # l11 missing from the report
        }
    )
    b.add_dump(["libcb.a"], _alias_dump(), report)
    b.resolve()
    s = _sites(b)
    assert s[("src/cb.c#fire", "x")]["narrowing_reason"] == "disjoint"
    assert s[("src/cb.c#disp", "l10")]["narrowing_reason"] == "no_state"
    assert s[("src/cb.c#disp", "l11")]["narrowing_reason"] == "unmatched"
    assert all(len(site["candidates"]) == 3 for site in b.indirect_sites)


@pytest.mark.unit
def test_alias_targets_defined_in_a_linked_unit_resolve_by_name():
    units = {
        "liblib.a": {"kind": "static_lib", "files": ["src/lib.c"], "links": []},
        "tool": {"kind": "executable", "files": ["tools/main.c"], "links": ["liblib.a"]},
    }
    b = _builder(units)
    b.add_dump(["liblib.a"], {"functions": [_fn("on_a", "on_a", "src/lib.c", 1), _fn("on_b", "on_b", "src/lib.c", 3)],
                              "address_taken": ["on_a", "on_b"]})  # fmt: skip
    b.add_dump(
        ["tool"],
        {"functions": [_fn("main", "main", "tools/main.c", 1, [_indirect()])], "address_taken": []},
        _alias_report({"main": [_alias_site("targets", ["on_b"])]}),
    )
    b.resolve()
    site = b.indirect_sites[0]
    assert site["candidates"] == ["src/lib.c#on_b"] and site["dropped"] == ["src/lib.c#on_a"]


@pytest.mark.unit
def test_without_alias_sites_record_that_no_narrowing_ran():
    b = _builder(ALIAS_UNITS)
    b.add_dump(["libcb.a"], _alias_dump())
    b.resolve()
    assert {(s["narrowing"], s["narrowing_reason"]) for s in b.indirect_sites} == {("none", "disabled")}
    assert all(src == {"type-match"} for (_, _, k), src in b.edges.items() if k == "indirect")


@pytest.mark.unit
def test_alias_report_reading(tmp_path):
    path = tmp_path / "alias.json"
    assert pm.read_alias_report(path, 0, "")["status"] == "crashed"
    crashed = pm.read_alias_report(path, 2, "[alias] failure: Stack overflow\n")
    assert crashed["status"] == "crashed" and "exit 2" in crashed["error"]
    path.write_text(json.dumps(_alias_report({})), encoding="utf-8")
    assert pm.read_alias_report(path, 0, "")["status"] == "ok"


@pytest.mark.unit
def test_framac_parse_loads_the_alias_module_and_keeps_the_dump_when_alias_crashes(tmp_path):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["env"] = cmd, kw["env"]
        Path(kw["env"][pm.DUMP_OUT_ENV]).write_text(json.dumps({"functions": []}), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 3, "", "[alias] failure: Stack overflow\n")

    job = {"key": "k", "compiles": [{"source": "a.c", "flags": [], "system_flags": []}]}
    res = pm.framac_parse(job, TREE, None, Path("/m/dump.cmxs"), tmp_path, False, fake_run, Path("/m/alias.cmxs"))
    assert seen["cmd"][seen["cmd"].index("-load-module") + 1] == f"{Path('/m/dump.cmxs')},{Path('/m/alias.cmxs')}"
    assert seen["env"][pm.ALIAS_TIMEOUT_ENV] == str(pm.ALIAS_TIMEOUT_S)
    assert res["status"] == "ok" and res["alias"]["status"] == "crashed"
    # Without Alias, a failing run is a failed parse, as before.
    res = pm.framac_parse(job, TREE, None, Path("/m/dump.cmxs"), tmp_path, False, fake_run)
    assert res["status"] == "parse_failed" and "alias" not in res


@pytest.mark.unit
def test_thread_spawns_and_callbacks_passed_to_externals():
    units = {"libpool.a": {"kind": "static_lib", "files": ["src/pool.c"], "links": []}}
    b = _builder(units)
    b.add_dump(
        ["libpool.a"],
        {
            "functions": [
                _fn("worker", "worker", "src/pool.c", 1, signature="void *(void *)"),
                _fn("cmp", "cmp", "src/pool.c", 5),
                _fn(
                    "pool_create",
                    "pool_create",
                    "src/pool.c",
                    9,
                    [_call("pthread_create", args=["worker"]), _call("qsort", args=["cmp"])],
                ),
            ],
            "address_taken": ["worker", "cmp"],
        },
    )
    b.resolve()
    assert b.thread_entries == {"src/pool.c#worker"}
    assert b.concurrent == {"libpool.a"}
    assert b.edges[("src/pool.c#pool_create", "src/pool.c#worker", "indirect")] == {"thread-spawn"}
    assert b.edges[("src/pool.c#pool_create", "src/pool.c#cmp", "indirect")] == {"callback-arg"}
    assert b.externals == {"pthread_create", "qsort"}


@pytest.mark.unit
def test_header_inline_functions_belong_to_every_unit_compiling_them():
    units = {
        "liba.a": {"kind": "static_lib", "files": ["src/a.c"], "links": []},
        "libb.a": {"kind": "static_lib", "files": ["src/b.c"], "links": []},
    }
    b = _builder(units)
    inline = _fn("clamp", "clamp", "include/api.h", 12, static=True, inline=True)
    b.add_dump(["liba.a"], {"functions": [inline, _fn("fa", "fa", "src/a.c", 1, [_call("clamp")])]})
    b.add_dump(["libb.a"], {"functions": [inline, _fn("fb", "fb", "src/b.c", 1, [_call("clamp")])]})
    b.resolve()
    clamp = b.functions["include/api.h#clamp"]
    assert clamp["header"] and clamp["inline"] and sorted(clamp["units"]) == ["liba.a", "libb.a"]
    assert ("src/a.c#fa", "include/api.h#clamp", "direct") in b.edges
    assert ("src/b.c#fb", "include/api.h#clamp", "direct") in b.edges


@pytest.mark.unit
def test_a_function_of_a_c_file_included_by_another_source_is_kept_without_the_dropped_included_flag():
    # R4/D9: nothing read `included`, so the model no longer records it.
    b = _builder({"libu.a": {"kind": "static_lib", "files": ["src/unity.c"], "links": []}})
    b.add_dump(["libu.a"], {"functions": [_fn("impl", "impl", "src/impl.c", 1)]})
    assert b.functions["src/impl.c#impl"]["units"] == ["libu.a"]
    assert "included" not in b.functions["src/impl.c#impl"]


@pytest.mark.unit
def test_macro_alias_chains_resolve_to_defined_functions():
    b = _builder({"libn.a": {"kind": "static_lib", "files": ["src/hash.c"], "links": []}})
    b.add_dump(
        ["libn.a"], {"functions": [_fn("crypto_hash_sha512_tweet", "crypto_hash_sha512_tweet", "src/hash.c", 3)]}
    )
    text = "\n".join(
        [
            f'# 1 "{TREE}/include/api.h"',
            "#define API_H ",
            "#define crypto_hash crypto_hash_sha512",
            "#define crypto_hash_sha512 crypto_hash_sha512_tweet",
            "#define BUFSZ 64",
            "#define other_name not_a_function",
            '# 1 "/usr/include/stdio.h"',
            "#define fopen my_fopen",
        ]
    )
    defines = pm.parse_defines(text, TREE)
    assert [d["alias"] for d in defines] == ["crypto_hash", "crypto_hash_sha512", "other_name"]
    aliases = b.aliases(defines)
    assert aliases["crypto_hash"] == {
        "function": "crypto_hash_sha512_tweet",
        "ids": ["src/hash.c#crypto_hash_sha512_tweet"],
        "via": ["crypto_hash_sha512"],
        "defined_in": "include/api.h",
        "source": "preprocessor",
    }
    assert set(aliases) == {"crypto_hash", "crypto_hash_sha512"}


@pytest.mark.unit
def test_gcc_fallback_reads_callgraph_info(tmp_path, monkeypatch):
    ci = (
        'graph: { title: "/framac-scratch/tree/src/nest.c"\n'
        'node: { title: "nest_sum" label: "nest_sum\\n/framac-scratch/tree/src/nest.c:4:5" }\n'
        'node: { title: "nest.c:add.0" label: "add\\n/framac-scratch/tree/src/nest.c:6:9" }\n'
        'node: { title: "clamp" label: "clamp\\n/framac-scratch/tree/include/api.h:12:19" }\n'
        'node: { title: "helper" label: "helper" }\n'
        'node: { title: "__indirect_call" label: "Indirect Call Placeholder" }\n'
        'edge: { sourcename: "nest_sum" targetname: "nest.c:add.0" }\n'
        'edge: { sourcename: "nest.c:add.0" targetname: "clamp" }\n'
        'edge: { sourcename: "nest_sum" targetname: "helper" }\n'
        'edge: { sourcename: "nest_sum" targetname: "__indirect_call" }\n'
    )

    def fake_run(cmd, **kw):
        base = cmd[cmd.index("-dumpbase") + 1]
        Path(f"{base}.ci").write_text(ci, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    job = {
        "key": "k",
        "compiles": [{"source": "src/nest.c", "cwd": ".", "arguments": ["cc", "-Iinclude", "-c", "src/nest.c"],
                      "flags": ["-I", "include"], "system_flags": []}],
    }  # fmt: skip
    g = pm.gcc_callgraph(job, TREE, None, tmp_path, runner=fake_run)
    assert g["status"] == "ok"
    assert set(g["functions"]) == {"src/nest.c#nest_sum", "src/nest.c#add", "include/api.h#clamp"}
    assert g["functions"]["src/nest.c#add"]["static"] is True
    assert ("src/nest.c#add", "include/api.h#clamp", "helper") not in g["edges"]
    assert ("src/nest.c#add", "include/api.h#clamp", "clamp") in g["edges"]
    assert ("src/nest.c#nest_sum", None, "helper") in g["edges"]
    assert g["indirect"] == ["src/nest.c#nest_sum"]

    b = _builder({"libnest.a": {"kind": "static_lib", "files": ["src/nest.c"], "links": []},
                  "libh.a": {"kind": "static_lib", "files": ["src/h.c"], "links": []}})  # fmt: skip
    b.add_gcc(["libnest.a"], g)
    b.add_dump(["libh.a"], {"functions": [_fn("helper", "helper", "src/h.c", 1)]})
    b.resolve()
    assert b.functions["src/nest.c#nest_sum"]["source"] == "gcc-callgraph-info"
    assert ("src/nest.c#nest_sum", "src/nest.c#add", "direct") in b.edges
    # helper is defined in no unit libnest.a links, and nothing links libnest.a: an external.
    assert "helper" in b.externals
    assert b.indirect_sites[0]["signature"] is None and b.indirect_sites[0]["candidates"] == []


@pytest.mark.unit
def test_capture_api_ids_are_mapped_to_where_the_model_places_the_function():
    # lib.c #includes impl.c: the capture files kv_get under lib.c (the compiled source), Frama-C
    # under impl.c. Unmapped, trust and the reach gate would drop that API function silently.
    functions = {
        "src/impl.c#kv_get": {"name": "kv_get", "units": ["libkv.a"], "static": False},
        "src/lib.c#kv_put": {"name": "kv_put", "units": ["libkv.a"], "static": False},
        "src/a.c#dup": {"name": "dup", "units": ["libkv.a"], "static": False},
        "src/b.c#dup": {"name": "dup", "units": ["libkv.a"], "static": False},
    }
    units: dict[str, dict] = {
        "libkv.a": {
            "parse": {"status": "ok"},
            "entry_points": ["src/lib.c#kv_get", "src/lib.c#kv_put", "src/lib.c#dup", "src/lib.c#gone"],
        },
        "kvtest": {"test": True, "parse": {"status": "skipped_test"}, "entry_points": ["t.c#main"]},
    }
    warnings = pm.reconcile_api_ids(units, functions)
    assert units["libkv.a"]["entry_points"] == [
        "src/impl.c#kv_get",
        "src/lib.c#kv_put",
        "src/lib.c#dup",
        "src/lib.c#gone",
    ]
    assert units["kvtest"]["entry_points"] == ["t.c#main"]
    assert any("src/lib.c#kv_get is src/impl.c#kv_get" in w for w in warnings)
    assert any("src/lib.c#dup names no function" in w and "src/a.c#dup, src/b.c#dup" in w for w in warnings)
    assert any("src/lib.c#gone names no function" in w for w in warnings)


@pytest.mark.unit
@pytest.mark.parametrize("gcc_first", [True, False])
def test_a_framac_record_wins_over_the_gcc_fallback_for_a_shared_function(gcc_first):
    # src/shared.c is compiled by a unit on the GCC fallback (liba, sorted first) and by one Frama-C
    # parses (libb). The parse's facts (loops, signature, last line) must survive either order.
    b = _builder({"liba.a": {"kind": "static_lib", "files": ["src/shared.c"], "links": []},
                  "libb.a": {"kind": "static_lib", "files": ["src/shared.c"], "links": []}})  # fmt: skip
    gcc = {
        "functions": {"src/shared.c#sum": {"file": "src/shared.c", "name": "sum", "line": 4, "static": False}},
        "indirect": [],
        "edges": [],
    }
    dump = {"functions": [_fn("sum", "sum", "src/shared.c", 4, loops=1, cyclomatic=3, signature="int(int *, int)")]}
    if gcc_first:
        b.add_gcc(["liba.a"], gcc)
        b.add_dump(["libb.a"], dump)
    else:
        b.add_dump(["libb.a"], dump)
        b.add_gcc(["liba.a"], gcc)
    rec = b.functions["src/shared.c#sum"]
    assert rec["source"] == pm.SOURCE_FRAMAC
    assert (rec["loops"], rec["cyclomatic"], rec["end_line"]) == (1, 3, 6)
    assert rec["signature"] == "int(int *, int)"
    assert sorted(rec["units"]) == ["liba.a", "libb.a"] and rec["kernel_names"] == {"libb.a": "sum"}


@pytest.mark.unit
def test_units_with_the_same_sources_and_flags_share_one_parse_and_tests_are_skipped():
    c1 = {"source": "src/a.c", "object": "a.o", "flags": ["-I", "include"], "system_flags": []}
    c1_pic = {**c1, "object": "a.pic.o"}
    c2 = {"source": "src/a.c", "object": "a.test.o", "flags": ["-DTEST"], "system_flags": []}
    capture = {
        "compiles": [c1, c1_pic, c2],
        "units": {
            "liba.a": {"kind": "static_lib", "test": False, "objects": ["a.o"], "files": ["src/a.c"], "links": []},
            "liba.so": {"kind": "shared_lib", "test": False, "objects": ["a.pic.o"], "files": ["src/a.c"], "links": []},
            "test_a": {"kind": "executable", "test": True, "objects": ["a.test.o"], "files": ["src/a.c"], "links": []},
        },
    }
    jobs, unit_job = pm.plan_jobs(capture)
    assert len(jobs) == 1 and jobs[0]["units"] == ["liba.a", "liba.so"]
    assert set(unit_job) == {"liba.a", "liba.so"}


@pytest.mark.unit
def test_snapshot_include_dirs_follow_the_compile_and_gcc_defaults(tmp_path):
    root = tmp_path / "snap"
    for d in ("usr/include", "usr/include/libxml2", "usr/local/include"):
        (root / d).mkdir(parents=True)
    flags = pm.snapshot_dirs(str(root).replace("\\", "/"), ["-I", "/usr/include/libxml2", "-I", "/opt/missing"])
    dirs = flags[1::2]
    assert flags[0::2] == ["-idirafter"] * len(dirs)
    assert [d.split("snap/")[-1] for d in dirs] == ["usr/include/libxml2", "usr/local/include", "usr/include"]
    assert pm.snapshot_dirs(None, ["-I", "/usr/include"]) == []


@pytest.mark.unit
def test_framac_flags_and_errors():
    assert pm.framac_file_flags(["-I", "include", "-DNAME=a b", "-std=c89", "-std=c99"], "/t") == [
        "-I",
        "/t/include",
        "'-DNAME=a b'",
        "-std=c99",
    ]
    log = "[kernel] Parsing src/nest.c\n[kernel] src/nest.c:6: User Error:\n  syntax error:\nmore\n"
    assert pm.first_error(log) == "[kernel] src/nest.c:6: User Error: syntax error:"
    assert pm.tree_rel("FRAMAC_SHARE/libc/stdio.h", TREE) is None
    assert pm.tree_rel("src/a.c", TREE) == "src/a.c"
    assert pm.tree_rel(f"{TREE}/src/a.c", TREE) == "src/a.c"
    assert pm.tree_rel("/usr/include/gcrypt.h", TREE) is None


@pytest.mark.unit
def test_build_model_reports_a_missing_capture_or_tree(tmp_path):
    model, rc = pm.build_model(tmp_path / "none.json", tmp_path / "out.json")
    assert rc == 1 and model["status"] == "error" and "build_capture.py" in model["error"]
    cap = tmp_path / "cap.json"
    cap.write_text(json.dumps({"status": "ok", "scratch": {"tree": str(tmp_path / "gone")}}), encoding="utf-8")
    model, rc = pm.build_model(cap, tmp_path / "out.json")
    assert rc == 1 and "-Scratch" in model["error"]
    assert not pm.validate_model(model)


@pytest.mark.unit
def test_build_model_stops_when_no_unit_parses(tmp_path, monkeypatch):
    """Phase 0 stops when Frama-C parses no unit (defect 6): status no_unit_parsed, exit 4."""
    tree = tmp_path / "tree"
    (tree / "src").mkdir(parents=True)
    (tree / "src" / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    capture = {
        "status": "ok",
        "scratch": {"tree": str(tree)},
        "compiles": [{"source": "src/a.c", "object": "a.o", "flags": [], "system_flags": []}],
        "units": {
            "liba.a": {"kind": "static_lib", "test": False, "objects": ["a.o"], "files": ["src/a.c"], "links": []}
        },
    }
    cap = tmp_path / "cap.json"
    cap.write_text(json.dumps(capture), encoding="utf-8")
    monkeypatch.setattr(pm, "compile_dump_module", lambda *a, **k: (tmp_path / "dump.cmxs", ""))
    monkeypatch.setattr(pm, "macro_aliases", lambda *a, **k: [])
    monkeypatch.setattr(
        pm,
        "framac_parse",
        lambda *a, **k: {"status": "parse_failed", "error": "src/a.c:1: syntax error", "seconds": 0.1},
    )
    monkeypatch.setattr(
        pm,
        "gcc_callgraph",
        lambda *a, **k: {"status": "ok", "errors": [], "functions": {}, "edges": [], "indirect": []},
    )
    model, rc = pm.build_model(cap, tmp_path / "out.json", broker=False)
    assert rc == pm.NO_UNIT_PARSED_RC == 4
    assert model["status"] == "no_unit_parsed" and "liba.a" in model["error"]
    assert model["units"]["liba.a"]["parse"] == {
        "status": "gcc_fallback",
        "job": model["units"]["liba.a"]["parse"]["job"],
        "seconds": 0.1,
        "error": "src/a.c:1: syntax error",
    }
    assert not pm.validate_model(model)


@pytest.mark.unit
def test_a_unit_whose_gcc_fallback_failed_too_is_unparsed_not_gcc_fallback(tmp_path, monkeypatch):
    """
    nginx-1.31.9 run-1: Frama-C and the GCC fallback both failed on objs/autotest (its source was gone),
    yet the unit said `gcc_fallback`, which claims its functions and edges came from GCC. A fallback that
    ran stays `gcc_fallback`, even with no function; one that failed is `unparsed`.
    """
    tree = tmp_path / "tree"
    (tree / "src").mkdir(parents=True)
    (tree / "src" / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    capture = {
        "status": "ok",
        "scratch": {"tree": str(tree)},
        "compiles": [
            {"source": "src/a.c", "object": "a.o", "flags": [], "system_flags": []},
            {"source": "objs/autotest.c", "object": "objs/autotest::objs/autotest.c", "flags": [], "system_flags": []},
        ],
        "units": {
            "liba.a": {"kind": "static_lib", "test": False, "objects": ["a.o"], "files": ["src/a.c"], "links": []},
            "objs/autotest": {
                "kind": "executable",
                "test": False,
                "objects": ["objs/autotest::objs/autotest.c"],
                "files": ["objs/autotest.c"],
                "links": [],
            },
        },
    }
    cap = tmp_path / "cap.json"
    cap.write_text(json.dumps(capture), encoding="utf-8")
    gone = "cc1: fatal error: /framac-scratch/tree/objs/autotest.c: No such file or directory"
    monkeypatch.setattr(pm, "compile_dump_module", lambda *a, **k: (tmp_path / "dump.cmxs", ""))
    monkeypatch.setattr(pm, "macro_aliases", lambda *a, **k: [])
    monkeypatch.setattr(
        pm,
        "framac_parse",
        lambda job, *a, **k: {
            "status": "parse_failed",
            "error": f"{job['compiles'][0]['source']}: bad",
            "seconds": 0.1,
        },
    )

    def gcc(job, *a, **k):
        if job["compiles"][0]["source"] == "objs/autotest.c":
            return {"status": "failed", "errors": [gone], "functions": {}, "edges": [], "indirect": []}
        return {"status": "ok", "errors": [], "functions": {}, "edges": [], "indirect": []}

    monkeypatch.setattr(pm, "gcc_callgraph", gcc)
    model, rc = pm.build_model(cap, tmp_path / "out.json", broker=False)
    assert rc == pm.NO_UNIT_PARSED_RC
    probe = model["units"]["objs/autotest"]["parse"]
    assert probe["status"] == "unparsed"
    assert probe["error"] == "objs/autotest.c: bad" and probe["gcc_error"] == gone
    assert model["units"]["liba.a"]["parse"]["status"] == "gcc_fallback"
    assert "objs/autotest" in model["error"] and "liba.a" in model["error"]
    assert pm.unit_errors(model) == {"liba.a": "src/a.c: bad", "objs/autotest": "objs/autotest.c: bad"}
    warning = next(w for w in model["warnings"] if w.startswith("objs/autotest:"))
    assert "GCC fallback failed too" in warning and gone in warning
    assert not pm.validate_model(model)


@pytest.mark.unit
def test_parse_class_and_container_class():
    assert resources.CLASSES["parse"].runs_target_code is False
    assert resources.CLASSES["parse"].max_cpus == 1
    assert resources.infer_class("python3 $S/phase0_model.py run") == "phase-static"
    assert pm.leased(["frama-c", "x.c"], "p0-k", broker=True)[-4:] == ["p0-k", "--", "frama-c", "x.c"]
    assert pm.leased(["frama-c"], "k", broker=False) == ["frama-c"]


# ---------------------------------------------------------------------------------------------------
# Docker-backed: build capture in the build image, then the model in the analysis image
# ---------------------------------------------------------------------------------------------------


@pytest.fixture
def model_run():
    """`run(fixture, run_dir, build_command) -> model`: capture and model on one scratch volume."""
    require_docker_images(ANALYSIS_IMAGE, BUILD_IMAGE)
    volumes: list[str] = []

    def docker(args: list[str], timeout: int = 900) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )  # fmt: skip

    def run(fixture: Path, run_dir: Path, build: str, model_args: str = "") -> dict:
        run_dir.mkdir(parents=True, exist_ok=True)
        vol = f"p0model-test-{uuid.uuid4().hex[:12]}"
        volumes.append(vol)
        docker(["volume", "create", vol])
        common = [
            "run", "--rm", "--network", "none",
            "-v", f"{fixture.resolve()}:/target:ro", "-v", f"{run_dir.resolve()}:/framac-run",
            "-v", f"{vol}:/framac-scratch",
            "-v", f"{ROOT / 'scripts'}:/opt/framac-pipeline/scripts:ro",
            "-v", f"{ROOT / 'schemas'}:/opt/framac-pipeline/schemas:ro", "-w", "/framac-run",
        ]  # fmt: skip
        py = "python3 /opt/framac-pipeline/scripts"
        cap = docker(
            [*common, BUILD_IMAGE,
             f"{py}/build_capture.py run --scratch /framac-scratch --recipe-file '' --command '{build}'"]
        )  # fmt: skip
        assert cap.returncode == 0, cap.stdout + cap.stderr
        mod = docker([*common, "--entrypoint", "sh", ANALYSIS_IMAGE, "-c", f"{py}/phase0_model.py run {model_args}"])
        assert mod.returncode == 0, mod.stdout + mod.stderr
        return json.loads((run_dir / pm.DEFAULT_OUT).read_text(encoding="utf-8"))

    yield run
    for vol in volumes:
        docker(["volume", "rm", "-f", vol])


REPRODUCERS = sorted(p.name for p in (FIXTURES / "reproducers").iterdir() if (p / "truth.json").is_file())


def _pr(pred: set, truth: set) -> tuple[set, set]:
    return pred - truth, truth - pred


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize("name", REPRODUCERS)
def test_reproducers_match_their_truth_on_every_class(model_run, tmp_path, name):
    fixture = FIXTURES / "reproducers" / name
    truth = json.loads((fixture / "truth.json").read_text(encoding="utf-8"))
    model = model_run(fixture, tmp_path / "run", truth["build"])
    assert model["status"] == "ok" and not pm.validate_model(model)
    assert all(u["parse"]["status"] == "ok" for u in model["units"].values() if not u["test"])
    assert _pr(set(model["functions"]), set(truth["functions"])) == (set(), set())
    for kind in ("direct", "indirect"):
        got = {(e["caller"], e["callee"]) for e in model["edges"] if e["kind"] == kind}
        want = {(e["caller"], e["callee"]) for e in truth["edges"] if e["kind"] == kind}
        assert _pr(got, want) == (set(), set()), kind
    assert set(model["entry_points"]) == set(truth["entry_points"])
    assert set(model["thread_entries"]) == set(truth.get("thread_entries") or [])
    got_units = {frozenset(u["files"]) for u in model["units"].values()}
    assert all(frozenset(u["files"]) in got_units for u in truth["units"].values())


@pytest.mark.integration
@pytest.mark.slow
def test_gcc_fallback_aliases_and_header_inline_on_the_features_fixture(model_run, tmp_path):
    model = model_run(FIXTURES / "model" / "features", tmp_path / "run", "make")
    assert not pm.validate_model(model)
    nest = model["units"]["libnest.a"]["parse"]
    assert nest["status"] == "gcc_fallback" and "src/nest.c:6" in nest["error"]
    assert model["units"]["libhash.a"]["parse"]["status"] == "ok"
    fns = model["functions"]
    assert fns["src/nest.c#nest_sum"]["source"] == "gcc-callgraph-info"
    assert fns["src/hash.c#crypto_hash_sha512_tweet"]["loops"] == 1
    assert fns["include/api.h#clamp"]["header"] and fns["include/api.h#clamp"]["units"] == ["libhash.a", "libnest.a"]
    edges = {(e["caller"], e["callee"], e["kind"]): e["sources"] for e in model["edges"]}
    assert edges[("src/nest.c#nest_sum", "src/nest.c#add", "direct")] == ["gcc-callgraph-info"]
    assert edges[("src/nest.c#add", "include/api.h#clamp", "direct")] == ["gcc-callgraph-info"]
    assert edges[("src/hash.c#crypto_hash_sha512_tweet", "include/api.h#clamp", "direct")] == ["frama-c-kernel"]
    alias = model["macro_aliases"]["crypto_hash"]
    assert alias["ids"] == ["src/hash.c#crypto_hash_sha512_tweet"] and alias["via"] == ["crypto_hash_sha512"]
    assert any("GCC fallback" in w for w in model["warnings"])


@pytest.mark.integration
@pytest.mark.slow
def test_alias_narrowing_on_the_alias_fixture(model_run, tmp_path):
    model = model_run(FIXTURES / "model" / "alias", tmp_path / "run", "make", "--alias")
    assert not pm.validate_model(model)
    assert model["alias"]["enabled"] and model["alias"]["module"] == "ok"
    assert all(j["alias"]["status"] == "ok" for j in model["parse_jobs"])
    sites = {s["caller"]: s for s in model["indirect_sites"]}
    every = ["src/cb.c#a", "src/cb.c#b", "src/cb.c#c"]
    assert sites["src/cb.c#pick"]["candidates"] == ["src/cb.c#a", "src/cb.c#c"]
    assert sites["src/cb.c#pick"]["narrowing"] == "alias" and sites["src/cb.c#pick"]["dropped"] == ["src/cb.c#b"]
    assert sites["src/cb.c#apply"]["candidates"] == every
    assert sites["src/cb.c#apply"]["narrowing_reason"] == "no_targets"
    # The unsoundness that keeps Alias off by default: set_g makes g point to b.
    assert sites["src/cb.c#fire"]["candidates"] == ["src/cb.c#a"]
    assert sites["src/cb.c#fire"]["dropped"] == ["src/cb.c#b", "src/cb.c#c"]
    off = model_run(FIXTURES / "model" / "alias", tmp_path / "run-off", "make")
    assert {s["narrowing_reason"] for s in off["indirect_sites"]} == {"disabled"}
    assert off["alias"] == {"enabled": False}


@pytest.mark.integration
@pytest.mark.slow
def test_selftest_passes_in_the_image():
    require_docker_images(ANALYSIS_IMAGE)
    proc = subprocess.run(
        ["docker", "run", "--rm", "--network", "none",
         "-v", f"{ROOT / 'scripts'}:/opt/framac-pipeline/scripts:ro", "--entrypoint", "sh", ANALYSIS_IMAGE,
         "-c", "python3 /opt/framac-pipeline/scripts/phase0_model.py selftest"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, check=False,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["ok"] is True


# ---------------------------------------------------------------- parse-loss census (Tier 2 Part B)


@pytest.mark.unit
def test_summarize_parse_warnings_folds_and_classifies_attributes_and_categories():
    tree = "/framac-scratch/tree"
    log = "\n".join(
        [
            # -no-annot libc:frama-c noise -> skipped, not parse loss.
            "[kernel:libc:frama-c] FRAMAC_SHARE/libc/string.h:10: Warning:",
            "  Unable to locate ACSL predicate valid_read_string.",
            # Multi-line wrapped asm:clobber in project file + snapshot header.
            "[kernel:asm:clobber] src/low.c:42: Warning:",
            '  Clobber list contains "memory" argument.',
            "  Assuming no side-effect beyond those mentioned in operands.",
            "[kernel:asm:clobber] /framac-run/workspace/snapshot/root/usr/include/ext.h:9: Warning:",
            '  Clobber list contains "cc" argument.',
            # Benign GCC/Clang attributes (paired __ and bare) + Frama-C 34 statement attrs -> benign only.
            "[kernel:attrs:unknown] src/a.c:1: Warning: Ignoring unknown attribute: __warn_unused_result__",
            "[kernel:attrs:unknown] src/a.c:2: Warning: Ignoring unknown attribute: cold",
            "[kernel:attrs:unknown] src/a.c:3: Warning: Ignoring unknown attribute: format",
            "[kernel:attrs:unknown] src/a.c:4: Warning: Ignoring unknown attribute: visibility",
            "[kernel:attrs:unknown] src/a.c:5: Warning: Ignoring unknown attribute: deprecated",
            "[kernel:attrs] src/a.c:6: Warning: unexpected statement attribute cold",
            "[kernel:attrs] src/a.c:7: Warning: unexpected statement attribute __hot__",
            # Semantic attributes (paired __ and bare).
            "[kernel:attrs:unknown] src/u.h:12: Warning: Ignoring unknown attribute: transparent_union",
            "[kernel:attrs:unknown] src/u.h:15: Warning: Ignoring unknown attribute: __cleanup__",
            "[kernel:attrs:unknown] src/u.h:18: Warning: Ignoring unknown attribute: packed",
            # Unclassified custom attribute.
            "[kernel:attrs:unknown] src/u.h:22: Warning: Ignoring unknown attribute: __custom_magic__",
            # Benign/tracked kernel categories.
            "[kernel:typing:implicit-conv-void-ptr] src/a.c:30: Warning: implicit conversion from void * to int *",
            "[kernel:typing:variadic] src/a.c:31: Warning: Incorrect type for argument 2.",
            "[kernel:pp:extra-args-std] Warning: Preprocessing options contain '-std='.",
            # Snapshot-header storm + project-file occurrence of typing:incompatible-types-call (safestack.h style).
            "[kernel:typing:incompatible-types-call] /framac-run/workspace/snapshot/root/usr/include/openssl/safestack.h:208: Warning:",
            "  implicit conversion between incompatible function types",
            "[kernel:typing:incompatible-types-call] /framac-run/workspace/snapshot/root/usr/include/openssl/safestack.h:209: Warning:",
            "  implicit conversion between incompatible function types",
            "[kernel:typing:incompatible-types-call] src/http.c:127: Warning:",
            "  implicit conversion between incompatible function types in project file",
            # Implicit function declaration in project code.
            "[kernel:typing:implicit-function-declaration] src/net.c:63: Warning:",
            "  Calling undeclared function accept4. Old style K&R code?",
        ]
    )
    pw = pm.summarize_parse_warnings(log, tree)
    assert pw["no_annot_libc_skipped"] == 1
    assert pw["asm_clobber"] == {
        "count": 2,
        "project_count": 1,
        "samples": ["src/low.c:42", "/framac-run/workspace/snapshot/root/usr/include/ext.h:9"],
    }
    assert pw["attrs_unknown"]["benign"] == {
        "cold": 2,
        "deprecated": 1,
        "format": 1,
        "hot": 1,
        "visibility": 1,
        "warn_unused_result": 1,
    }
    assert pw["attrs_unknown"]["semantic"] == {"cleanup": 1, "packed": 1, "transparent_union": 1}
    assert pw["attrs_unknown"]["unclassified"] == {"custom_magic": 1}
    assert pw["attrs_unknown"]["semantic_samples"] == [
        "src/u.h:12: transparent_union",
        "src/u.h:15: cleanup",
        "src/u.h:18: packed",
    ]
    assert pw["attrs_unknown"]["unclassified_samples"] == ["src/u.h:22: custom_magic"]
    assert pw["benign_categories"] == {
        "pp:extra-args-std": 1,
        "typing:implicit-conv-void-ptr": 1,
        "typing:variadic": 1,
    }
    incompat = pw["unclassified_categories"]["typing:incompatible-types-call"]
    assert incompat["count"] == 3 and incompat["project_count"] == 1
    # Project-file sample must be preferred over snapshot-header sample.
    assert incompat["sample"].startswith("src/http.c:127:")
    assert pw["unclassified_categories"]["typing:implicit-function-declaration"]["project_count"] == 1
    assert pw["has_parse_loss"] is True


@pytest.mark.unit
def test_summarize_parse_warnings_benign_and_snapshot_only_have_no_parse_loss():
    tree = "/framac-scratch/tree"
    log = "\n".join(
        [
            "[kernel:libc:frama-c] FRAMAC_SHARE/libc/stdio.h:1: Warning: Unable to locate ACSL predicate valid_read_string.",
            "[kernel:attrs:unknown] src/a.c:1: Warning: Ignoring unknown attribute: nonnull",
            "[kernel:attrs] src/a.c:2: Warning: unexpected statement attribute cold",
            "[kernel:typing:implicit-conv-void-ptr] src/a.c:3: Warning: implicit conversion from void * to char *",
            "[kernel:typing:variadic] src/a.c:4: Warning: cast int to unsigned int",
            "[kernel:pp:extra-args-std] Warning: Preprocessing options contain '-std='.",
            "[kernel:typing:incompatible-types-call] /framac-run/workspace/snapshot/root/usr/include/openssl/safestack.h:10: Warning: incompatible",
        ]
    )
    pw = pm.summarize_parse_warnings(log, tree)
    assert pw["has_parse_loss"] is False
    assert pw["no_annot_libc_skipped"] == 1
    assert pw["attrs_unknown"]["benign"] == {"cold": 1, "nonnull": 1}
    assert pw["unclassified_categories"]["typing:incompatible-types-call"]["count"] == 1
    assert pw["unclassified_categories"]["typing:incompatible-types-call"]["project_count"] == 0


@pytest.mark.unit
def test_build_model_attaches_parse_warnings_and_warns_only_on_parse_loss(tmp_path, monkeypatch):
    import validate_artifacts as va

    tree = tmp_path / "tree"
    (tree / "src").mkdir(parents=True)
    for f in ("clean.c", "loss.c", "bad.c"):
        (tree / "src" / f).write_text("int f(void) { return 0; }\n", encoding="utf-8")
    capture = {
        "status": "ok",
        "scratch": {"tree": str(tree)},
        "compiles": [
            {"source": "src/clean.c", "object": "clean.o", "flags": [], "system_flags": []},
            {"source": "src/loss.c", "object": "loss.o", "flags": [], "system_flags": []},
            {"source": "src/bad.c", "object": "bad.o", "flags": [], "system_flags": []},
        ],
        "units": {
            "libclean.a": {
                "kind": "static_lib",
                "test": False,
                "objects": ["clean.o"],
                "files": ["src/clean.c"],
                "links": [],
            },
            "libloss.a": {
                "kind": "static_lib",
                "test": False,
                "objects": ["loss.o"],
                "files": ["src/loss.c"],
                "links": [],
            },
            "libbad.a": {
                "kind": "static_lib",
                "test": False,
                "objects": ["bad.o"],
                "files": ["src/bad.c"],
                "links": [],
            },
        },
    }
    cap = tmp_path / "cap.json"
    cap.write_text(json.dumps(capture), encoding="utf-8")
    monkeypatch.setattr(pm, "compile_dump_module", lambda *a, **k: (tmp_path / "dump.cmxs", ""))
    monkeypatch.setattr(pm, "macro_aliases", lambda *a, **k: [])

    def fake_runner(cmd, **kw):
        env = kw.get("env") or {}
        src = next(a for a in cmd if a.endswith(".c"))
        if src.endswith("bad.c"):
            return subprocess.CompletedProcess(cmd, 1, "", "src/bad.c:1: syntax error\n")
        Path(env[pm.DUMP_OUT_ENV]).write_text(
            json.dumps({"functions": [], "globals": [], "externals": []}), encoding="utf-8"
        )
        if src.endswith("clean.c"):
            out = "[kernel:attrs:unknown] src/clean.c:1: Warning: Ignoring unknown attribute: cold\n"
        else:
            out = (
                "[kernel:attrs:unknown] src/loss.c:2: Warning: Ignoring unknown attribute: transparent_union\n"
                "[kernel:typing:implicit-function-declaration] src/loss.c:5: Warning: Calling undeclared function accept4.\n"
            )
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(
        pm,
        "gcc_callgraph",
        lambda *a, **k: {"status": "ok", "errors": [], "functions": {}, "edges": [], "indirect": []},
    )
    model, rc = pm.build_model(cap, tmp_path / "model.json", broker=False, runner=fake_runner)
    assert rc == 0 and model["status"] == "ok"
    assert list(va.validate_phase0_model(model)) == []
    assert model["units"]["libclean.a"]["parse"]["warnings"]["has_parse_loss"] is False
    assert model["units"]["libclean.a"]["parse"]["warnings"]["attrs_unknown"]["benign"] == {"cold": 1}
    assert model["units"]["libloss.a"]["parse"]["warnings"]["has_parse_loss"] is True
    assert "warnings" not in model["units"]["libbad.a"]["parse"]  # gcc_fallback untouched
    # Model warning emitted for libloss.a, NOT for libclean.a.
    assert any(
        "libloss.a: Frama-C -no-annot parse warnings" in w and "transparent_union" in w for w in model["warnings"]
    )
    assert not any("libclean.a: Frama-C -no-annot parse warnings" in w for w in model["warnings"])


@pytest.mark.unit
def test_indirect_calls_match_attributed_signatures_and_preserve_unattributed():
    assert pm.normalize_signature("int(int)") == "int(int)"
    assert pm.normalize_signature("void *(unsigned long,unsigned long)") == "void *(unsigned long,unsigned long)"
    assert pm.normalize_signature('int __attribute__((__visibility__("default")))(int)') == "int(int)"
    assert (
        pm.normalize_signature('void * __attribute__((__visibility__("default")))(unsigned long,unsigned long)')
        == "void *(unsigned long,unsigned long)"
    )
    assert (
        pm.normalize_signature(
            'int __attribute__((__visibility__("default"))) __attribute__((__nonnull__(1)))'
            "(char * __attribute__((__nonnull__(1))),int)"
        )
        == "int(char *,int)"
    )
    assert (
        pm.normalize_signature('int __attribute__((__visibility__("default")))(void (*)(int),int)')
        == "int(void (*)(int),int)"
    )
    assert pm.normalize_signature('void (* __attribute__((__visibility__("default"))))(void)()') == "void (*)(void)()"
    assert pm.normalize_signature('char * __attribute__((__visibility__("default"))) *(int)') == "char **(int)"

    b = _builder(LIB_EXE)
    b.add_dump(
        ["libkv.a"],
        {
            "functions": [
                _fn(
                    "sudo_mmap_allocarray_v1",
                    "sudo_mmap_allocarray_v1",
                    "src/lexer.c",
                    10,
                    signature='void * __attribute__((__visibility__("default")))(unsigned long,unsigned long)',
                ),
                _fn(
                    "sudo_mmap_free_v1",
                    "sudo_mmap_free_v1",
                    "src/lexer.c",
                    20,
                    signature='void __attribute__((__visibility__("default")))(void *)',
                ),
            ],
            "address_taken": ["sudo_mmap_allocarray_v1", "sudo_mmap_free_v1"],
        },
    )
    b.add_dump(
        ["kvfmt"],
        {
            "functions": [
                _fn(
                    "main",
                    "main",
                    "tools/main.c",
                    5,
                    [_indirect(signature="void *(unsigned long,unsigned long)", expr="alloc_fn")],
                ),
            ],
            "address_taken": [],
        },
    )
    b.resolve()
    assert b.indirect_sites[0]["candidates"] == ["src/lexer.c#sudo_mmap_allocarray_v1"]
    assert ("tools/main.c#main", "src/lexer.c#sudo_mmap_allocarray_v1", "indirect") in b.edges
    assert ("tools/main.c#main", "src/lexer.c#sudo_mmap_free_v1", "indirect") not in b.edges


@pytest.mark.unit
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("a.c:12", ("a.c", 12)),
        ("a.c:12-15", ("a.c", 12)),
        ("a.c:12:3", ("a.c", 12)),
        ("a.c:12:3-9", ("a.c", 12)),
        ("a.c:12-15:3-9", ("a.c", 12)),
        ("a.c:12:3-15:9", ("a.c", 12)),
        ("src/dir:1/a.c:42:1-50:9", ("src/dir:1/a.c", 42)),
        ("", None),
        ("<generated>", None),
    ],
)
def test_parse_location_handles_line_col_ranges(raw, expected):
    assert pm.parse_location(raw) == expected


@pytest.mark.unit
def test_cross_unit_function_args_resolve_threads_and_callbacks():
    units = {
        "libworker.a": {"kind": "static_lib", "files": ["lib/worker.c"], "links": []},
        "libother.a": {"kind": "static_lib", "files": ["lib/other.c"], "links": []},
        "app": {"kind": "executable", "files": ["app/main.c"], "links": ["libworker.a"]},
    }
    b = _builder(units)
    b.add_dump(
        ["libworker.a"],
        {
            "functions": [
                _fn("worker_entry", "worker_entry", "lib/worker.c", 1, signature="void *(void *)"),
                _fn("cmp_cb", "cmp_cb", "lib/worker.c", 10, signature="int(void *,void *)"),
                _fn(
                    "spawn_from_lib",
                    "spawn_from_lib",
                    "lib/worker.c",
                    20,
                    [_call("thrd_create", args=["app_thread"])],
                ),
            ],
            "address_taken": ["worker_entry", "cmp_cb"],
        },
    )
    b.add_dump(
        ["libother.a"],
        {
            "functions": [
                _fn("unrelated_cb", "unrelated_cb", "lib/other.c", 1, signature="int(void *,void *)"),
            ],
            "address_taken": ["unrelated_cb"],
        },
    )
    b.add_dump(
        ["app"],
        {
            "functions": [
                _fn("local_cb_0", "local_cb", "app/main.c", 1, static=True, signature="int(void *,void *)"),
                _fn("app_thread", "app_thread", "app/main.c", 5, signature="int(void *)"),
                _fn(
                    "main",
                    "main",
                    "app/main.c",
                    10,
                    [
                        _call("pthread_create", args=["worker_entry"]),
                        _call("qsort", args=["cmp_cb", "local_cb_0", "strcmp", "unrelated_cb"]),
                    ],
                ),
            ],
            "address_taken": ["local_cb_0", "app_thread"],
        },
    )
    b.resolve()
    assert b.thread_entries == {"lib/worker.c#worker_entry", "app/main.c#app_thread"}
    assert b.concurrent == {"app", "libworker.a"}
    assert b.edges[("app/main.c#main", "lib/worker.c#worker_entry", "indirect")] == {"thread-spawn"}
    assert b.edges[("lib/worker.c#spawn_from_lib", "app/main.c#app_thread", "indirect")] == {"thread-spawn"}
    assert b.edges[("app/main.c#main", "lib/worker.c#cmp_cb", "indirect")] == {"callback-arg"}
    assert b.edges[("app/main.c#main", "app/main.c#local_cb", "indirect")] == {"callback-arg"}
    assert ("app/main.c#main", "lib/other.c#unrelated_cb", "indirect") not in b.edges


@pytest.mark.unit
def test_selftest_validates_schemas_4_5_7_8_with_mocked_runner(monkeypatch):
    def _make_dump(tree: str) -> dict:
        def fn(k, name, file, line, **kw):
            return {
                "kernel_name": k,
                "name": name,
                "loc": f"{file}:{line}",
                "root": f"{tree}/{kw.pop('root_file', file)}",
                "first_line": line,
                "last_line": line + 1,
                "static": kw.pop("static", False),
                "inline": kw.pop("inline", False),
                "constructor": kw.pop("constructor", False),
                "signature": kw.pop("signature", "int(int)"),
                "loops": kw.pop("loops", 0),
                "cyclomatic": 1,
                "formals": [],
                "writes": kw.pop("writes", {"pointer": 0, "params": [], "globals": []}),
                "address_refs": kw.pop("address_refs", []),
                "global_refs": kw.pop("global_refs", []),
                "calls": kw.pop("calls", []),
            }

        return {
            "schema": 8,
            "functions": [
                fn("helper", "helper", "a.c", 1, static=True),
                fn("helper_0", "helper", "b.c", 2, static=True),
                fn("inc_h", "inc_h", "h.h", 1, static=True, inline=True, root_file="b.c"),
                fn("twice", "twice", "a.c", 2),
                fn("pub_twice", "pub_twice", "a.c", 19),
                fn("apply", "apply", "a.c", 3, calls=[_indirect("int(int)", "f")]),
                fn(
                    "run_a",
                    "run_a",
                    "a.c",
                    4,
                    address_refs=["twice"],
                    calls=[_call("apply", args=["twice"]), _call("helper")],
                ),
                fn(
                    "run_pub",
                    "run_pub",
                    "a.c",
                    20,
                    address_refs=["pub_twice"],
                    calls=[_call("apply", args=["pub_twice"])],
                ),
                fn("run_b", "run_b", "b.c", 4, loops=1, calls=[_call("helper_0", "helper"), _call("inc_h")]),
                fn(
                    "fill",
                    "fill",
                    "a.c",
                    6,
                    writes={"pointer": 1, "params": ["p"], "globals": ["counter"]},
                    global_refs=["counter"],
                ),
                fn("write_field", "write_field", "a.c", 22, writes={"pointer": 1, "params": ["s"], "globals": []}),
                fn("use_table", "use_table", "a.c", 8, global_refs=["table"]),
                fn("use_local_table", "use_local_table", "a.c", 10, global_refs=["sl"]),
                fn("use_compound", "use_compound", "a.c", 11, address_refs=["twice"]),
                fn("use_cast", "use_cast", "a.c", 12, address_refs=["twice"]),
                fn("init_ctor", "init_ctor", "a.c", 13, constructor=True),
                fn("sink_str", "sink_str", "a.c", 14, signature="int(char *)"),
                fn(
                    "call_lits",
                    "call_lits",
                    "a.c",
                    15,
                    signature="int()",
                    calls=[
                        {
                            "kernel_name": "sink_str",
                            "name": "sink_str",
                            "indirect": False,
                            "function_args": [],
                            "literal_args": {"0": "init"},
                            "initializer": True,
                            "loc": "a.c:15:25-15:40",
                        },
                        {
                            "kernel_name": "sink_str",
                            "name": "sink_str",
                            "indirect": False,
                            "function_args": [],
                            "literal_args": {"0": "body"},
                            "initializer": False,
                            "loc": "a.c:15:55-15:70",
                        },
                    ],
                ),
            ],
            "globals": [
                {
                    "name": "counter",
                    "kernel_name": "counter",
                    "loc": "a.c:5",
                    "root": f"{tree}/a.c",
                    "static": False,
                    "const": False,
                    "has_init": False,
                    "type": "int",
                    "raw_type": "int",
                    "size": 4,
                    "init_functions": [],
                    "init_globals": [],
                },
                {
                    "name": "table",
                    "kernel_name": "table",
                    "loc": "a.c:7",
                    "root": f"{tree}/a.c",
                    "static": False,
                    "const": False,
                    "has_init": True,
                    "type": "int (*[1])(int)",
                    "raw_type": "int (*[1])(int)",
                    "size": 8,
                    "init_functions": ["twice"],
                    "init_globals": [],
                },
                {
                    "name": "sl",
                    "kernel_name": "sl",
                    "loc": "a.c:10",
                    "root": f"{tree}/a.c",
                    "static": True,
                    "const": False,
                    "has_init": True,
                    "type": "int (*[1])(int)",
                    "raw_type": "int (*const [1])(int)",
                    "size": 8,
                    "init_functions": ["twice"],
                    "init_globals": [],
                },
                {
                    "name": "pub_schema",
                    "kernel_name": "pub_schema",
                    "loc": "a.c:17",
                    "root": f"{tree}/a.c",
                    "static": False,
                    "const": True,
                    "has_init": True,
                    "type": "struct schema_desc_s",
                    "raw_type": "schema_desc_t const",
                    "size": 8,
                    "init_functions": [],
                    "init_globals": [],
                },
                {
                    "name": "tentative_schema",
                    "kernel_name": "tentative_schema",
                    "loc": "a.c:18",
                    "root": f"{tree}/a.c",
                    "static": False,
                    "const": True,
                    "has_init": False,
                    "type": "struct schema_desc_s",
                    "raw_type": "schema_desc_t const",
                    "size": 8,
                    "init_functions": [],
                    "init_globals": [],
                },
            ],
            "address_taken": ["twice", "pub_twice"],
            "declared": [],
        }

    def run_with_mutation(mutate):
        def fake_compile(work_dir, runner=None, dump_source=None):
            return Path(work_dir) / "dump.cmxs", ""

        def fake_runner(cmd, **kw):
            env = kw.get("env") or {}
            tree = str(kw.get("cwd"))
            dump = _make_dump(tree)
            mutate(dump)
            Path(env[pm.DUMP_OUT_ENV]).write_text(json.dumps(dump), encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        monkeypatch.setattr(pm, "compile_dump_module", fake_compile)
        return pm.selftest(runner=fake_runner)

    ok_res = run_with_mutation(lambda _d: None)
    assert ok_res == {"ok": True, "status": "ok", "reason": ""}

    bad_attr = run_with_mutation(
        lambda d: next(g for g in d["globals"] if g["name"] == "pub_schema").update(
            raw_type='schema_desc_t const __attribute__((__visibility__("default")))'
        )
    )
    assert not bad_attr["ok"] and "pub_schema" in bad_attr["reason"]

    bad_write = run_with_mutation(
        lambda d: next(f for f in d["functions"] if f["name"] == "write_field")["writes"].update(params=[])
    )
    assert not bad_write["ok"] and "write_field" in bad_write["reason"]

    bad_lit = run_with_mutation(
        lambda d: d["globals"].append(
            {
                "name": "__fc_lit_string_0",
                "kernel_name": "__fc_lit_string_0",
                "loc": "a.c:15",
                "static": True,
                "type": "char [5]",
            }
        )
    )
    assert not bad_lit["ok"] and "string literal" in bad_lit["reason"]


@pytest.mark.integration
@pytest.mark.slow
def test_phase0_dump_attributes_schema8_and_pointer_writes_in_docker():
    require_docker_images(ANALYSIS_IMAGE)
    probe = r"""
import json, os, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, "/opt/framac-pipeline/scripts")
import api_harness_analysis as aha
import api_harness_types as aht
import phase0_model as pm

src = '''
typedef struct desc_s { int tag; int flags; } desc_t;
typedef const struct cdesc_s { int id; } cdesc_t;

__attribute__((__visibility__("default"))) const desc_t pub_desc = { 1, 2 };
cdesc_t typedef_const_desc = { 7 };
const desc_t tentative_desc;

int __attribute__((__visibility__("default"))) __attribute__((__nonnull__(1)))
pub_cb(const char *s) { return s ? (int)s[0] : 0; }

int invoke_cb(int (*fn)(const char *), const char *s) { return fn(s); }
int call_sites_fn(void) {
    int a = invoke_cb(pub_cb, "first");
    int b = 0;
    b = invoke_cb(pub_cb, "second");
    return a + b;
}

struct holder { int *buf; };
void write_buf(struct holder *h) { h->buf[0] = 99; }
'''

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "probe.c").write_text(src, encoding="utf-8")
    mod, why = pm.compile_dump_module(root, dump_source=pm.DUMP_SOURCE)
    assert mod is not None, why
    job = {"key": "probe", "compiles": [{"source": "probe.c", "flags": [], "system_flags": []}]}
    res = pm.framac_parse(job, str(root), None, mod, root / "logs", broker=False)
    assert res["status"] == "ok", res
    dump = res["dump"]
    assert dump.get("schema", 0) >= 8, dump
    assert not any(str(g.get("name") or "").startswith("__fc_lit_") for g in dump.get("globals") or []), dump["globals"]
    b = pm.ModelBuilder({"units": {"u": {"kind": "static_lib", "files": ["probe.c"], "links": []}}}, str(root))
    b.add_dump(["u"], dump, sources=["probe.c"])
    b.resolve()
    assert b.functions["probe.c#pub_cb"]["signature"] == "int(char *)"
    assert ("probe.c#invoke_cb", "probe.c#pub_cb", "indirect") in b.edges
    assert b.functions["probe.c#write_buf"]["writes"]["params"] == ["h"]
    pub_g = b.global_vars["probe.c#pub_desc"]
    assert pub_g["const"] is True and pub_g["has_init"] is True
    assert pub_g["type"] == "struct desc_s" and "desc_t" in pub_g["raw_type"]
    assert "__attribute" not in pub_g["type"] and "__attribute" not in pub_g["raw_type"]
    tconst_g = b.global_vars["probe.c#typedef_const_desc"]
    assert tconst_g["const"] is True and tconst_g["has_init"] is True
    tent_g = b.global_vars["probe.c#tentative_desc"]
    assert tent_g["const"] is True and tent_g["has_init"] is False
    idx = aha._schema_instances_index(b.global_vars, unit="u")
    assert [g["name"] for g in idx["desc_t"]] == ["pub_desc"]
    assert [g["name"] for g in idx["cdesc_t"]] == ["typedef_const_desc"]
    api = aht.ApiInfo()
    aha._record_schema_extern(api, idx["desc_t"][0], "struct desc_s")
    assert "__attribute" not in api.schema_externs["pub_desc"]
    print(json.dumps({"ok": True}))
"""
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{ROOT / 'scripts'}:/opt/framac-pipeline/scripts:ro",
            "--entrypoint", "python3", ANALYSIS_IMAGE, "-c", probe,
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, check=False,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["ok"] is True


@pytest.mark.integration
@pytest.mark.slow
def test_phase0_alias_strict_compile_and_narrowing_in_docker():
    require_docker_images(ANALYSIS_IMAGE)
    probe = r"""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, "/opt/framac-pipeline/scripts")
import phase0_model as pm

src = '''
int a(int x) { return x + 1; }
int b(int x) { return x + 2; }
int c(int x) { return x + 3; }

int pick(int flag, int x) {
    int (*p)(int) = flag ? a : c;
    return p(x);
}

int apply(int (*f)(int), int x) {
    return f(x);
}

int main(int argc, char **argv) {
    (void)argv;
    return pick(argc, 1) + apply(b, 2);
}
'''

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    # 1. Strict compile: 0 warnings and 0 deprecation alerts (no -w -a, no -alert -deprecated).
    ml = root / "phase0_alias.ml"
    shutil.copyfile("/opt/framac-pipeline/scripts/phase0_alias.ml", ml)
    comp = subprocess.run(
        [
            "ocamlfind", "ocamlopt", "-shared",
            "-package", "frama-c.kernel,frama-c-alias.core,unix",
            ml.name, "-o", "phase0_alias.cmxs",
        ],
        cwd=root, capture_output=True, text=True, check=False,
    )
    assert comp.returncode == 0, comp.stdout + comp.stderr
    assert comp.stdout == "" and comp.stderr == "", f"warnings/alerts: {comp.stdout!r} {comp.stderr!r}"

    # 2. Load alongside phase0_dump.cmxs and confirm site matching and target narrowing.
    dump_mod, why = pm.compile_dump_module(root, dump_source=pm.DUMP_SOURCE)
    assert dump_mod is not None, why
    src_file = root / "cb.c"
    src_file.write_text(src, encoding="utf-8")
    dump_out = root / "dump.json"
    alias_out = root / "alias.json"
    env = dict(os.environ)
    env[pm.DUMP_OUT_ENV] = str(dump_out)
    env[pm.ALIAS_OUT_ENV] = str(alias_out)
    proc = subprocess.run(
        [
            "frama-c", "-no-unicode", "-no-annot",
            "-keep-unused-functions", "all",
            "-machdep", "gcc_x86_64",
            str(src_file),
            "-load-module", str(dump_mod),
            "-load-module", str(root / "phase0_alias.cmxs"),
        ],
        cwd=root, env=env, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    dump = json.loads(dump_out.read_text(encoding="utf-8"))
    alias = json.loads(alias_out.read_text(encoding="utf-8"))
    assert alias["status"] == "ok", alias

    alias_by_fn = {f["kernel_name"]: f["sites"] for f in alias["functions"]}
    dump_by_fn = {
        f["kernel_name"]: [c for c in f.get("calls") or [] if c.get("indirect")]
        for f in dump["functions"]
    }
    assert alias_by_fn["pick"][0]["status"] == "targets"
    assert sorted(alias_by_fn["pick"][0]["targets"]) == ["a", "c"]
    assert alias_by_fn["apply"][0]["status"] == "no_targets"
    # Expression and location strings match phase0_dump.ml one-to-one.
    for fn_name in ("pick", "apply"):
        a_site = alias_by_fn[fn_name][0]
        d_site = dump_by_fn[fn_name][0]
        assert (a_site["expr"], a_site["loc"]) == (d_site["expr"], d_site["loc"]), (a_site, d_site)
    print(json.dumps({"ok": True}))
"""
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{ROOT / 'scripts'}:/opt/framac-pipeline/scripts:ro",
            "--entrypoint", "python3", ANALYSIS_IMAGE, "-c", probe,
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, check=False,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["ok"] is True


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
