"""Regression tests for scripts/kernel_ast.py and scripts/kernel_ast_dump.ml."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import ANALYSIS_IMAGE, ROOT, require_docker_images

sys.path.insert(0, str(ROOT / "scripts"))

import function_facts as ff  # noqa: E402
import kernel_ast  # noqa: E402


def _fake_dump_runner(doc: dict):
    def run(cmd, **kwargs):
        if cmd[0] == "ocamlfind":
            (Path(kwargs["cwd"]) / cmd[cmd.index("-o") + 1]).write_bytes(b"cmxs")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[0] == "frama-c":
            Path(kwargs["env"][kernel_ast.OUT_ENV]).write_text(json.dumps(doc), encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(cmd)

    return run


@pytest.mark.unit
def test_build_module_facts_keys_header_prototyped_function_under_c_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    work = Path("workspace/work")
    work.mkdir(parents=True)
    (work / "foo.h").write_text("int helper(int x);\n", encoding="utf-8")
    (work / "a_caller.c").write_text('#include "foo.h"\nint call_it(int n) { return helper(n); }\n', encoding="utf-8")
    (work / "z_def.c").write_text('#include "foo.h"\nint helper(int x) {\n  return x + 1;\n}\n', encoding="utf-8")
    doc = {
        "schema": 1,
        "functions": [
            {
                "kernel_name": "call_it",
                "name": "call_it",
                "loc": "workspace/work/a_caller.c:2",
                "static": False,
                "variadic": False,
                "return_type": "int",
                "formals": [{"name": "n", "type": "int", "kind": "scalar", "restrict": False}],
                "loops": [],
                "calls": [
                    {
                        "callee": "helper",
                        "kernel_name": "helper",
                        "indirect": False,
                        "loc": "workspace/work/a_caller.c:2",
                    }
                ],
                "writes": [],
                "reads": [],
                "return_paths": [],
                "derived_pointers": [],
                "temps": [],
                "truncated": False,
                "features": {},
            },
            {
                "kernel_name": "helper",
                "name": "helper",
                "loc": "workspace/work/z_def.c:2",
                "static": False,
                "variadic": False,
                "return_type": "int",
                "formals": [{"name": "x", "type": "int", "kind": "scalar", "restrict": False}],
                "loops": [],
                "calls": [],
                "writes": [],
                "reads": [],
                "return_paths": [],
                "derived_pointers": [],
                "temps": [],
                "truncated": False,
                "features": {},
            },
        ],
    }
    res = ff.build_module_facts(
        "mod",
        ["workspace/work/a_caller.c", "workspace/work/z_def.c"],
        "-Iworkspace/work",
        None,
        runner=_fake_dump_runner(doc),
    )
    assert "z_def.c#helper" in res["functions"]
    assert "foo.h#helper" not in res["functions"]
    assert res["functions"]["z_def.c#helper"]["file"] == "z_def.c"
    assert res["functions"]["z_def.c#helper"]["code_lines"] == [2, 3, 4]


@pytest.mark.integration
@pytest.mark.slow
def test_kernel_ast_selftest_passes_in_docker() -> None:
    require_docker_images(ANALYSIS_IMAGE)
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{ROOT / 'scripts'}:/opt/framac-pipeline/scripts:ro",
            "--entrypoint", "sh", ANALYSIS_IMAGE,
            "-c", "python3 /opt/framac-pipeline/scripts/kernel_ast.py selftest",
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, check=False,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["ok"] is True


@pytest.mark.integration
@pytest.mark.slow
def test_kernel_ast_dump_strict_compile_and_facts_in_docker() -> None:
    require_docker_images(ANALYSIS_IMAGE)
    probe = r"""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, "/opt/framac-pipeline/scripts")
import function_facts as ff
import kernel_ast

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    # 1. Strict compile: 0 warnings and 0 deprecation alerts (no -w -a, no -alert -deprecated).
    ml = root / "kernel_ast_dump.ml"
    shutil.copyfile("/opt/framac-pipeline/scripts/kernel_ast_dump.ml", ml)
    comp = subprocess.run(
        [
            "ocamlfind", "ocamlopt", "-shared",
            "-package", "frama-c.kernel",
            ml.name, "-o", "kernel_ast_dump.cmxs",
        ],
        cwd=root, capture_output=True, text=True, check=False,
    )
    assert comp.returncode == 0, comp.stdout + comp.stderr
    assert comp.stdout == "" and comp.stderr == "", f"warnings/alerts: {comp.stdout!r} {comp.stderr!r}"

    # 2. Two-file header-prototype loc, nested CompoundInit reads, variadic, and attribute stripping.
    work = root / "workspace" / "work"
    work.mkdir(parents=True)
    (work / "foo.h").write_text(
        "#ifndef FOO_H\n#define FOO_H\nint helper(int x);\n#endif\n",
        encoding="utf-8",
    )
    (work / "a_caller.c").write_text(
        '#include "foo.h"\n'
        "int caller(int n) {\n"
        "  return helper(n);\n"
        "}\n",
        encoding="utf-8",
    )
    (work / "z_def.c").write_text(
        '#include "foo.h"\n'
        "#include <stdarg.h>\n"
        "struct inner { int a; int b; };\n"
        "struct outer { struct inner pair; int extra; };\n"
        "typedef int __attribute__((__may_alias__)) aliased_int;\n"
        "int helper(int x) {\n"
        "  return x + 1;\n"
        "}\n"
        "int init_nested(const struct inner *src, const int *q) {\n"
        "  struct outer box = { { src->a, src->b }, *q };\n"
        "  return box.pair.a + box.pair.b + box.extra;\n"
        "}\n"
        "int log_sum(int n, ...) {\n"
        "  va_list ap;\n"
        "  va_start(ap, n);\n"
        "  int v = va_arg(ap, int);\n"
        "  va_end(ap);\n"
        "  return n + v;\n"
        "}\n"
        'int __attribute__((__visibility__("default"))) exported_fn(const aliased_int *p) {\n'
        "  return *p;\n"
        "}\n"
        'const aliased_int * __attribute__((__visibility__("default"))) ret_ptr(const aliased_int *p) {\n'
        "  return p;\n"
        "}\n",
        encoding="utf-8",
    )

    os.chdir(root)
    srcs = ["workspace/work/a_caller.c", "workspace/work/z_def.c"]
    raw = kernel_ast.dump_kernel_ast(srcs, cppflags="-Iworkspace/work", cwd=root)
    assert raw["status"] == "ok", raw
    by_name = {fn["name"]: fn for fn in raw["functions"]}

    # Header-prototyped definition loc points to z_def.c, not foo.h.
    hloc = kernel_ast.parse_location(by_name["helper"]["loc"])
    assert hloc["known"] and Path(hloc["file"]).name == "z_def.c", by_name["helper"]["loc"]

    # Nested CompoundInit reads capture both struct field reads and pointer deref.
    read_lvals = {r["lval"] for r in by_name["init_nested"]["reads"]}
    read_bases = {r["base"] for r in by_name["init_nested"]["reads"]}
    assert {"src", "q"} <= read_bases, by_name["init_nested"]["reads"]
    assert any("->a" in lv for lv in read_lvals) and any("->b" in lv for lv in read_lvals), read_lvals
    assert any("*q" in lv for lv in read_lvals), read_lvals

    # Variadic detection works even after Frama-C's Variadic plugin rewrites `...` to `__va_params`.
    assert by_name["log_sum"]["variadic"] is True
    assert by_name["helper"]["variadic"] is False

    # Return types and canonical pointees have no GCC attributes.
    assert by_name["exported_fn"]["return_type"] == "int"
    assert by_name["exported_fn"]["formals"][0]["pointee_canon"] == "int"
    assert "__attribute" not in by_name["ret_ptr"]["return_type"], by_name["ret_ptr"]["return_type"]
    assert "aliased_int" in by_name["ret_ptr"]["return_type"]
    assert by_name["ret_ptr"]["formals"][0]["pointee_canon"] == "int"

    # function_facts.build_module_facts keys `helper` under `z_def.c#helper`, never `foo.h#helper`.
    facts = ff.build_module_facts("m", srcs, "-Iworkspace/work", None)
    assert "z_def.c#helper" in facts["functions"], sorted(facts["functions"])
    assert "foo.h#helper" not in facts["functions"], sorted(facts["functions"])
    assert facts["functions"]["z_def.c#helper"]["file"] == "z_def.c"
    assert {"src", "q"} <= {r["root"] for r in facts["functions"]["z_def.c#init_nested"]["reads"]}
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
