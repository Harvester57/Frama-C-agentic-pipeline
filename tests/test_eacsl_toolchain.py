"""Tests for the E-ACSL toolchain contract (round 3: run-4 E-ACSL lessons learned)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import eacsl_toolchain as T
import fuzz_build
import ledger
import run_eacsl_fuzz as R
import sandbox_exec
from conftest import makefile_rule, makefile_rules
from framac_common import scan_undeclared_functions
from sandbox_exec import SandboxResult

REPO = Path(__file__).resolve().parent.parent
EACSL_MARKER_BYTES = b"\x7fELF...__e_acsl_assert...eacsl_store_block"


def _cp(cmd, rc=0, out="", err=""):
    return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr=err)


# ---------------------------------------------------------------------------
# WS1.2 passthrough normalizer
# ---------------------------------------------------------------------------


def test_normalizer_rewrites_g_and_joins_short_options():
    assert T.normalize_passthrough("-fsanitize=fuzzer -g -O1") == "-fsanitize=fuzzer -gline-tables-only -O1"
    assert T.normalize_passthrough("-I dir -D FOO=1 -l bsd -L /opt/lib") == "-Idir -DFOO=1 -lbsd -L/opt/lib"
    assert T.normalize_passthrough("-include stub.h -g3") == "-include stub.h -g3"


@pytest.mark.parametrize("value", ["-c", "-O1 -o out", "'-I/a b/c'", "-I 'a b'", "-I"])
def test_normalizer_rejects_unsafe_tokens(value):
    with pytest.raises(T.UnsafePassthroughError):
        T.normalize_passthrough(value)


# ---------------------------------------------------------------------------
# WS1.1 frontend / backend split
# ---------------------------------------------------------------------------


def test_flag_sets_keep_preprocessor_flags_on_frontend_only(tmp_path):
    stubs = tmp_path / "fc_stubs"
    stubs.mkdir()
    flags = T.build_eacsl_flag_sets(
        "-Isrc -include workspace/stubs/net.h -DFOO -std=gnu99 -fcommon",
        fuzzer=True,
        fc_stubs=stubs,
    )
    front, back = flags["frontend"].split(), flags["backend"].split()
    assert front[:2] == ["-D__FRAMAC_EACSL__", "-D_Float128=double"]
    stubs_flag = f"-I{stubs.as_posix()}"
    assert front.index(stubs_flag) < front.index("-Isrc"), "fc_stubs must precede target include dirs"
    assert f"{stubs.as_posix()}/fc_compat_types.h" in front
    assert "workspace/stubs/net.h" in front and "-DFOO" in front and "-std=gnu99" in front
    assert not any(t.startswith(("-I", "-D")) or t == "-include" for t in back)
    assert back[:2] == ["-fsanitize=fuzzer", "-gline-tables-only"]
    assert "-g" not in back and "-std=gnu99" in back


@pytest.mark.parametrize("std", ["-std=gnu90", "-std=c89", "-std=iso9899:1990", "-ansi"])
def test_flag_sets_never_compile_instrumented_code_before_c99(tmp_path, std):
    # A sidecar written before generate_harness.py dropped them (c-ares run-1) may still carry the
    # build's pre-C99 -std; Frama-C prints C99 `restrict`, which such a compile rejects.
    stubs = tmp_path / "fc_stubs"
    stubs.mkdir()
    flags = T.build_eacsl_flag_sets(f"-Isrc {std} -fcommon", fuzzer=True, fc_stubs=stubs)
    front, back = flags["frontend"].split(), flags["backend"].split()
    assert std not in front and std not in back
    assert T.EACSL_DEFAULT_STD in front and T.EACSL_DEFAULT_STD in back
    assert "-Isrc" in front and "-fcommon" in back


def test_flag_sets_default_to_gnu17_when_no_std_is_specified(tmp_path):
    # mpack run-4: e-acsl-gcc hardcodes -std=c99 in both stages, causing __STDC_VERSION__-gated
    # macros (_Alignof vs __alignof__) to disagree with WP/Eva unless overridden with gnu17.
    stubs = tmp_path / "fc_stubs"
    stubs.mkdir()
    flags = T.build_eacsl_flag_sets("-Isrc -DFOO=1", fuzzer=False, fc_stubs=stubs)
    front, back = flags["frontend"].split(), flags["backend"].split()
    assert T.EACSL_DEFAULT_STD == "-std=gnu17"
    assert front[-1] == T.EACSL_DEFAULT_STD
    assert T.EACSL_DEFAULT_STD in back


@pytest.mark.parametrize("std", ["-std=c99", "-std=gnu99", "-std=c11", "-std=gnu11", "-std=c17"])
def test_flag_sets_preserve_explicit_c99_plus_std_without_appending_default(tmp_path, std):
    stubs = tmp_path / "fc_stubs"
    stubs.mkdir()
    flags = T.build_eacsl_flag_sets(f"-Isrc {std}", fuzzer=True, fc_stubs=stubs)
    front, back = flags["frontend"].split(), flags["backend"].split()
    assert [t for t in front if t.startswith("-std=")] == [std]
    assert [t for t in back if t.startswith("-std=")] == [std]


def test_flag_sets_route_glibc_fp_classification_away_from_gcc_builtins(tmp_path):
    # QCBOR run-4: glibc expanded isnan to __builtin_isnan, Frama-C printed a K&R prototype for it,
    # and clang refused the instrumented file ("cannot redeclare builtin function").
    stubs = tmp_path / "fc_stubs"
    (stubs / T.EACSL_STUBS_SUBDIR).mkdir(parents=True)
    flags = T.build_eacsl_flag_sets("-Isrc -I/other", fc_stubs=stubs)
    front, back = flags["frontend"].split(), flags["backend"].split()
    assert "-D__SUPPORT_SNAN__" in front and "-D__SUPPORT_SNAN__" not in back
    shim = f"-I{stubs.as_posix()}/{T.EACSL_STUBS_SUBDIR}"
    assert front.index(shim) < front.index(f"-I{stubs.as_posix()}") < front.index("-Isrc")
    assert not any(t.startswith("-I") for t in back)
    # No shim directory (an older template tree): nothing to point at.
    bare = tmp_path / "bare"
    bare.mkdir()
    assert "/eacsl" not in T.build_eacsl_flag_sets("-Isrc", fc_stubs=bare)["frontend"]


def test_full_memory_tracking_drops_register_on_the_eacsl_frontend_only(tmp_path):
    # nettle arcfour.c: full tracking registers every local by address, and the kernel aborts on
    # `register uint8_t i, j;` ("Taking the address of a register variable").
    assert T.EACSL_FULL_MTRACKING_FLAG in T.EACSL_FC_EXTRA_FLAGS
    assert T.uses_full_mtracking(True) and not T.uses_full_mtracking(False)
    flags = T.build_eacsl_flag_sets("-Isrc -DFOO", fc_stubs=None, full_mtracking=True)
    front, back = flags["frontend"].split(), flags["backend"].split()
    assert "-Dregister=" in front and "-Dregister=" not in back
    assert front.index("-Dregister=") < front.index("-Isrc")
    assert "-Dregister=" not in T.build_eacsl_flag_sets("-Isrc", fc_stubs=None)["frontend"]
    assert "-Dregister=" not in T.EACSL_DEFINES  # preprocess_source and the legacy CLI never get it


def test_register_define_stays_in_the_eacsl_build():
    # Harness cppflags also feed Eva and WP: no harness generator, Make template or other phase adds it.
    files = [*(REPO / "scripts").glob("*.py"), *(REPO / "templates").rglob("*.*")]
    owners = sorted(p.name for p in files if p.is_file() and b"-Dregister=" in p.read_bytes())
    assert owners == ["eacsl_toolchain.py", "fuzz_build.py"]


def test_eacsl_math_shim_maps_type_generic_dispatch_and_signbit_for_eacsl_only():
    shim = REPO / "templates" / "fc_stubs" / T.EACSL_STUBS_SUBDIR / "math.h"
    text = shim.read_text(encoding="utf-8")
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith(("*", "/*")))
    assert code.lstrip().startswith("#include_next <math.h>")
    guarded = code.split("#if defined(__FRAMAC_EACSL__) && defined(__GLIBC__)", 1)[1]
    # _Generic over float / long double / default only: Frama-C sees _Float32 as float and the
    # frontend maps _Float128 to double, so glibc's own selection has duplicate types.
    assert "#define __MATH_TG(TG_ARG, FUNC, ARGS) _Generic((TG_ARG), float: FUNC##f ARGS" in guarded
    assert "_Float" not in guarded and "?" not in guarded
    assert "#define signbit(x) __MATH_TG((x), __signbit, (x))" in guarded
    assert "__builtin" not in guarded and "{" not in code  # macros only (fc_stubs README rule 1)


def test_flag_sets_reject_paths_with_spaces(tmp_path):
    with pytest.raises(T.UnsafePassthroughError):
        T.build_eacsl_flag_sets("-I '/my src'", fc_stubs=None)


# ---------------------------------------------------------------------------
# WS1 two-stage compile, binary selection and instrumentation invariant
# ---------------------------------------------------------------------------


class FakeEacslGcc:
    """Simulates e-acsl-gcc stages and records the calls."""

    def __init__(
        self,
        instrumented_text="int f(void) { return 0; }\n",
        instrumented=True,
        stage1_failures=None,
        stage2_failures=None,
    ):
        self.calls: list[list[str]] = []
        self.instrumented_text = instrumented_text
        self.instrumented = instrumented
        self.stage1_failures = list(stage1_failures or [])
        self.stage2_failures = list(stage2_failures or [])

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        if cmd[0] == "clang" and "-c" in cmd:
            Path(cmd[cmd.index("-o") + 1]).write_bytes(b"obj")
            return _cp(cmd)
        if "-C" in cmd:
            if self.stage2_failures:
                return _cp(cmd, 1, "", self.stage2_failures.pop(0))
            out = Path(cmd[cmd.index("-O") + 1])
            out.write_bytes(b"plain build")
            out.with_name(out.name + ".e-acsl").write_bytes(EACSL_MARKER_BYTES if self.instrumented else b"plain")
            return _cp(cmd)
        if self.stage1_failures:
            return _cp(cmd, 1, "", self.stage1_failures.pop(0))
        Path(cmd[cmd.index("-o") + 1]).write_text(self.instrumented_text, encoding="utf-8")
        return _cp(cmd)


@pytest.fixture
def modern_cli(monkeypatch):
    monkeypatch.setattr(fuzz_build, "_resolve_eacsl_gcc", lambda: ("e-acsl-gcc", True))
    monkeypatch.setattr(T.shutil, "which", lambda name: None)  # no clang preprocessing in unit tests


def _src(tmp_path):
    src = tmp_path / "mod.c"
    src.write_text("int entry(int x) { return x; }\n", encoding="utf-8")
    return src


def test_two_stage_compile_routes_flags_and_selects_instrumented_binary(tmp_path, modern_cli):
    fake = FakeEacslGcc()
    res = R.compile_eacsl_binary(
        [str(_src(tmp_path))],
        tmp_path / "out" / "fuzz_mod",
        cppflags="-Isrc -include stub.h",
        ldflags_extra="-lbsd",
        runner=fake,
    )
    assert res["returncode"] == 0, res
    stage1, stage2 = fake.calls
    assert "-E" in stage1 and "-e" not in stage1 and "-C" not in stage1
    # -n: instrument only. Without it e-acsl-gcc also links the original main-less harness and fails.
    # --no-constfold: prevent CIL constant folding from zero-folding block-scope static const arrays.
    assert stage1[1:3] == ["-n", "--no-constfold"]
    fc_flags = stage1[stage1.index("-F") + 1]
    assert "-e-acsl-full-mtracking" in fc_flags
    # Deprecated alias of -e-acsl-O-valid on Frama-C 34+, not of -e-acsl-O-print-values.
    assert "assert-print-data" not in fc_flags
    assert "-rte-initialized @all" in fc_flags and res["reduced_checks"] == []
    assert "-include stub.h" in stage1[stage1.index("-E") + 1]
    backend = stage2[stage2.index("-e") + 1]
    assert "-C" in stage2 and "-n" not in stage2 and "-E" not in stage2
    assert "-include" not in backend and "-I" not in backend.split()[0]
    assert " -g " not in f" {backend} " and "-gline-tables-only" in backend
    # Position-dependent (eacsl_toolchain.EACSL_NON_PIE_COMPILE/LINK): library-owned globals are copied in.
    assert stage2[stage2.index("-l") + 1] == "-fsanitize=fuzzer -lbsd -no-pie"
    assert backend.split()[-1] == "-fno-pie"
    # The runtime init hook is linked right before the instrumented file.
    assert stage2[-2].endswith("eacsl_runtime/fuzz_init.c") and res["init_hook"] == stage2[-2]
    assert stage2[-1].endswith("fuzz_mod.instrumented.c")
    assert res["binary"].endswith("fuzz_mod.e-acsl")
    assert res["undeclared_functions"] == []
    # Full tracking: `register` is dropped on the frontend only, and the build report says so.
    assert "-Dregister=" in stage1[stage1.index("-E") + 1].split() and "-Dregister=" not in backend.split()
    assert res["full_mtracking_defines"] == ["-Dregister="] and "-Dregister=" in res["frontend_flags"]
    assert "-Dregister=" in Path(res["compile_log"]).read_text(encoding="utf-8")
    assert "alignas_rewrites" not in res  # nothing to rewrite in this instrumented file
    # libc and format-string checks: --validate-format-strings also sets the runtime define at stage 2.
    for stage in (stage1, stage2):
        assert "--libc-replacements" in stage and "--validate-format-strings" in stage
        assert stage.index("--validate-format-strings") < stage.index("-G")  # options, not flag values
    assert res["check_options"] == ["--libc-replacements", "--validate-format-strings"]


def test_check_options_are_part_of_the_build_cache_key(tmp_path, modern_cli, monkeypatch):
    def material():
        return R._eacsl_cache_material(
            [str(_src(tmp_path))], tmp_path / "fuzz_mod", "gcc_x86_64", "-I.", "all", True, None, "", True, False, True
        )

    with_checks = material()
    assert with_checks is not None and with_checks["check_options"] == list(T.EACSL_GCC_CHECK_OPTIONS)
    monkeypatch.setattr(fuzz_build, "EACSL_GCC_CHECK_OPTIONS", ())
    assert material() != with_checks


def test_slice_defining_llvmfuzzerinitialize_is_refused(tmp_path, modern_cli):
    fake = FakeEacslGcc(instrumented_text="int LLVMFuzzerInitialize(int *argc, char ***argv)\n{\n  return 0;\n}\n")
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", runner=fake)
    assert res["returncode"] == 1 and res["reason"] == "eacsl_init_hook_conflict"
    assert len(fake.calls) == 1  # stage 2 never runs


def test_init_hook_detection_and_source():
    assert T.defines_fuzzer_initialize("int LLVMFuzzerInitialize(int *argc, char ***argv) {")
    assert not T.defines_fuzzer_initialize("int LLVMFuzzerInitialize(int *argc, char ***argv);")
    hook = T.resolve_fuzz_init_source().read_text(encoding="utf-8")
    assert "int LLVMFuzzerInitialize(int *argc, char ***argv)" in hook
    assert "__e_acsl_memory_init(argc, argv, sizeof(void *));" in hook
    assert "void __e_acsl_globals_init(void) __attribute__((weak));" in hook


WRAPPER_C = """\
int __gen_e_acsl_checksum(uint8_t const *buf, size_t len);

int checksum(uint8_t const *buf, size_t len)
{
  int __retres;
  __e_acsl_store_block((void *)(& __retres),4UL);
  __retres = 0;
  return __retres;
}

int __gen_e_acsl_checksum(uint8_t const *buf,
                          size_t len)
{
  int __retres;
  __e_acsl_store_block((void *)(& __retres),4UL);
  __retres = checksum(buf,
                      len);
  {
    int __gen_e_acsl_initialized_2;
    __gen_e_acsl_initialized_2 = __e_acsl_initialized((void *)(& __retres),sizeof(int));
  }
  return __retres;
}

void __gen_e_acsl_reset(int *p)
{
  reset(p);
  return;
}
"""


def test_contract_wrappers_mark_their_result_initialized():
    patched, n = T.mark_wrapper_results_initialized(WRAPPER_C)
    assert n == 1
    lines = patched.split("\n")
    i = lines.index("                      len);")
    assert lines[i + 1] == "  " + T.WRAPPER_RESULT_INIT  # right after the multi-line call, before any check
    assert patched.count(T.WRAPPER_RESULT_INIT) == 1  # not in the prototype, the user function or a void wrapper
    # Idempotent when run a second time or when upstream Frama-C already emits __e_acsl_initialize.
    assert T.mark_wrapper_results_initialized(patched) == (patched, 0)
    upstream_fixed = WRAPPER_C.replace(
        "                      len);\n",
        "                      len);\n  __e_acsl_initialize((void *)(& __retres),sizeof(int));\n",
    )
    assert T.mark_wrapper_results_initialized(upstream_fixed) == (upstream_fixed, 0)
    assert T.mark_wrapper_results_initialized("int f(void)\n{\n  int __retres;\n  __retres = 1;\n}\n") == (
        "int f(void)\n{\n  int __retres;\n  __retres = 1;\n}\n",
        0,
    )


def test_wrapper_patch_declares_the_runtime_function_frama_c_pruned():
    # No `__e_acsl_initialize` call of E-ACSL's own means no prototype, and Clang rejects the inserted call.
    patched, n = T.mark_wrapper_results_initialized(WRAPPER_C)
    lines = patched.split("\n")
    assert n == 1 and lines.count(T.WRAPPER_RESULT_INIT_DECL) == 1
    # At file scope: right before the wrapper definition, so after the prototype and ahead of the call.
    decl_at = lines.index(T.WRAPPER_RESULT_INIT_DECL)
    assert lines[decl_at + 2] == "int __gen_e_acsl_checksum(uint8_t const *buf,"
    assert decl_at < lines.index("  " + T.WRAPPER_RESULT_INIT)
    assert T.mark_wrapper_results_initialized(patched) == (patched, 0)
    # One declaration however many wrappers are patched.
    patched, n = T.mark_wrapper_results_initialized(WRAPPER_C + WRAPPER_C.replace("checksum", "other"))
    assert n == 2 and patched.split("\n").count(T.WRAPPER_RESULT_INIT_DECL) == 1
    # A prototype after the wrapper is too late for Clang: only one ahead of it counts.
    late = WRAPPER_C + "void __e_acsl_initialize(void *ptr,\n                         size_t size);\n"
    assert T.WRAPPER_RESULT_INIT_DECL in T.mark_wrapper_results_initialized(late)[0]


def test_wrapper_patch_keeps_frama_c_prototype_when_it_was_not_pruned():
    # Printed as Frama-C prints it, over two lines: such a slice only gets the call, as before.
    kept = (
        " __attribute__((__FC_BUILTIN__)) void __e_acsl_initialize(void *ptr,\n"
        "                                                          size_t size);\n\n" + WRAPPER_C
    )
    patched, n = T.mark_wrapper_results_initialized(kept)
    assert n == 1 and T.WRAPPER_RESULT_INIT in patched and T.WRAPPER_RESULT_INIT_DECL not in patched
    # A call is not a declaration, and nothing is declared when nothing is patched.
    upstream_fixed = WRAPPER_C.replace(
        "                      len);\n",
        "                      len);\n  __e_acsl_initialize((void *)(& __retres),sizeof(int));\n",
    )
    assert T.mark_wrapper_results_initialized(upstream_fixed) == (upstream_fixed, 0)
    assert T.WRAPPER_RESULT_INIT_DECL not in upstream_fixed


def test_the_build_patches_wrappers_only_when_uninitialized_reads_are_checked(tmp_path, modern_cli):
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", runner=FakeEacslGcc(WRAPPER_C))
    assert res["returncode"] == 0 and res["wrapper_result_inits"] == 1
    assert T.WRAPPER_RESULT_INIT in (tmp_path / "fuzz_mod.instrumented.c").read_text(encoding="utf-8")
    res = R.compile_eacsl_binary(
        [str(_src(tmp_path))], tmp_path / "plain_mod", rte_initialized=False, runner=FakeEacslGcc(WRAPPER_C)
    )
    assert "wrapper_result_inits" not in res
    assert T.WRAPPER_RESULT_INIT not in (tmp_path / "plain_mod.instrumented.c").read_text(encoding="utf-8")


# Shapes copied from Frama-C 35 output (QCBOR run-5 and a minimal by-value struct file).
FORMALS_PROTO = " __attribute__((__FC_BUILTIN__)) void __e_acsl_full_init(void *ptr);\n\n"
FORMALS_C = """\
void UsefulOutBuf_InsertUsefulBuf(UsefulOutBuf *pMe, UsefulBufC NewData,
                                  size_t uInsertionPos);

int f_struct(struct S s, int k)
{
  int __retres;
  __e_acsl_store_block((void *)(& __retres),4UL);
  {
    int __gen_e_acsl_initialized;
    __e_acsl_store_block((void *)(& k),4UL);
    __e_acsl_store_block((void *)(& s),16UL);
    __gen_e_acsl_initialized = __e_acsl_initialized((void *)(& s.len),
                                                    sizeof(unsigned long));
  }
  if (s.len > (unsigned long)3) {
    int k_copy;
    __e_acsl_store_block((void *)(& k_copy),4UL);
    __e_acsl_full_init((void *)(& __retres));
    __retres = k + 1;
  }
  return __retres;
}

void UsefulOutBuf_InsertUsefulBuf(UsefulOutBuf *pMe, UsefulBufC NewData,
                                  size_t uInsertionPos)
{
  int tmp;
  __e_acsl_store_block((void *)(& tmp),4UL);
  {
    int __gen_e_acsl_valid_read;
    __e_acsl_store_block((void *)(& uInsertionPos),8UL);
    __e_acsl_store_block((void *)(& NewData),16UL);
    __e_acsl_store_block((void *)(& pMe),8UL);
  }
  {
    size_t uInsertionPos;
    __e_acsl_store_block((void *)(& uInsertionPos),8UL);
  }
  return;
}

int apply(int (*cb)(int , char *), int x)
{
  __e_acsl_store_block((void *)(& x),4UL);
  __e_acsl_store_block((void *)(& cb),8UL);
  return (*cb)(x,(char *)0);
}

int no_formals(void)
{
  int s;
  __e_acsl_store_block((void *)(& s),4UL);
  return 0;
}
"""


def _full_init(name: str) -> str:
    return f"__e_acsl_full_init((void *)(& {name}));"


def test_formals_are_marked_initialized_right_after_their_registration():
    patched, n = T.mark_formals_initialized(FORMALS_PROTO + FORMALS_C)
    assert n == 7  # k, s, uInsertionPos, NewData, pMe, x, cb
    lines = patched.split("\n")
    for name in ("k", "s", "NewData", "pMe", "x", "cb"):
        i = lines.index(next(ln for ln in lines if f"__e_acsl_store_block((void *)(& {name})," in ln))
        assert lines[i + 1].strip() == _full_init(name)
    # Only the formal's own registration: not the shadowing local in a nested block.
    assert patched.count(_full_init("uInsertionPos")) == 1
    shadow = max(i for i, ln in enumerate(lines) if "store_block((void *)(& uInsertionPos)" in ln)
    assert _full_init("uInsertionPos") not in lines[shadow + 1]
    # Locals stay uninitialized until written: they are still checked.
    assert _full_init("k_copy") not in patched and _full_init("tmp") not in patched
    # `s` in no_formals is a local of a function without parameters.
    no_formals = patched[patched.index("int no_formals(void)") :]
    assert _full_init("s") not in no_formals
    # Frama-C kept the runtime prototype, so nothing is declared.
    assert lines.count(T.FORMAL_INIT_DECL) == 0


def test_formal_patch_is_idempotent_and_respects_an_upstream_fix():
    patched, n = T.mark_formals_initialized(FORMALS_PROTO + FORMALS_C)
    assert n and T.mark_formals_initialized(patched) == (patched, 0)
    upstream_fixed = FORMALS_C.replace(
        "    __e_acsl_store_block((void *)(& s),16UL);\n",
        "    __e_acsl_store_block((void *)(& s),16UL);\n    __e_acsl_full_init((void *)(& s));\n",
    )
    patched, n = T.mark_formals_initialized(FORMALS_PROTO + upstream_fixed)
    assert n == 6 and patched.count(_full_init("s")) == 1


def test_formal_patch_declares_the_runtime_function_frama_c_pruned():
    patched, n = T.mark_formals_initialized(FORMALS_C)
    lines = patched.split("\n")
    assert n == 7 and lines.count(T.FORMAL_INIT_DECL) == 1
    # At file scope, after the prototype and right before the first patched definition.
    decl_at = lines.index(T.FORMAL_INIT_DECL)
    assert lines[decl_at + 2] == "int f_struct(struct S s, int k)"
    assert T.mark_formals_initialized(patched) == (patched, 0)
    # A call is not a declaration; a definition without registered formals changes nothing.
    assert T.mark_formals_initialized("int f(void)\n{\n  return 0;\n}\n") == ("int f(void)\n{\n  return 0;\n}\n", 0)


@pytest.mark.parametrize(
    ("header", "formals"),
    [
        ("int f_struct(struct S s, int k)", ["s", "k"]),
        ("int UsefulBuf_Compare(UsefulBufC const UB1, UsefulBufC const UB2)", ["UB1", "UB2"]),
        (
            "void UsefulOutBuf_InsertUsefulBuf(UsefulOutBuf *pMe, UsefulBufC NewData,\n"
            "                                  size_t uInsertionPos)",
            ["pMe", "NewData", "uInsertionPos"],
        ),
        ("static uint64_t QCBOREncode_Private_BigNumberToUInt(UsefulBufC const BigNumber)", ["BigNumber"]),
        ("int apply(int (*cb)(int , char *), int x)", ["cb", "x"]),
        ("int (*get_cb(int k))(int )", ["k"]),
        ("UsefulBufC (*pick(UsefulBufC b))(int )", ["b"]),
        ("int __attribute__((__noinline__)) f(char const * restrict fmt, ...)", ["fmt"]),
        ("int sum(int n, int arr[4])", ["n", "arr"]),
        ("int no_formals(void)", []),
        ("int LLVMFuzzerTestOneInput(uint8_t const *data, size_t size)", ["data", "size"]),
    ],
)
def test_definition_formals(header, formals):
    assert T.definition_formals(header) == formals


def test_the_build_marks_formals_initialized_without_reducing_checks(tmp_path, modern_cli):
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", runner=FakeEacslGcc(FORMALS_C))
    assert res["returncode"] == 0 and res["formal_inits"] == 7 and res["reduced_checks"] == []
    text = (tmp_path / "fuzz_mod.instrumented.c").read_text(encoding="utf-8")
    assert _full_init("NewData") in text
    # Formals hold the caller's values whatever is checked: user contracts can read them too.
    res = R.compile_eacsl_binary(
        [str(_src(tmp_path))], tmp_path / "plain_mod", rte_initialized=False, runner=FakeEacslGcc(FORMALS_C)
    )
    assert res["formal_inits"] == 7 and res["reduced_checks"] == ["-no-rte-initialized"]


# What the Frama-C 35 printer makes of `alignas` (checked in framac-analysis): members get it after
# the declarator, which clang rejects; globals and locals get it before, which is valid C.
@pytest.mark.parametrize(
    ("printed", "expected"),
    [
        ("   uint64_t u64[2] _Alignas(16) ;", "   uint64_t u64[2] __attribute__((__aligned__(16))) ;"),
        (
            "   uint32_t keys[4 * (10 + 1)] _Alignas(16) ;",
            "   uint32_t keys[4 * (10 + 1)] __attribute__((__aligned__(16))) ;",
        ),
        ("   char c _Alignas(_Alignof(uint64_t)) ;", "   char c __attribute__((__aligned__(_Alignof(uint64_t)))) ;"),
        ("   int a _Alignas(2 * 16) ;", "   int a __attribute__((__aligned__(2 * 16))) ;"),
        ("   int (*fp)(int ) _Alignas(16) ;", "   int (*fp)(int ) __attribute__((__aligned__(16))) ;"),
        (
            "   uint64_t x _Alignas(16)  __attribute__((__unused__));",
            "   uint64_t x __attribute__((__aligned__(16)))  __attribute__((__unused__));",
        ),
        ("static unsigned char  _Alignas(32)gbuf[64];", None),
        ("int _Alignas(16) gx = 3;", None),
        ("  char  _Alignas(64)loc[8];", None),
        ("   int x  __attribute__((__aligned__(16)));", None),
    ],
)
def test_member_alignas_printed_after_the_declarator_becomes_an_aligned_attribute(printed, expected):
    text, count = T.rewrite_trailing_alignas(f"union blk {{\n{printed}\n}};\n")
    assert count == (expected is not None)
    assert text == f"union blk {{\n{expected or printed}\n}};\n"
    assert T.rewrite_trailing_alignas(text) == (text, 0)  # idempotent


ALIGNAS_C = """union nettle_block16 {
   uint8_t b[16] ;
   uint64_t u64[2] _Alignas(16) ;
};
struct aes128_ctx {
   uint32_t keys[4 * (10 + 1)] _Alignas(16) ;
};
int entry(int x)
{
  return x;
}
"""


def test_the_build_rewrites_member_alignas_and_counts_it(tmp_path, modern_cli):
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", runner=FakeEacslGcc(ALIGNAS_C))
    assert res["returncode"] == 0 and res["alignas_rewrites"] == 2
    text = (tmp_path / "fuzz_mod.instrumented.c").read_text(encoding="utf-8")
    assert "_Alignas" not in text and text.count("__attribute__((__aligned__(16)))") == 2
    assert "Rewrote 2 _Alignas(N)" in Path(res["compile_log"]).read_text(encoding="utf-8")


def test_rte_initialized_opt_out_is_recorded(tmp_path, modern_cli):
    fake = FakeEacslGcc()
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", rte_initialized=False, runner=fake)
    assert res["returncode"] == 0
    assert "-rte-initialized" not in fake.calls[0][fake.calls[0].index("-F") + 1]
    assert res["reduced_checks"] == ["-no-rte-initialized"]


def test_libc_checks_opt_out_drops_both_options_and_is_recorded(tmp_path, modern_cli):
    fake = FakeEacslGcc()
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", libc_checks=False, runner=fake)
    assert res["returncode"] == 0
    for stage in fake.calls:
        assert "--libc-replacements" not in stage and "--validate-format-strings" not in stage
    assert res["check_options"] == [] and res["reduced_checks"] == [T.EACSL_NO_LIBC_CHECKS]
    both = R.compile_eacsl_binary(
        [str(_src(tmp_path))], tmp_path / "both", rte_initialized=False, libc_checks=False, runner=FakeEacslGcc()
    )
    assert both["reduced_checks"] == ["-no-rte-initialized", T.EACSL_NO_LIBC_CHECKS]


def test_campaign_cli_threads_no_libc_checks(tmp_path, monkeypatch):
    seen = {}

    def fake_compile(*a, **k):
        seen.update(k)
        return {
            "engine": "eacsl",
            "returncode": 0,
            "binary": str(tmp_path / "fuzz_mod.e-acsl"),
            "reduced_checks": [T.EACSL_NO_LIBC_CHECKS],
        }

    monkeypatch.setattr(fuzz_build, "compile_eacsl_binary", fake_compile)
    monkeypatch.setattr(R, "run_fuzz_campaign", lambda *a, **k: {"status": "clean", "artifacts": []})
    monkeypatch.setattr(sys, "argv", _campaign_argv(tmp_path, "--no-libc-checks"))
    R.main()
    out = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert seen["libc_checks"] is False and seen["rte_initialized"] is True
    assert out["reduced_checks"] == [T.EACSL_NO_LIBC_CHECKS]


def test_variadic_opt_out_uses_the_kernel_option(tmp_path, modern_cli):
    fake = FakeEacslGcc()
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", variadic_translation=False, runner=fake)
    assert res["returncode"] == 0
    fc_flags = fake.calls[0][fake.calls[0].index("-F") + 1].split()
    # Frama-C 34+ moved Variadic into the kernel and rejects the plug-in spelling -variadic-no-translation.
    assert "-no-variadic-translation" in fc_flags and "-variadic-no-translation" not in fc_flags
    default = FakeEacslGcc()
    R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "default_mod", runner=default)
    assert "variadic" not in default.calls[0][default.calls[0].index("-F") + 1]


def test_campaign_cli_threads_no_rte_initialized(tmp_path, monkeypatch):
    seen = {}

    def fake_compile(*a, **k):
        seen.update(k)
        return {
            "engine": "eacsl",
            "returncode": 0,
            "binary": str(tmp_path / "fuzz_mod.e-acsl"),
            "reduced_checks": ["-no-rte-initialized"],
        }

    monkeypatch.setattr(fuzz_build, "compile_eacsl_binary", fake_compile)
    monkeypatch.setattr(R, "run_fuzz_campaign", lambda *a, **k: {"status": "clean", "artifacts": []})
    monkeypatch.setattr(sys, "argv", _campaign_argv(tmp_path, "--no-rte-initialized"))
    R.main()
    out = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert seen["rte_initialized"] is False and out["reduced_checks"] == ["-no-rte-initialized"]
    assert "reduced checks: -no-rte-initialized" in ledger.fuzz_engine_note(out)


def test_non_fuzzer_build_links_no_init_hook(tmp_path, modern_cli):
    fake = FakeEacslGcc()
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "prog", fuzzer_flag=False, runner=fake)
    assert res["returncode"] == 0 and "init_hook" not in res
    assert not any(a.endswith("fuzz_init.c") for a in fake.calls[-1])


def test_uninstrumented_binary_is_refused(tmp_path, modern_cli):
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", runner=FakeEacslGcc(instrumented=False))
    assert res["returncode"] != 0 and res["reason"] == "eacsl_binary_not_instrumented"


def test_unsafe_cppflags_never_reach_eacsl_gcc(tmp_path, modern_cli):
    fake = FakeEacslGcc()
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", cppflags="-Isrc -c", runner=fake)
    assert res["returncode"] == 2 and res["reason"] == "eacsl_argv_unsafe"
    assert fake.calls == []


def test_rte_select_retry_drops_unknown_functions(tmp_path, modern_cli):
    fake = FakeEacslGcc(stage1_failures=["[kernel] User Error: no function 'ghost'\n"])
    res = R.compile_eacsl_binary(
        [str(_src(tmp_path))], tmp_path / "fuzz_mod", functions=["entry", "ghost"], runner=fake
    )
    assert res["returncode"] == 0
    assert res["rte_select_dropped"] == ["ghost"]
    retry_flags = fake.calls[1][fake.calls[1].index("-F") + 1]
    assert "ghost" not in retry_flags and "-rte-select entry" in retry_flags


def test_variadic_fallbacks_are_linked_from_a_separate_object(tmp_path, modern_cli):
    instrumented = (
        "typedef unsigned int mode_t;\n"
        "int open_fallback_1(char const *filename, int flags, mode_t mode);\n"
        "int f(char const *p) { int __retres; __retres = open_fallback_1(p, 0, 0); return __retres; }\n"
        "int g(char const *p) { return open_fallback_1(p, 0, 0); }\n"
    )
    fake = FakeEacslGcc(
        instrumented_text=instrumented, stage2_failures=["/usr/bin/ld: x.o: undefined reference to `open_fallback_1'\n"]
    )
    out_bin = tmp_path / "fuzz_mod"
    res = R.compile_eacsl_binary([str(_src(tmp_path))], out_bin, runner=fake)
    assert res["returncode"] == 0, res
    assert res["variadic_fallbacks"] == [{"name": "open_fallback_1", "base": "open", "mode": "forward"}]
    gen = (tmp_path / "fuzz_mod_fallbacks" / "eacsl_fallbacks.c").read_text(encoding="utf-8")
    assert "#include <fcntl.h>" in gen
    assert (
        "int open_fallback_1(char const *filename, int flags, mode_t mode) "
        "{ FC_ERRNO_IN(); int r = open(filename, flags, mode); FC_ERRNO_OUT(); return r; }" in gen
    )
    final_stage2 = fake.calls[-1]
    assert final_stage2[final_stage2.index("-l") + 1].split()[-2].endswith("eacsl_fallbacks.o")
    # The instrumented source is never modified (fallback numbering stays stable).
    assert out_bin.with_suffix(".instrumented.c").read_text(encoding="utf-8") == instrumented


def test_legacy_cli_also_normalizes(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_build, "_resolve_eacsl_gcc", lambda: ("e-acsl-gcc.sh", False))
    monkeypatch.setattr(T.shutil, "which", lambda name: None)
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd)
        Path(cmd[cmd.index("-o") + 1]).write_bytes(EACSL_MARKER_BYTES)
        return _cp(cmd)

    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", runner=runner)
    assert res["returncode"] == 0
    cflag = next(a for a in calls[0] if a.startswith("--cflag="))
    assert " -g " not in f" {cflag[len('--cflag=') :]} "
    # The one-command CLI runs without full memory tracking, so `register` stays.
    assert "-Dregister=" not in cflag and "full_mtracking_defines" not in res


# ---------------------------------------------------------------------------
# WS2 fallback generation units
# ---------------------------------------------------------------------------


def test_fallback_generation_modes():
    fbs = T.find_variadic_fallbacks(
        "int ioctl_fallback_2(int, unsigned long);\n"
        "char *weird_fallback_1(char const *fmt);\n"
        "void logx_fallback_3(void);\n"
        "int open_fallback_9(char const *p, int f) { return 0; }\n"
    )
    assert [f["name"] for f in fbs] == ["ioctl_fallback_2", "logx_fallback_3", "weird_fallback_1"]
    src, records = T.generate_fallback_source(fbs)
    modes = {r["name"]: r["mode"] for r in records}
    assert modes == {"ioctl_fallback_2": "forward", "logx_fallback_3": "enosys", "weird_fallback_1": "enosys"}
    assert (
        "int ioctl_fallback_2(int a0, unsigned long a1) "
        "{ FC_ERRNO_IN(); int r = ioctl(a0, a1); FC_ERRNO_OUT(); return r; }" in src
    )
    assert "void *weird_fallback_1() { errno = ENOSYS; FC_ERRNO_OUT(); return 0; }" in src
    assert "void logx_fallback_3() { errno = ENOSYS; FC_ERRNO_OUT(); }" in src
    # The errno stub's global is weak: a slice that never includes <errno.h> still links.
    assert "extern int __fc_eacsl_errno __attribute__((weak));" in src
    forced_src, forced = T.generate_fallback_source(fbs, force_enosys=True)
    assert all(r["mode"] == "enosys" for r in forced) and "= ioctl(" not in forced_src


def test_link_and_frama_c_log_parsers():
    assert T.parse_undefined_fallbacks(
        "undefined reference to `open_fallback_1'\nundefined reference to 'open_fallback_1'"
    ) == ["open_fallback_1"]
    assert T.parse_missing_functions("no function 'a'\nfunction 'b' not found") == ["a", "b"]


def test_parse_undefined_fallbacks_accepts_va_named_helpers():
    """PB-6: Frama-C's Variadic translation also emits `<fn>_va_<N>` (e.g. snprintf_va_3)."""
    log = (
        "/usr/bin/ld: fuzz_transport.instrumented.c:841388: undefined reference to `snprintf_va_3'\n"
        "/usr/bin/ld: undefined reference to 'fcntl_fallback_2'\n"
    )
    assert T.parse_undefined_fallbacks(log) == ["snprintf_va_3", "fcntl_fallback_2"]


def test_find_variadic_fallbacks_accepts_va_names_and_trailing_format_comment():
    """PB-6: `_va_N` prototypes with a trailing `/* format attribute */` comment must be found."""
    instrumented = (
        "int snprintf_va_3(char * restrict __s, size_t __maxlen,\n"
        "                  char const * restrict __format, char *param0, int param1) /* format attribute */;\n"
        "int fprintf_va_1(void *stream, char const *fmt, int a0) /* format attribute */;\n"
        "int fcntl_fallback_2(int fd, int cmd, int arg);\n"
        # Defined in the instrumented source: not a fallback.
        "int snprintf_va_18(char *s, size_t n, char const *f) { return 0; }\n"
        # A call statement, not a declaration.
        "int caller(void) { return snprintf_va_3(0, 0, 0, 0, 0); }\n"
    )
    fbs = T.find_variadic_fallbacks(instrumented)
    by_name = {f["name"]: f for f in fbs}
    assert set(by_name) == {"snprintf_va_3", "fprintf_va_1", "fcntl_fallback_2"}
    s3 = by_name["snprintf_va_3"]
    assert s3["base"] == "snprintf" and s3["index"] == 3 and s3["ret"] == "int"
    assert s3["params"][0] == "char * restrict __s"
    assert len(s3["params"]) == 5


def test_generate_fallback_source_forwards_va_named_snprintf():
    """PB-6: a `_va_N` fallback for a mapped base (snprintf -> stdio.h) is forwarded, not ENOSYS."""
    fbs = T.find_variadic_fallbacks(
        "int snprintf_va_3(char * restrict __s, size_t __maxlen,\n"
        "                  char const * restrict __format, char *param0, int param1) /* format attribute */;\n"
    )
    assert [f["name"] for f in fbs] == ["snprintf_va_3"]
    src, records = T.generate_fallback_source(fbs)
    assert records == [{"name": "snprintf_va_3", "base": "snprintf", "mode": "forward"}]
    assert "#include <stdio.h>" in src
    assert (
        "int snprintf_va_3(char * restrict __s, size_t __maxlen, char const * restrict __format, "
        "char *param0, int param1) { FC_ERRNO_IN(); int r = snprintf(__s, __maxlen, __format, param0, param1); "
        "FC_ERRNO_OUT(); return r; }" in src
    )


# ---------------------------------------------------------------------------
# S5 errno shim: libc's errno reaches the fc_stubs/errno.h global
# ---------------------------------------------------------------------------

ERRNO_INSTRUMENTED = (
    "int __fc_eacsl_errno;\n"
    "extern  __attribute__((__nothrow__)) long strtol(char const * __restrict __nptr, char ** __restrict __endptr,\n"
    "                                                 int __base);\n"
    "extern ssize_t read(int __fd, void *__buf, size_t __nbytes);\n"
    "extern int close(int __fd);\n"
    "int f(char const *s, int fd, char *buf)\n"
    "{\n"
    "  long v;\n"
    "  ssize_t n;\n"
    "  __fc_eacsl_errno = 0;\n"
    "  v = strtol(s,(char **)0,10);\n"
    "  n = (ssize_t)read(fd,(void *)buf,(size_t)4);\n"
    "  return __fc_eacsl_errno;\n"
    "}\n"
)


def test_errno_shim_wraps_called_functions_only():
    # close is only declared, never called: no wrapper for it.
    assert T.find_errno_shim_calls(ERRNO_INSTRUMENTED) == ["strtol", "read"]
    # Without the stub's global (the slice never includes <errno.h>) nothing reads errno.
    assert T.find_errno_shim_calls(ERRNO_INSTRUMENTED.replace("__fc_eacsl_errno", "x")) == []
    assert T.find_errno_shim_calls("int __fc_eacsl_errno;\nvoid g(int fd) { close(fd); }\n") == ["close"]


def test_errno_shim_source_syncs_both_ways_and_checks_prototypes():
    src = T.generate_errno_shim_source(["strtol", "read"])
    assert "#include <stdlib.h>" in src and "#include <unistd.h>" in src
    assert "extern int __fc_eacsl_errno;" in src
    assert "extern __typeof__(strtol) __real_strtol;" in src
    body = src[src.index("long __wrap_strtol(") :]
    body = body[: body.index("}")]
    # The target's value goes to libc first (a successful call leaves errno alone), libc's comes back.
    assert body.index("errno = __fc_eacsl_errno;") < body.index("__real_strtol(a0, a1, a2)")
    assert body.index("__real_strtol(a0, a1, a2)") < body.index("__fc_eacsl_errno = errno;")
    # A table signature that drifts from the host prototype fails the -Werror compile.
    assert "static __typeof__(read) *const fc_errno_shim_check_read" in src
    assert all(len(f) == 4 and f[3].endswith(".h") for f in T.ERRNO_SHIM_FUNCTIONS)
    assert len({f[1] for f in T.ERRNO_SHIM_FUNCTIONS}) == len(T.ERRNO_SHIM_FUNCTIONS)


def test_errno_shim_is_linked_with_wrap_flags_and_recorded(tmp_path, modern_cli):
    fake = FakeEacslGcc(instrumented_text=ERRNO_INSTRUMENTED)
    out_bin = tmp_path / "fuzz_mod"
    res = R.compile_eacsl_binary([str(_src(tmp_path))], out_bin, runner=fake, use_cache=False)
    assert res["returncode"] == 0, res
    shim_obj = tmp_path / "fuzz_mod_errno_shim" / "eacsl_errno_shim.o"
    assert res["errno_shim"] == {
        "status": "built",
        "wrapped": ["strtol", "read"],
        "eacsl_effects": ["strtol", "read"],
        "object": str(shim_obj),
    }
    shim_compile = next(c for c in fake.calls if c[0] == "clang")
    assert "-Werror" in shim_compile
    link = fake.calls[-1][fake.calls[-1].index("-l") + 1].split()
    assert shim_obj.as_posix() in link and "-Wl,--wrap=strtol,--wrap=read" in link
    # The instrumented source is never modified.
    assert out_bin.with_suffix(".instrumented.c").read_text(encoding="utf-8") == ERRNO_INSTRUMENTED


def test_errno_shim_absent_or_failed(tmp_path, modern_cli):
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "a", runner=FakeEacslGcc(), use_cache=False)
    assert res["returncode"] == 0 and res["errno_shim"] is None

    class ShimFails(FakeEacslGcc):
        def __call__(self, cmd, **kwargs):
            if cmd[0] == "clang" and "-c" in cmd:
                self.calls.append(list(cmd))
                return _cp(cmd, 1, "", "error: conflicting types for '__wrap_read'")
            return super().__call__(cmd, **kwargs)

    fake = ShimFails(instrumented_text=ERRNO_INSTRUMENTED)
    res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "b", runner=fake, use_cache=False)
    # Not fatal, but recorded as a caveat: the target reads stale errno after these calls.
    assert res["returncode"] == 0
    assert res["errno_shim"] == {
        "status": "failed",
        "wrapped": [],
        "unsynced": ["strtol", "read"],
        "eacsl_effects_missing": ["strtol", "read"],
    }
    assert not any("--wrap" in a for a in fake.calls[-1])
    assert "errno shim not linked" in Path(res["compile_log"]).read_text(encoding="utf-8")
    # Both attempts ran: with the E-ACSL effects, then errno alone.
    assert sum(1 for c in fake.calls if c[0] == "clang" and "-c" in c) == 2


# ---------------------------------------------------------------------------
# S9 (F17): the libc shim tells the E-ACSL runtime what libc wrote or returned
# ---------------------------------------------------------------------------

EFFECTS_INSTRUMENTED = (
    "extern char *strerror(int __errnum);\n"
    "extern struct tm *gmtime(time_t const *__timer);\n"
    "int f(char const *s, int sv[2], struct sockaddr *a, socklen_t *l)\n"
    "{\n"
    "  char *e;\n"
    "  long v = strtol(s,& e,10);\n"
    "  socketpair(1,1,0,sv);\n"
    "  getsockname(sv[0],a,l);\n"
    '  fprintf(stderr,"%s",strerror(2));\n'
    "  gmtime((time_t const *)0);\n"
    "  return (int)v;\n"
    "}\n"
)


def _wrapper_body(src: str, name: str) -> str:
    start = src.index(f" __wrap_{name}(")
    return src[start : src.index("\n}\n", start)]


def test_effect_calls_need_no_errno_global():
    # No __fc_eacsl_errno: no errno sync, but every effect function called still gets a wrapper.
    assert T.find_errno_shim_calls(EFFECTS_INSTRUMENTED) == []
    assert T.find_eacsl_effect_calls(EFFECTS_INSTRUMENTED) == [
        "strtol",
        "getsockname",
        "socketpair",
        "strerror",
        "gmtime",
    ]


def test_effects_table_signatures_match_the_errno_table():
    errno_sigs = {f[1]: (f[0], f[2], f[3]) for f in T.ERRNO_SHIM_FUNCTIONS}
    for name, (ret, params, header, _pre, post, copy) in T.EACSL_LIBC_EFFECTS.items():
        assert header.endswith(".h") and (post or copy), name
        assert copy in (None, "string", "struct"), name
        if name in errno_sigs:
            assert errno_sigs[name] == (ret, params, header), name


def test_effect_wrappers_initialize_out_parameters_through_the_guard():
    src = T.generate_errno_shim_source([], T.find_eacsl_effect_calls(EFFECTS_INSTRUMENTED))
    # Runtime API, the readiness flag fuzz_init.c sets, and the tracked-memory guard.
    assert "void __e_acsl_initialize(void *ptr, size_t size);" in src
    assert "extern int __fc_eacsl_runtime_ready __attribute__((weak));" in src
    assert "__e_acsl_valid(fc_p, fc_n, fc_p, (void *)0)" in src
    # No errno sync when the slice does not read errno through the stub.
    assert "errno = __fc_eacsl_errno;" not in src
    strtol = _wrapper_body(src, "strtol")
    assert strtol.index("__real_strtol(a0, a1, a2)") < strtol.index("FC_INIT(a1, sizeof *a1);")
    gsn = _wrapper_body(src, "getsockname")
    # The length is in/out: the address is initialized for at most the caller's buffer size.
    assert gsn.index("socklen_t fc_in = a2 ? *a2 : 0;") < gsn.index("__real_getsockname(")
    assert "FC_INIT(a1, FC_MIN(fc_in, *a2))" in gsn and "if (r == 0 && a2)" in gsn
    assert "FC_INIT(a3, 2 * sizeof *a3);" in _wrapper_body(src, "socketpair")
    assert "static __typeof__(gmtime) *const fc_errno_shim_check_gmtime" in src


def test_scatter_reads_initialize_only_the_bytes_received():
    src = T.generate_errno_shim_source([], ["recvmsg", "readv"])
    assert "static __attribute__((unused)) void fc_init_iov(" in src
    rm = _wrapper_body(src, "recvmsg")
    # The in/out lengths are captured before the call; the iovec gets r bytes, the name and
    # control buffers at most what the caller offered.
    assert rm.index("socklen_t fc_name_in = a1 ? a1->msg_namelen : 0;") < rm.index("__real_recvmsg(")
    assert "fc_init_iov(a1->msg_iov, a1->msg_iovlen, r);" in rm
    assert "FC_INIT(a1->msg_name, FC_MIN(fc_name_in, a1->msg_namelen));" in rm
    assert "if (r > 0) fc_init_iov(a1, a2, r);" in _wrapper_body(src, "readv")
    # Effects stay off until fuzz_init.c says the runtime is up (absent flag: never).
    assert "#define FC_READY (&__fc_eacsl_runtime_ready && __fc_eacsl_runtime_ready)" in src


def test_returned_libc_storage_is_copied_into_a_registered_buffer():
    src = T.generate_errno_shim_source([], ["strerror", "gmtime"])
    se = _wrapper_body(src, "strerror")
    assert f"static char fc_strerror_buf[{T.EACSL_SHIM_STRING_MAX}];" in src
    # libc's own block lies outside the shadowed segments: never registered, never returned once ready.
    assert "__e_acsl_store_block(r" not in src
    assert "if (!r || !FC_READY) return r;" in se
    assert "fc_strerror_buf[fc_n - 1] = 0;" in se
    assert se.index("__e_acsl_store_block(fc_strerror_buf") < se.index("__e_acsl_initialize(fc_strerror_buf, fc_n);")
    assert se.rstrip().endswith("return fc_strerror_buf;")
    gm = _wrapper_body(src, "gmtime")
    assert "static struct tm fc_gmtime_buf;" in src
    assert "fc_gmtime_buf = *r;" in gm and gm.rstrip().endswith("return &fc_gmtime_buf;")


def test_one_wrapper_merges_errno_sync_and_effects():
    src = T.generate_errno_shim_source(["strtol"], ["strtol", "strerror"])
    assert src.count(" __wrap_strtol(") == 1 and "= __wrap_strtol;" in src
    body = _wrapper_body(src, "strtol")
    assert body.index("errno = __fc_eacsl_errno;") < body.index("__real_strtol(")
    assert body.index("__fc_eacsl_errno = errno;") < body.index("FC_INIT(a1, sizeof *a1);")
    assert "__wrap_strerror(" in src


def test_strlcpy_and_strlcat_mark_only_the_bytes_they_wrote():
    # libmodbus run-1 (2026-11-18): modbus_new_tcp fills ctx_tcp->ip with glibc's strlcpy
    # (HAVE_STRLCPY), which E-ACSL never sees; modbus_tcp_listen then failed \initialized(&ip[0]).
    call = "    ret_size = strlcpy(ctx_tcp->ip,ip,dest_size);\n    n = strlcat(buf,s,sizeof(buf));\n"
    assert T.find_eacsl_effect_calls(call) == ["strlcpy", "strlcat"]
    src = T.generate_errno_shim_source([], ["strlcpy", "strlcat"])
    cpy = _wrapper_body(src, "strlcpy")
    # r is strlen(src): min(r, size - 1) bytes plus the NUL, nothing when size is 0.
    assert cpy.index("__real_strlcpy(a0, a1, a2)") < cpy.index("if (a2) FC_INIT(a0, FC_MIN(r, a2 - 1) + 1);")
    cat = _wrapper_body(src, "strlcat")
    # The old length is read before the call overwrites its terminator; the bytes before it were
    # only read. Nothing is written when dst holds no NUL within size (r is then size + strlen(src)).
    assert cat.index("size_t fc_d = a2 ? strnlen(a0, a2) : 0;") < cat.index("__real_strlcat(a0, a1, a2)")
    assert "if (fc_d < a2) FC_INIT(a0 + fc_d, FC_MIN(r - fc_d, a2 - fc_d - 1) + 1);" in cat


def test_strlcpy_and_strlcat_shim_compiles_where_libc_does_not_declare_them():
    # glibc declares them from 2.38 only: the shim brings its own prototype, so an older libc
    # (or one hiding them) does not fail the -Werror shim and drop every other effect with it.
    src = T.generate_errno_shim_source([], ["strlcpy", "strlcat"])
    for name in ("strlcpy", "strlcat"):
        proto = f"size_t {name}(char *, const char *, size_t);"
        # Weak: a libc without the symbol and a static target fallback leave __real_ undefined.
        assert src.index(proto) < src.index(f"extern __typeof__({name}) __real_{name} __attribute__((weak));"), name
    other = T.generate_errno_shim_source([], ["strtol"])
    assert "long strtol(" not in other and "extern __typeof__(strtol) __real_strtol;" in other


def test_effects_only_shim_is_built_and_linked(tmp_path, modern_cli):
    fake = FakeEacslGcc(instrumented_text=EFFECTS_INSTRUMENTED)
    with pytest.warns(UserWarning, match=r"libc call\(s\) without errno shim: getsockname, socketpair, strtol"):
        res = R.compile_eacsl_binary([str(_src(tmp_path))], tmp_path / "fuzz_mod", runner=fake, use_cache=False)
    assert res["returncode"] == 0, res
    assert res["errno_shim"]["eacsl_effects"] == ["strtol", "getsockname", "socketpair", "strerror", "gmtime"]
    link = fake.calls[-1][fake.calls[-1].index("-l") + 1].split()
    assert "-Wl,--wrap=strtol,--wrap=getsockname,--wrap=socketpair,--wrap=strerror,--wrap=gmtime" in link


def test_effects_that_fail_to_compile_fall_back_to_errno_only(tmp_path):
    class EffectsFail:
        def __init__(self):
            self.sources: list[str] = []

        def __call__(self, cmd, **kwargs):
            text = Path(cmd[cmd.index("-c") + 4]).read_text(encoding="utf-8")
            self.sources.append(text)
            rc = 1 if "__e_acsl_initialize" in text else 0
            return _cp(cmd, rc, "", "error: conflicting types for '__wrap_gmtime'" if rc else "")

    instrumented = tmp_path / "x.instrumented.c"
    instrumented.write_text(ERRNO_INSTRUMENTED, encoding="utf-8")
    runner = EffectsFail()
    shim = T.build_errno_shim_object(instrumented, tmp_path / "shim", runner=runner)
    assert shim["status"] == "built" and shim["wrapped"] == ["strtol", "read"]
    assert shim["eacsl_effects"] == [] and "conflicting types" in shim["effects_error"]
    assert len(runner.sources) == 2 and "__e_acsl_initialize" not in runner.sources[1]


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("clang") is None,
    reason="needs clang and glibc headers (inside the image)",
)
def test_every_shim_wrapper_compiles_against_the_host_libc(tmp_path):
    """One prototype that drifts from glibc fails the whole -Werror shim, so compile all of them."""
    names = [f[1] for f in T.ERRNO_SHIM_FUNCTIONS]
    for errno_names in (names, []):
        src = tmp_path / f"shim_{len(errno_names)}.c"
        src.write_text(
            T.generate_errno_shim_source(errno_names, list(T.EACSL_LIBC_EFFECTS)), encoding="utf-8", newline="\n"
        )
        proc = subprocess.run(
            ["clang", "-c", "-O1", "-Werror", "-std=gnu17", str(src), "-o", str(src.with_suffix(".o"))],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 0, proc.stderr[-4000:]
    # A libc that does not declare strlcpy/strlcat (glibc < 2.38; here hidden by strict POSIX).
    src = tmp_path / "shim_no_strlcpy.c"
    text = T.generate_errno_shim_source([], ["strlcpy", "strlcat"])
    src.write_text(
        text.replace("#define _GNU_SOURCE 1\n", "#define _POSIX_C_SOURCE 200809L\n"), encoding="utf-8", newline="\n"
    )
    proc = subprocess.run(
        ["clang", "-c", "-O1", "-Werror", "-std=gnu17", str(src), "-o", str(src.with_suffix(".o"))],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr[-4000:]


def test_va_list_initialized_checks_are_skipped_and_others_kept():
    text = (
        "      __gen_e_acsl_initialized_16 = __e_acsl_initialized((void *)(& ap),\n"
        "                                                         sizeof(va_list));\n"
        "      __gen_e_acsl_initialized_17 = __e_acsl_initialized((void *)(& st->args),sizeof(__builtin_va_list));\n"
        "      __gen_e_acsl_initialized_18 = __e_acsl_initialized((void *)(& x),sizeof(int));\n"
    )
    out, n = T.skip_va_list_initialized_checks(text)
    assert n == 2
    assert "__gen_e_acsl_initialized_16 = 1 /* ap: va_start/va_copy are not instrumented */;" in out
    assert "__gen_e_acsl_initialized_17 = 1 /* st->args:" in out
    assert "__e_acsl_initialized((void *)(& x),sizeof(int));" in out
    assert T.skip_va_list_initialized_checks(out) == (out, 0)


def test_fuzz_init_sets_the_runtime_ready_flag_after_initialization():
    text = T.resolve_fuzz_init_source().read_text(encoding="utf-8")
    # The preinit entry and LLVMFuzzerInitialize both go through fc_eacsl_runtime_init.
    body = text[text.index("static void fc_eacsl_runtime_init(") :]
    assert "fc_eacsl_runtime_init(argc, argv);" in text[text.index("int LLVMFuzzerInitialize(") :]
    assert "int __fc_eacsl_runtime_ready;" in text
    assert body.index("__e_acsl_memory_init(") < body.index("__fc_eacsl_runtime_ready = 1;")


# ---------------------------------------------------------------------------
# WS5 preprocessed function discovery
# ---------------------------------------------------------------------------


def test_discovery_uses_preprocessed_source(tmp_path, monkeypatch):
    src = tmp_path / "mod.c"
    src.write_text("#if 0\nint disabled(void) { return 1; }\n#endif\nint live(void) { return 0; }\n", encoding="utf-8")
    pre = (
        '# 1 "/usr/include/hdr.h"\nstatic int from_header(void) { return 2; }\n'
        f'# 1 "{src.as_posix()}"\n\n\n\nint live(void) {{ return 0; }}\n'
    )
    monkeypatch.setattr(T.shutil, "which", lambda name: "clang")
    fns = R._discover_slice_functions([str(src)], cppflags="-I.", runner=lambda cmd, **kw: _cp(cmd, 0, pre))
    assert fns == ["live"]
    # Without clang, raw scanning is the fallback.
    monkeypatch.setattr(T.shutil, "which", lambda name: None)
    assert R._discover_slice_functions([str(src)], cppflags="-I.") == sorted(["disabled", "live"])


# ---------------------------------------------------------------------------
# WS6 failure attribution
# ---------------------------------------------------------------------------

SEGMENT_LOG = (
    "Use of invalid address 0x7ffd1234 in unsafe_initialize\n"
    "    #0 0x1 in __e_acsl_store_block /opt/frama-c/share/frama-c/e-acsl/rtl.c:10:3\n"
    "    #1 0x2 in UpdateSyncMem /framac-run/workspace/work/src/LibPtfCom/SyncMem.c:292:9\n"
)


def test_segment_model_message_is_parsed_and_runtime_frames_skipped():
    f = R.parse_eacsl_failure(SEGMENT_LOG)
    assert f is not None
    assert f["function"] == "UpdateSyncMem" and f["line"] == 292 and f["kind"] == "eacsl_runtime_error"
    assert not R.needs_attribution(f)
    bare = R.parse_eacsl_failure("Use of invalid address 0x7ffd1234 in unsafe_initialize\n")
    assert bare is not None and bare["function"] == "unknown_function" and R.needs_attribution(bare)
    assert R.needs_attribution(None)


# libmnl nlmsg harness, Frama-C 34.0~beta, --libc-replacements (2026-11-14), shortened: LIBMNL-01 at seed replay.
LIBC_DEADLY_SIGNAL_LOG = (
    "INFO: seed corpus: files: 1212 min: 1b max: 1583b total: 575353b rss: 51Mb\n"
    "memcpy: overlapping memory areas\n"
    "==100== ERROR: libFuzzer: deadly signal\n"
    "    #0 0x6018f9ae9798 in __sanitizer_print_stack_trace (/t/lf.e-acsl+0x7f798) (BuildId: 4cb0)\n"
    "    #1 0x6018f9abc36c in fuzzer::PrintStackTrace() (/t/lf.e-acsl+0x5236c) (BuildId: 4cb0)\n"
    "    #2 0x6018f9aa12e7 in fuzzer::Fuzzer::CrashCallback() (/t/lf.e-acsl+0x372e7) (BuildId: 4cb0)\n"
    "    #3 0x742602c1bd6f  (/lib/x86_64-linux-gnu/libc.so.6+0x3fd6f) (BuildId: 5e5b)\n"
    "    #5 0x742602c1bc41 in raise (/lib/x86_64-linux-gnu/libc.so.6+0x3fc41) (BuildId: 5e5b)\n"
    "    #6 0x6018f9b22cf2 in raise_abort /home/opam/.opam/5.5/bin/../share/frama-c/share/e-acsl/internals/e_acsl_private_assert.c:26:3\n"
    "    #7 0x6018f9b22cf2 in private_abort_fail /home/opam/.opam/5.5/bin/../share/frama-c/share/e-acsl/internals/e_acsl_private_assert.c:43:3\n"
    "    #8 0x6018f9b368f6 in validate_overlapping_spaces /home/opam/.opam/5.5/bin/../share/frama-c/share/e-acsl/libc_replacements/e_acsl_string.c:126:5\n"
    "    #9 0x6018f9b368f6 in __e_acsl_builtin_memcpy /home/opam/.opam/5.5/bin/../share/frama-c/share/e-acsl/libc_replacements/e_acsl_string.c:224:3\n"
    "    #10 0x6018f9b0b594 in mnl_nlmsg_batch_reset /t/lf.inst.c:24714:5\n"
    "    #11 0x6018f9b206fb in ext_nlmsg_batch /t/lf.inst.c:37462:11\n"
    "    #13 0x6018f9b1ab15 in LLVMFuzzerTestOneInput /t/lf.inst.c:38877:3\n"
    "    #14 0x6018f9aa29ea in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/t/lf.e-acsl+0x389ea)\n"
    "SUMMARY: libFuzzer: deadly signal\n"
)


def test_libc_replacement_report_is_parsed_with_its_caller():
    f = R.parse_runtime_failure(LIBC_DEADLY_SIGNAL_LOG)
    assert f is not None
    assert f["function"] == "mnl_nlmsg_batch_reset"  # not `fuzzer`, `raise` or an E-ACSL runtime frame
    assert f["kind"] == "eacsl_libc_error" and f["alarm_kind"] == "separation" and f["is_rte"]
    assert f["predicate"] == "memcpy: overlapping memory areas"
    assert f["instrumented_location"] == "/t/lf.inst.c:24714"
    # The line is in the instrumented file: no source location, so the sanitizer replay is asked for one.
    assert f["file"] == "unknown" and f["line"] == 0 and R.needs_attribution(f)
    verdict = R.classify_guardrail(-6, False, LIBC_DEADLY_SIGNAL_LOG)
    assert verdict["status"] == "code_fault"  # a libc misuse is not evidence against a contract


@pytest.mark.parametrize(
    ("line", "alarm", "kind", "predicate"),
    [
        (
            "memcpy: insufficient space in destination space , at least 16 bytes required",
            "mem_access",
            "eacsl_libc_error",
            "memcpy: insufficient space in destination space",
        ),
        (
            "strlen: input string not NUL-terminated",
            "valid_string",
            "eacsl_libc_error",
            "strlen: input string not NUL-terminated",
        ),
        # strncpy(d, strerror(e), n): libc's buffer is untracked (a false alarm, see --no-libc-checks).
        (
            "strncpy: source string string unallocated",
            "mem_access",
            "eacsl_libc_error",
            "strncpy: source string string unallocated",
        ),
        (
            "strcat: insufficient space in destination string, available: 8 bytes, requires at least 12 bytes",
            "mem_access",
            "eacsl_libc_error",
            "strcat: insufficient space in destination string",
        ),
        (
            "printf: directive 1 ('%s') expects argument of type 'char*' but the corresponding argument has type 'long'",
            None,
            "eacsl_format_error",
            "printf: directive expects argument of type 'char*' but the corresponding argument has type 'long'",
        ),
        (
            'printf: directive 1 (%s) in format "%s%s%s%n" has no argument',
            None,
            "eacsl_format_error",
            "printf: directive in format has no argument",
        ),
        (
            "Format error: illegal format specifier 'y'",
            None,
            "eacsl_format_error",
            "Format error: illegal format specifier …",
        ),
        (
            "snprintf: unterminated string in directive 2 ('%s')",
            "valid_string",
            "eacsl_format_error",
            "snprintf: unterminated string in a directive",
        ),
    ],
)
def test_libc_and_format_reports_map_to_stable_predicates(line, alarm, kind, predicate):
    f = R.parse_eacsl_failure(f"out\n{line}\nAborted\n")
    assert f is not None and (f["alarm_kind"], f["kind"], f["predicate"]) == (alarm, kind, predicate)
    assert f["message"] == line and f["function"] == "unknown_function"  # no stack, no caller


def test_libc_report_predicate_ignores_input_dependent_parts():
    def fp(line):
        f = R.parse_eacsl_failure(line + "\n")
        assert f is not None
        return ledger.make_fingerprint(f["file"], f["function"], f["alarm_kind"] or f["kind"], f["predicate"])

    assert fp('printf: directive 1 (%s) in format "%s%n" has no argument') == fp(
        'printf: directive 3 (%x) in format "AAAA%x%x%x" has no argument'
    )
    assert fp("memcpy: insufficient space in destination space , at least 16 bytes required") == fp(
        "memcpy: insufficient space in destination space , at least 4096 bytes required"
    )


def test_target_output_mid_line_is_not_a_libc_report():
    assert R.parse_eacsl_failure("log: got 'memcpy: overlapping memory areas' from peer\n") is None
    assert R.parse_eacsl_failure("note: string unallocated in cache\n") is None


def test_segment_report_in_a_deadly_signal_stack_skips_libfuzzer_frames():
    text = "Use of invalid address 0x1 in unsafe_initialize\n" + LIBC_DEADLY_SIGNAL_LOG.split("\n", 2)[2]
    f = R.parse_eacsl_failure(text)
    assert f is not None and f["kind"] == "eacsl_runtime_error" and f["function"] != "fuzzer"


def test_differential_replay_attributes_unlocated_eacsl_crash(tmp_path, monkeypatch):
    eacsl_bin = tmp_path / "fuzz.e-acsl"
    eacsl_bin.write_bytes(EACSL_MARKER_BYTES)
    san_bin = tmp_path / "fuzz.sanreplay"
    san_bin.write_bytes(b"san")
    artifacts = tmp_path / "artifacts"
    ubsan = (
        "src/LibPtfCom/PtfMsg.c:91:28: runtime error: signed integer overflow: 2147483640 + 100 cannot be represented in type 'int'\n"
        "    #0 0x5 in CheckMessageValidity /framac-run/workspace/work/src/LibPtfCom/PtfMsg.c:91:28\n"
    )

    def fake_run(cmd, writable, timeout_s, cwd=None, limits=None, extra_env=None):
        if "-runs=1" in cmd:
            out = ubsan if cmd[0].endswith("sanreplay") else "Use of invalid address 0x1 in unsafe_initialize\n"
            return SandboxResult(1, "", out, False, "rlimits", list(cmd))
        (artifacts / "crash-abc").write_bytes(b"FC33")
        return SandboxResult(1, "", "==1== ERROR: libFuzzer: deadly signal\n", False, "rlimits", list(cmd))

    monkeypatch.setattr(sandbox_exec, "run_sandboxed", fake_run)
    built = []

    def builder():
        built.append(1)
        return san_bin

    res = R.run_fuzz_campaign(eacsl_bin, tmp_path / "corpus", artifacts, attribution_builder=builder)
    art = res["artifacts"][0]
    assert res["status"] == "crash_found"
    assert art["failure_source"] == "sanitizer_replay"
    assert art["failure"]["function"] == "CheckMessageValidity" and art["fingerprint"]
    assert art["attribution"]["source"] == "sanitizer_replay"
    assert built == [1]


def test_guardrail_refuses_uninstrumented_binary(tmp_path):
    plain = tmp_path / "plain_bin"
    plain.write_bytes(b"\x7fELF plain")
    res = R.run_guardrail_check(plain, tmp_path / "corpus", tmp_path / "scratch")
    assert res["status"] == "guardrail_error" and "not E-ACSL-instrumented" in res["reason"]


# ---------------------------------------------------------------------------
# main(): binary threading, fallback reason, selftest gating
# ---------------------------------------------------------------------------


def _campaign_argv(tmp_path, *extra):
    return [
        "run_eacsl_fuzz.py",
        "campaign",
        "--sources",
        "mod.c",
        "--out-bin",
        str(tmp_path / "fuzz_mod"),
        "--corpus-dir",
        str(tmp_path / "corpus"),
        "--artifacts-dir",
        str(tmp_path / "artifacts"),
        "--out-json",
        str(tmp_path / "out.json"),
        "--selftest-json",
        str(tmp_path / "selftest.json"),
        *extra,
    ]


def test_main_fuzzes_the_instrumented_binary(tmp_path, monkeypatch):
    seen = {}
    instrumented = tmp_path / "fuzz_mod.e-acsl"
    monkeypatch.setattr(
        fuzz_build,
        "compile_eacsl_binary",
        lambda *a, **k: {"engine": "eacsl", "returncode": 0, "binary": str(instrumented)},
    )

    def fake_campaign(binary, *a, **k):
        seen["binary"] = binary
        seen["builder"] = k.get("attribution_builder")
        return {"status": "clean", "artifacts": []}

    monkeypatch.setattr(R, "run_fuzz_campaign", fake_campaign)
    monkeypatch.setattr(sys, "argv", _campaign_argv(tmp_path))
    assert R.main() == 0
    assert seen["binary"] == instrumented and callable(seen["builder"])
    out = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert out["engine_used"] == "eacsl" and "engine_fallback_reason" not in out


def test_main_records_engine_fallback_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(
        fuzz_build,
        "compile_eacsl_binary",
        lambda *a, **k: {"engine": "eacsl", "returncode": 1, "reason": "eacsl_binary_not_instrumented"},
    )
    monkeypatch.setattr(
        fuzz_build,
        "compile_sanitizer_binary",
        lambda *a, **k: {"engine": "sanitizers", "returncode": 0, "binary": str(tmp_path / "fuzz_mod")},
    )
    monkeypatch.setattr(
        R,
        "run_fuzz_campaign",
        lambda binary, *a, **k: {"status": "clean", "artifacts": [], "builder": k.get("attribution_builder")},
    )
    monkeypatch.setenv("FRAMAC_FUZZ_EXPLORE_JUDGE", "off")
    monkeypatch.setattr(sys, "argv", _campaign_argv(tmp_path))
    R.main()
    out = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert out["engine_used"] == "sanitizers"
    assert out["engine_fallback_reason"] == "eacsl_binary_not_instrumented"
    assert out["builder"] is None  # no differential replay for a sanitizer-only campaign


def test_failed_selftest_skips_eacsl_for_same_version(tmp_path, monkeypatch):
    monkeypatch.setenv("FRAMAC_FUZZ_EXPLORE_JUDGE", "off")
    st = tmp_path / "selftest.json"
    st.write_text(
        json.dumps(
            {
                "ok": False,
                "frama_c_version": "33.0 (Arsenic)",
                "checks": {"compiled": True, "instrumented_binary": False, "attributes_line": False},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(fuzz_build, "framac_version", lambda runner=None: "33.0 (Arsenic)")
    assert R.selftest_blocks_eacsl(st) == "eacsl_selftest_failed: instrumented_binary"
    monkeypatch.setattr(fuzz_build, "framac_version", lambda runner=None: "34.0")
    assert R.selftest_blocks_eacsl(st) is None
    assert R.selftest_blocks_eacsl(tmp_path / "missing.json") is None

    monkeypatch.setattr(fuzz_build, "framac_version", lambda runner=None: "33.0 (Arsenic)")
    called = []
    monkeypatch.setattr(fuzz_build, "compile_eacsl_binary", lambda *a, **k: called.append(1))
    monkeypatch.setattr(
        fuzz_build, "compile_sanitizer_binary", lambda *a, **k: {"engine": "sanitizers", "returncode": 0, "binary": "b"}
    )
    monkeypatch.setattr(R, "run_fuzz_campaign", lambda *a, **k: {"status": "clean", "artifacts": []})
    monkeypatch.setattr(sys, "argv", _campaign_argv(tmp_path))
    R.main()
    out = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert called == [] and out["engine_fallback_reason"].startswith("eacsl_selftest_failed")


def test_selftest_with_fake_toolchain(tmp_path, modern_cli, monkeypatch):
    monkeypatch.setattr(fuzz_build, "framac_version", lambda runner=None: "33.0")
    canary = R.resolve_canary_source()
    expected = next(
        i for i, ln in enumerate(canary.read_text(encoding="utf-8").splitlines(), 1) if "/* CANARY_OOB */" in ln
    )
    assert (
        "heap[len] = 0;" in canary.read_text(encoding="utf-8").splitlines()[expected - 1]
    )  # the statement, not the header

    def fake_replay(binary, artifact, scratch, timeout_s=60):
        data = Path(artifact).read_bytes()
        if data == R.CANARY_BENIGN_INPUT:
            return {"reproduced": False, "failure": None}
        if data == R.CANARY_UNINIT_INPUT:
            return {
                "reproduced": True,
                "failure": {"file": "canary.c", "line": 47, "function": "canary_pick", "alarm_kind": "initialization"},
            }
        return {
            "reproduced": True,
            "failure": {"file": "canary.c", "line": expected, "function": "canary_process", "alarm_kind": "mem_access"},
        }

    res = R.run_selftest(tmp_path / "st", runner=FakeEacslGcc(), replay=fake_replay)
    assert res["ok"] and all(res["checks"].values()) and res["warnings"] == []
    assert res["compile"]["init_hook"].endswith("fuzz_init.c")
    bad = R.run_selftest(tmp_path / "st2", runner=FakeEacslGcc(instrumented=False), replay=fake_replay)
    assert not bad["ok"] and not bad["checks"]["instrumented_binary"]

    # A binary that fails on every input (uninitialized runtime, false alarms) must not pass.
    def crash_on_everything(binary, artifact, scratch, timeout_s=60):
        return {"reproduced": True, "failure": None, "log_tail": "SEGV in shadow_alloca"}

    crashy = R.run_selftest(tmp_path / "st3", runner=FakeEacslGcc(), replay=crash_on_everything)
    assert crashy["checks"]["detects_overflow"] and not crashy["checks"]["benign_input_clean"]
    assert not crashy["ok"] and crashy["benign_failure"] == "SEGV in shadow_alloca"
    assert not crashy["checks"]["detects_uninitialized"]  # a crash is not an initialization report

    # A build without initialization checks misses the canary's uninitialized read.
    def no_init_checks(binary, artifact, scratch, timeout_s=60):
        if Path(artifact).read_bytes() in (R.CANARY_BENIGN_INPUT, R.CANARY_UNINIT_INPUT):
            return {"reproduced": False, "failure": None}
        return fake_replay(binary, artifact, scratch)

    blind = R.run_selftest(tmp_path / "st4", runner=FakeEacslGcc(), replay=no_init_checks)
    assert not blind["ok"] and not blind["checks"]["detects_uninitialized"] and blind["checks"]["detects_overflow"]

    # Unmarked formals: every input stops at the by-value struct read, before the canary's own bugs.
    def formal_artifact(binary, artifact, scratch, timeout_s=60):
        return {
            "reproduced": True,
            "failure": {"file": "canary.c", "line": 51, "function": "canary_span_len", "alarm_kind": "initialization"},
        }

    unmarked = R.run_selftest(tmp_path / "st5", runner=FakeEacslGcc(), replay=formal_artifact)
    assert not unmarked["ok"] and not unmarked["checks"]["benign_input_clean"]
    assert not unmarked["checks"]["detects_uninitialized"]  # an alarm in another function is not the canary's


@pytest.mark.parametrize(
    ("flag", "clean"),
    [
        ("-e-acsl-gmp-only", False),  # Frama-C up to 33
        ("-e-acsl-O-gmp-only", False),  # Frama-C 34
        ("-e-acsl-O-no-gmp-only", True),
        ("-e-acsl-no-gmp-only", True),
    ],
)
def test_selftest_sees_gmp_only_in_both_spellings(tmp_path, modern_cli, monkeypatch, flag, clean):
    monkeypatch.setattr(fuzz_build, "framac_version", lambda runner=None: "34.0")
    fake = FakeEacslGcc()

    def traced(cmd, **kwargs):
        res = fake(cmd, **kwargs)
        if cmd[0] == "e-acsl-gcc" and "-n" in cmd:
            res.stdout = f"+ frama-c -no-frama-c-stdlib canary.c -e-acsl {flag} -then-last -print\n"
        return res

    def quiet_replay(binary, artifact, scratch, timeout_s=60):
        return {"reproduced": False, "failure": None}

    res = R.run_selftest(tmp_path / "st", runner=traced, replay=quiet_replay)
    assert flag in Path(res["compile"]["compile_log"]).read_text(encoding="utf-8")
    assert res["checks"]["no_gmp_only"] is clean


# ---------------------------------------------------------------------------
# WS3 header environment, stubs, canary, undeclared functions
# ---------------------------------------------------------------------------


def _strip_c_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def test_compat_header_is_empty_outside_framac_and_uses_glibc_in_host_mode():
    text = _strip_c_comments((REPO / "templates/fc_stubs/fc_compat_types.h").read_text(encoding="utf-8"))
    head, _, body = text.partition("#if defined(__FRAMAC__)")
    assert body, "all content must be guarded by __FRAMAC__"
    assert "typedef" not in head and "#include" not in head
    eacsl_branch = body.split("#if defined(__FRAMAC_EACSL__)", 1)[1].split("#else", 1)[0]
    assert "#include <sys/types.h>" in eacsl_branch and "typedef" not in eacsl_branch
    assert "typedef __INT64_TYPE__ __int64_t;" in body and "typedef unsigned short u_short;" in body


def test_json_stub_completes_opaque_handles_and_declares_from_fd():
    text = (REPO / "templates/fc_stubs/json-c/json.h").read_text(encoding="utf-8")
    assert "json_object *json_object_from_fd(int fd);" in text
    for name in ("json_object", "array_list", "lh_table"):
        assert f"struct {name} {{ int _fc_opaque; }};" in text


def test_fc_stubs_readme_documents_rules():
    text = (REPO / "templates/fc_stubs/README.md").read_text(encoding="utf-8")
    for needle in (
        "Never C function bodies",
        "Opaque handle types must be complete",
        "belong to the target",
        "force-included into the backend compile",
        "undeclared_functions",
    ):
        assert needle in text


def test_canary_exercises_contract():
    text = (REPO / "templates/eacsl_canary/canary.c").read_text(encoding="utf-8")
    assert text.count("CANARY_OOB") >= 2  # documented in the header and placed on the statement
    assert "open(" in text and "u_short" in text and "__int32_t" in text and "/*@ requires" in text
    assert "int LLVMFuzzerTestOneInput(" in text and "LLVMFuzzerInitialize" not in text.split("*/", 1)[1]
    assert "canary_fill(local," in text  # stack buffer written through a callee on every input
    assert "memcpy(copy, data, size);" in text and "canary_process(copy, size)" in text  # never reads libFuzzer's data
    assert "return picked; /* CANARY_UNINIT" in text
    assert R.CANARY_INPUT.startswith(b"FC33") and len(R.CANARY_INPUT) >= 8
    assert R.CANARY_BENIGN_INPUT[:1] not in (b"O", b"F", b"U") and len(R.CANARY_BENIGN_INPUT) <= 64
    assert R.CANARY_UNINIT_INPUT.startswith(b"UNIN") and R.CANARY_UNINIT_INPUT[4:5] != b"S"


def test_scan_undeclared_functions_formats():
    log = (
        "[kernel:typing:implicit-function-declaration] a.c:3: Warning: Calling undeclared function json_object_from_fd. Old style K&R code?\n"
        "b.c:9:5: error: call to undeclared function 'strlcpy'; ISO C99 and later do not support implicit function declarations\n"
        "c.c:1:1: warning: implicit declaration of function 'foo' is invalid in C99\n"
    )
    assert scan_undeclared_functions(log) == ["foo", "json_object_from_fd", "strlcpy"]
    assert scan_undeclared_functions("") == []


# ---------------------------------------------------------------------------
# Ledger engine qualification
# ---------------------------------------------------------------------------


def test_pipeline_makefile_builds_only_through_the_pipeline_scripts():
    # The two-stage E-ACSL contract lives in run_eacsl_fuzz.py only: the Make phases call it (and
    # every other tool) through the container broker instead of re-implementing the build.
    assert not (REPO / "templates/GNUmakefile.template").exists()
    text = (REPO / "templates/pipeline.mk").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "e-acsl-gcc" not in code and re.search(r"\bframa-c\b", code) is None and "FRAMAC" not in code

    # Logical recipe lines (continuations joined) of every rule, those of the `define` bodies included:
    # there a `$$(X)` is the `$(X)` the rule gets once it is evaluated.
    recipes = [line.replace("$$(", "$(") for rule in makefile_rules(text) for line in rule.recipe]
    invocations = 0
    for line in recipes:
        if line in ("$(PM) sweep", "$(PY) $(S)/wp_scheduler.py baseline"):  # coordinators; lease wp jobs per function
            continue
        for m in re.finditer(r"\$\(PY\) \$\(S\)/\w+\.py|\$\(PM\)", line):
            invocations += 1
            prefix = line[: m.start()]
            assert re.search(r"\$\(RUN\) --class [\w-]+ --key \S+(?: --output \S+)? -- $", prefix), line
    assert invocations >= 15

    # fuzz depends on the selftest and the module's build; the static build never runs the canary.
    fuzz_rule = makefile_rule(text, "$(FUZZ_TARGETS)")
    assert fuzz_rule.pattern == "fuzz-%" and {"selftest", "build-%"} <= set(fuzz_rule.prerequisites)
    build_rule = makefile_rule(text, "$(BUILD_TARGETS)")
    assert build_rule.pattern == "build-%" and "selftest" not in build_rule.prerequisites
    (fuzz,) = (r for r in fuzz_rule.recipe if "campaign" in r)
    assert "--class fuzz" in fuzz and "--workers auto --fuzz-budget $(FUZZ_BUDGET_$*)" in fuzz
    assert "--selftest-json $(SELFTEST_JSON)" in fuzz and "--cppflags=$(CPPFLAGS_$*)" in fuzz
    phony = set(makefile_rule(text, ".PHONY").prerequisites)
    assert {
        "slice-init",
        "dag",
        "security-props",
        "seed",
        "build",
        "selftest",
        "fuzz",
        "eva",
        "ingest",
        "replay",
        "wp-queue",
        "wp-baseline",
        "wp-sweep",
        "report",
        "$(BUILD_TARGETS)",
        "$(FUZZ_TARGETS)",
        "$(EVA_TARGETS)",
        "$(MODULE_TARGETS)",
    } <= phony


def test_ledger_fuzz_engine_note():
    assert ledger.fuzz_engine_note({"engine_used": "eacsl"}) == "E-ACSL + LibFuzzer"
    note = ledger.fuzz_engine_note({"engine_used": "sanitizers", "engine_fallback_reason": "eacsl_compile_failed"})
    assert "no E-ACSL contract checks" in note and "eacsl_compile_failed" in note


def test_rewrite_sound_verdict_resets_after_strto_and_wcsto():
    c_sample = """
    tmp_7 = strtol(field, &endptr, 10);
    __e_acsl_sound_verdict = 0;

    val = strtoull(buf, NULL, 16);
    __e_acsl_sound_verdict = 0;

    wval = wcstol(wstr, &wend, 10);
    __e_acsl_sound_verdict = 0;

    // Multiline call
    res = strtod(
        input_str,
        &endptr
    );
    __e_acsl_sound_verdict = 0;

    // Unrelated reset after other function should NOT be rewritten
    foo();
    __e_acsl_sound_verdict = 0;
    """

    patched, count = T.rewrite_sound_verdict_resets(c_sample)
    assert count == 4
    # All 4 strto/wcsto resets commented out
    assert patched.count("/* __e_acsl_sound_verdict = 0; */") == 4
    # The unrelated reset after foo() remains active
    assert "foo();\n    __e_acsl_sound_verdict = 0;" in patched

    # Idempotent: running on already patched code performs 0 rewrites
    patched_again, count_again = T.rewrite_sound_verdict_resets(patched)
    assert count_again == 0
    assert patched_again == patched

    # Multiline comment between strtol and reset does not exhaust window
    multiline_comment_sample = """
    long val = strtol(s, &endptr, 10);
    /*
     * Multiline comment explaining conversion
     * Another comment line
     * A third comment line
     * A fourth comment line
     */
    __e_acsl_sound_verdict = 0;
    """
    patched_mc, count_mc = T.rewrite_sound_verdict_resets(multiline_comment_sample)
    assert count_mc == 1
    assert "/* __e_acsl_sound_verdict = 0; */" in patched_mc


def test_reset_verdict_on_input_entry():
    c_sample = """
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL) return 0;
    return 1;
}
"""
    patched, count = T.reset_verdict_on_input_entry(c_sample)
    assert count == 1
    assert "__e_acsl_sound_verdict = 1;" in patched
    assert "LLVMFuzzerTestOneInput" in patched

    # Idempotent: running on already patched code does not duplicate
    patched_again, count_again = T.reset_verdict_on_input_entry(patched)
    assert count_again == 0
    assert patched_again == patched

    # Split-line return type and multiline signature
    split_sample = """
int
LLVMFuzzerTestOneInput(
    const uint8_t *data,
    size_t size
)
{
    return 0;
}
"""
    patched_split, count_split = T.reset_verdict_on_input_entry(split_sample)
    assert count_split == 1
    assert "__e_acsl_sound_verdict = 1;" in patched_split

    # Code without LLVMFuzzerTestOneInput is untouched
    plain = "int f(int x) { return x + 1; }\n"
    assert T.reset_verdict_on_input_entry(plain) == (plain, 0)


def test_compat_types_abs_preconditions_and_dual_oracle_cstring_predicates():
    header_path = REPO / "templates" / "fc_stubs" / "fc_compat_types.h"
    content = header_path.read_text(encoding="utf-8")

    # Item 2: abs, labs, llabs contracts under __FRAMAC_EACSL__
    assert "requires abs_representable: j > (-2147483647 - 1);" in content
    assert "int abs(int j);" in content
    assert "long int labs(long int j);" in content
    assert "long long int llabs(long long int j);" in content

    # Item 4: executable C-string predicates under __FRAMAC_EACSL__, with libc's names and semantics (S8)
    assert "predicate valid_read_nstring(char *s, integer n)" in content
    assert "predicate valid_read_string(char *s)" in content
    assert "predicate valid_string(char *s)" in content
    assert "\\exists integer i; 0 <= i <= 65536" in content


def test_harness_dual_template_resets_sound_verdict():
    template_path = REPO / "templates" / "harness_dual.c.template"
    content = template_path.read_text(encoding="utf-8")
    assert "__FRAMAC_EACSL__" in content
    assert "extern int __e_acsl_sound_verdict;" in content
    assert "__e_acsl_sound_verdict = 1;" in content


# ---------------------------------------------------------------------------
# Workstream R1 Tests: Flag normalization, concurrency, pthread, dictionary
# ---------------------------------------------------------------------------


def test_normalizer_joins_W_flag_and_preserves_warning_suppression():
    # -W with space joined to -Wno-...
    assert T.normalize_passthrough("-W no-implicit-function-declaration") == "-Wno-implicit-function-declaration"
    assert T.normalize_passthrough("-W no-unused-variable -W extra") == "-Wno-unused-variable -Wextra"
    # Bare short option without argument still rejected
    with pytest.raises(T.UnsafePassthroughError):
        T.normalize_passthrough("-W")


def test_build_eacsl_flag_sets_handles_and_isolates_wno_flags(tmp_path):
    stubs = tmp_path / "fc_stubs"
    stubs.mkdir()
    flags = T.build_eacsl_flag_sets(
        "-Isrc -Wno-implicit-function-declaration -Wno-attributes -Werror=return-type -DFOO=1",
        fuzzer=True,
        fc_stubs=stubs,
    )
    front = flags["frontend"].split()
    back = flags["backend"].split()

    # Frontend must NOT have -W* flags
    assert not any(t.startswith("-W") for t in front)
    assert "-DFOO=1" in front

    # Backend must have codegen flags and warning suppression flags
    assert "-Wno-implicit-function-declaration" in back
    assert "-Wno-attributes" in back
    assert "-Werror=return-type" in back


def test_slice_has_pthread_detection(tmp_path):
    # File without pthread_create
    f1 = tmp_path / "plain.c"
    f1.write_text("int run(int x) { return x + 1; }\n", encoding="utf-8")
    assert not T.slice_has_pthread([f1])

    # File with pthread_create reference
    f2 = tmp_path / "threaded.c"
    f2.write_text(
        "#include <pthread.h>\n"
        "void *worker(void *arg) { return arg; }\n"
        "void spawn(void) { pthread_t t; pthread_create(&t, NULL, worker, NULL); }\n",
        encoding="utf-8",
    )
    assert T.slice_has_pthread([f2])
    assert T.slice_has_pthread([str(f1), str(f2)])

    # False positive word checks
    f3 = tmp_path / "comment.c"
    f3.write_text("int my_pthread_create_wrapper(void) { return 0; }\n", encoding="utf-8")
    assert not T.slice_has_pthread([f3])


def test_fuzz_init_provides_weak_pthread_create_alias():
    hook_text = T.resolve_fuzz_init_source().read_text(encoding="utf-8")
    assert "#include <pthread.h>" not in hook_text, "fuzz_init.c must be self-contained without <pthread.h>"
    assert "pthread_create" in hook_text
    assert "__e_acsl_pthread_create" in hook_text
    assert "__attribute__((weak))" in hook_text


def test_two_stage_compile_passes_concurrency_flags_when_pthread_detected(tmp_path, modern_cli):
    src = tmp_path / "thread_slice.c"
    src.write_text(
        "int entry(void) {\n  pthread_create(0, 0, 0, 0);\n  return 0;\n}\n",
        encoding="utf-8",
    )
    fake = FakeEacslGcc()
    res = R.compile_eacsl_binary(
        [str(src)],
        tmp_path / "out" / "fuzz_thread",
        cppflags="-Isrc",
        runner=fake,
    )
    assert res["returncode"] == 0
    assert res["concurrency"] is True

    stage1, stage2 = fake.calls
    fc_flags = stage1[stage1.index("-F") + 1]
    assert "-e-acsl-concurrency" in fc_flags, "Stage 1 must pass -e-acsl-concurrency"

    backend = stage2[stage2.index("-e") + 1]
    assert "-DE_ACSL_CONCURRENCY_PTHREAD" in backend, "Stage 2 backend must define E_ACSL_CONCURRENCY_PTHREAD"
    ldflags = stage2[stage2.index("-l") + 1]
    assert "-lpthread" in ldflags, "Stage 2 linker flags must include -lpthread"


def test_legacy_cli_passes_concurrency_flag_when_pthread_detected(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzz_build, "_resolve_eacsl_gcc", lambda: ("e-acsl-gcc.sh", False))
    monkeypatch.setattr(T.shutil, "which", lambda name: None)
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd)
        Path(cmd[cmd.index("-o") + 1]).write_bytes(EACSL_MARKER_BYTES)
        return _cp(cmd)

    src = tmp_path / "thread_slice.c"
    src.write_text("int f() { pthread_create(0,0,0,0); }\n", encoding="utf-8")
    res = R.compile_eacsl_binary([str(src)], tmp_path / "fuzz_mod", runner=runner)
    assert res["returncode"] == 0
    assert res["concurrency"] is True
    assert "--concurrency" in calls[0]


def test_libfuzzer_dictionary_sanitizer_escapes_backslashes_and_controls():
    # Token level sanitization
    assert R.sanitize_dictionary_token("hello\\nworld") == "hello\\x0aworld"
    assert R.sanitize_dictionary_token("hello\\r\\n") == "hello\\x0d\\x0a"
    assert R.sanitize_dictionary_token("tab\\tseparated") == "tab\\x09separated"
    assert R.sanitize_dictionary_token("null\\0byte") == "null\\x00byte"
    assert R.sanitize_dictionary_token("valid\\x41\\x42") == "valid\\x41\\x42"
    assert R.sanitize_dictionary_token("escaped\\\\backslash") == "escaped\\\\backslash"
    assert R.sanitize_dictionary_token('escaped\\"quote') == 'escaped\\"quote'
    # Raw backslash not part of valid escape is escaped to \\
    assert R.sanitize_dictionary_token("raw\\path\\to\\file") == "raw\\\\path\\x09o\\\\file"
    # Non-printable characters (e.g. 0x01, 0x1F, 0x80)
    assert R.sanitize_dictionary_token("\x01\x1f\x7f") == "\\x01\\x1f\\x7f"

    # Line and content level sanitization
    content = (
        "# LibFuzzer dictionary\n"
        "\n"
        'kw_newline="test\\nval"\n'
        'kw_crlf="header\\r\\n"\n'
        'kw_hex="valid\\x20token"\n'
        'kw_raw="C:\\Program Files"\n'
        'kw_control="\x00\x07bell"\n'
        "unquoted_key = plain_token\n"
    )
    sanitized = R.sanitize_dictionary_content(content)
    assert 'kw_newline="test\\x0aval"' in sanitized
    assert 'kw_crlf="header\\x0d\\x0a"' in sanitized
    assert 'kw_hex="valid\\x20token"' in sanitized
    assert 'kw_control="\\x00\\x07bell"' in sanitized
    assert "# LibFuzzer dictionary" in sanitized


def test_sanitize_fuzzer_dictionary_file(tmp_path):
    dict_file = tmp_path / "test.dict"
    dict_file.write_text('bad_kw="line1\\nline2"\n# comment\n', encoding="utf-8")
    out_file = tmp_path / "out.dict"

    res_path = R.sanitize_fuzzer_dictionary(dict_file, out_file)
    assert res_path == out_file
    out_text = out_file.read_text(encoding="utf-8")
    assert 'bad_kw="line1\\x0aline2"' in out_text
    assert "# comment" in out_text


# ---------------------------------------------------------------------------
# The two nettle build fixes, end to end in the analysis image (FRAMAC_DOCKER_TESTS=1)
# ---------------------------------------------------------------------------

REGISTER_ALIGNAS_C = r"""#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

union blk { alignas(16) uint64_t u64[2]; uint8_t b[16]; };

static unsigned sum(const uint8_t *src, size_t n)
{
    register size_t i;
    register unsigned s = 0;
    for (i = 0; i < n; i++)
        s += src[i];
    return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == NULL || size > 64)
        return 0;
    uint8_t *copy = (uint8_t *)malloc(size > 0 ? size : 1U);
    if (copy == NULL)
        return 0;
    if (size > 0)
        memcpy(copy, data, size);
    union blk x;
    x.u64[0] = sum(copy, size);
    x.u64[1] = 0;
    free(copy);
    return x.b[15];
}
"""

IMAGE_BUILD_SCRIPT = r"""set -e
cp -r /fixture /tmp/w && cd /tmp/w
python3 - <<'EOF'
import json, sys
from pathlib import Path
sys.path.insert(0, "/repo/scripts")
import run_eacsl_fuzz as R
res = R.compile_eacsl_binary(["mod.c"], Path("out/fuzz_mod"), cppflags="-I.", use_cache=False)
keys = ("returncode", "reason", "binary", "alignas_rewrites", "full_mtracking_defines")
print("RESULT " + json.dumps({k: res.get(k) for k in keys}))
EOF
cp out/fuzz_mod.instrumented.c layout.c
printf '\n_Static_assert(_Alignof(union blk) == 16, "blk");\n' >> layout.c
clang -fsyntax-only -w layout.c && echo LAYOUT_OK
./out/fuzz_mod.e-acsl -runs=50 > run.log 2>&1 && echo RUN_OK || tail -20 run.log
"""


# ---------------------------------------------------------------------------
# S9 libc shim, end to end in the analysis image (FRAMAC_DOCKER_TESTS=1)
# ---------------------------------------------------------------------------

LIBC_EFFECTS_PROBE_C = r"""#define _GNU_SOURCE 1
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int sum(int n, ...)
{
    va_list ap;
    int s = 0;
    va_start(ap, n);
    for (int i = 0; i < n; i++)
        s += va_arg(ap, int);
    va_end(ap);
    return s;
}

/* Runtime source for strlcpy/strlcat: a literal lets clang fold the call into a memcpy. */
static volatile char g_k = 'a';

static int probe(int sel)
{
    char s[9];
    memset(s, g_k, 8);
    s[8] = 0;
    switch (sel) {
    case 0: { char *end; long v = strtol("12x", &end, 10); return (int)v + *end; }
    case 1: {
        int sv[2]; struct sockaddr_un a; socklen_t len = sizeof a;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
        int r = getsockname(sv[0], (struct sockaddr *)&a, &len);
        close(sv[0]); close(sv[1]);
        return r == 0 ? a.sun_family + (int)len : 0;
    }
    case 2: fprintf(stderr, "e=%s\n", strerror(2)); return 0;
    case 3: { time_t t = 0; struct tm *tm = gmtime(&t); return tm ? tm->tm_year : 0; }
    case 4: {
        int sv[2]; char buf[16]; struct iovec iov = {buf, sizeof buf}; struct msghdr m = {0};
        m.msg_iov = &iov; m.msg_iovlen = 1;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
        write(sv[1], "hi", 2);
        ssize_t r = recvmsg(sv[0], &m, 0);
        close(sv[0]); close(sv[1]);
        return r == 2 ? buf[0] + buf[1] : 0;
    }
    case 5: return sum(3, 1, 2, sel);
    /* Real uninitialized reads next to a wrapped call. */
    case 6: {
        int p[2]; char buf[16];
        if (pipe(p) != 0) return 0;
        write(p[1], "ab", 2);
        ssize_t r = read(p[0], buf, sizeof buf);
        close(p[0]); close(p[1]);
        return r == 2 ? buf[5] : 0;
    }
    case 7: {
        struct sockaddr_un a; socklen_t len = sizeof a;
        if (getsockname(-1, (struct sockaddr *)&a, &len) == 0) return 0;
        return a.sun_family;
    }
    case 8: {
        /* MSG_TRUNC: recv returns the datagram's length (8), but wrote only 2 bytes. */
        int sv[2]; char buf[16];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) return 0;
        write(sv[1], "abcdefgh", 8);
        ssize_t r = recv(sv[0], buf, 2, MSG_TRUNC);
        close(sv[0]); close(sv[1]);
        return r == 8 ? buf[5] : 0;
    }
    /* libmodbus run-1: strlcpy truncates 8 bytes to 3 plus the NUL; strlcat appends 4 plus the
     * NUL after a 1-byte string. The copied bytes are clean, one byte further is not. */
    case 9: { char buf[16]; size_t r = strlcpy(buf, s, 4); return (int)r + buf[0] + buf[3]; }
    case 10: { char buf[16]; strlcpy(buf, s, 4); return buf[4]; }
    case 11: { char buf[16]; buf[0] = g_k; buf[1] = 0; strlcat(buf, s, 6); return buf[1] + buf[4] + buf[5]; }
    case 12: { char buf[16]; buf[0] = g_k; buf[1] = 0; strlcat(buf, s, 6); return buf[6]; }
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    return probe(data[0] % 13) == 12345;
}
"""

LIBC_EFFECTS_SCRIPT = r"""set -e
cp -r /fixture /tmp/w && cd /tmp/w
python3 - <<'EOF'
import json, sys
from pathlib import Path
sys.path.insert(0, "/repo/scripts")
import run_eacsl_fuzz as R
res = R.compile_eacsl_binary(["mod.c"], Path("out/fuzz_mod"), cppflags="-I.", use_cache=False)
keys = ("returncode", "reason", "binary", "errno_shim", "va_list_init_checks_skipped")
print("RESULT " + json.dumps({k: res.get(k) for k in keys}))
EOF
set +e
for i in 0 1 2 3 4 5 6 7 8 9 10 11 12; do
  printf "$(printf '\\%03o' "$i")" > "in$i"
  ./out/fuzz_mod.e-acsl -runs=1 "in$i" > "run$i.log" 2>&1
  echo "CASE $i rc=$? init_failed=$(grep -c 'initialized' "run$i.log")"
done
"""


@pytest.mark.integration
def test_libc_shim_clears_libc_false_alarms_and_keeps_real_ones_in_the_analysis_image(tmp_path):
    from conftest import ANALYSIS_IMAGE, require_docker_images

    require_docker_images(ANALYSIS_IMAGE)
    (tmp_path / "mod.c").write_text(LIBC_EFFECTS_PROBE_C, encoding="utf-8")
    argv = ["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path}:/fixture:ro"]
    argv += ["-v", f"{REPO}:/repo:ro", ANALYSIS_IMAGE, LIBC_EFFECTS_SCRIPT]
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    out = proc.stdout + proc.stderr
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT ")), None)
    assert line, out[-4000:]
    res = json.loads(line[len("RESULT ") :])
    assert res["returncode"] == 0, out[-4000:]
    assert res["va_list_init_checks_skipped"]
    cases = dict(re.findall(r"^CASE (\d+) (rc=\d+ init_failed=\d+)$", proc.stdout, re.MULTILINE))
    # strtol endptr, getsockname, strerror into fprintf, gmtime, recvmsg, va_arg, the bytes
    # strlcpy and strlcat wrote: clean.
    for i in ("0", "1", "2", "3", "4", "5", "9", "11"):
        assert cases[i] == "rc=0 init_failed=0", (i, out[-4000:])
    # A byte past what read() returned, the address after a failed getsockname, a byte past what
    # recv(MSG_TRUNC) wrote although it returned more, a byte past strlcpy's and strlcat's NUL:
    # still caught.
    for i in ("6", "7", "8", "10", "12"):
        assert not cases[i].startswith("rc=0 ") and not cases[i].endswith("=0"), (i, out[-4000:])
    assert {"strtol", "getsockname", "strerror", "gmtime", "recvmsg", "read", "recv", "strlcpy", "strlcat"} <= set(
        res["errno_shim"]["eacsl_effects"]
    )


@pytest.mark.integration
def test_register_locals_and_member_alignas_build_and_run_in_the_analysis_image(tmp_path):
    from conftest import ANALYSIS_IMAGE, require_docker_images

    require_docker_images(ANALYSIS_IMAGE)
    (tmp_path / "mod.c").write_text(REGISTER_ALIGNAS_C, encoding="utf-8")
    argv = ["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path}:/fixture:ro"]
    argv += ["-v", f"{REPO}:/repo:ro", ANALYSIS_IMAGE, IMAGE_BUILD_SCRIPT]
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    out = proc.stdout + proc.stderr
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT ")), None)
    assert line, out[-4000:]
    res = json.loads(line[len("RESULT ") :])
    assert res["returncode"] == 0, out[-4000:]
    # Patch 20 fixes member _Alignas printing in Frama-C itself, so alignas_rewrites is None on patched images.
    assert res["full_mtracking_defines"] == ["-Dregister="] and res["alignas_rewrites"] in (None, 1)
    assert res["binary"].endswith(".e-acsl")
    assert "LAYOUT_OK" in proc.stdout, out[-4000:]  # the rewrite kept the 16-byte alignment
    assert "RUN_OK" in proc.stdout, out[-4000:]


# ---------------------------------------------------------------------------
# S5 errno shim, end to end in the analysis image (FRAMAC_DOCKER_TESTS=1)
# ---------------------------------------------------------------------------

ERRNO_FUZZ_C = r"""#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char buf[4];
    char *end = NULL;
    (void)data;
    (void)size;
    errno = 0;
    long v = strtol("99999999999999999999", &end, 10);
    printf("STRTOL errno=%d erange=%d v=%ld\n", errno, ERANGE, v);
    errno = 0;
    long n = read(-1, buf, sizeof buf);
    printf("READ errno=%d ebadf=%d n=%ld\n", errno, EBADF, n);
    errno = 0;
    v = strtol("12", &end, 10);
    printf("OKSTRTOL errno=%d v=%ld\n", errno, v);
    fflush(stdout);
    return 0;
}
"""

ERRNO_BUILD_SCRIPT = r"""set -e
cp -r /fixture /tmp/w && cd /tmp/w
python3 - <<'EOF'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/framac-pipeline/scripts")
import run_eacsl_fuzz as R
res = R.compile_eacsl_binary(["mod.c"], Path("out/fuzz_mod"), cppflags="-I.", use_cache=False)
print("RESULT " + json.dumps({k: res.get(k) for k in ("returncode", "reason", "binary", "errno_shim")}))
EOF
./out/fuzz_mod.e-acsl -runs=1 > run.log 2>&1 && echo RUN_OK
grep -E "^(STRTOL|READ|OKSTRTOL) |unsafe_initialize" run.log | head -6
"""


@pytest.mark.integration
def test_eacsl_binary_sees_the_errno_libc_set(tmp_path):
    """The instrumented binary sees ERANGE after strtol and EBADF after read (no unsafe_initialize abort)."""
    from conftest import ANALYSIS_IMAGE, require_docker_images

    require_docker_images(ANALYSIS_IMAGE)
    (tmp_path / "mod.c").write_text(ERRNO_FUZZ_C, encoding="utf-8")
    argv = ["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path}:/fixture:ro"]
    argv += ["-v", f"{REPO / 'scripts'}:/opt/framac-pipeline/scripts:ro"]
    argv += ["-v", f"{REPO / 'templates'}:/opt/framac-pipeline/templates:ro", ANALYSIS_IMAGE, ERRNO_BUILD_SCRIPT]
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    out = proc.stdout + proc.stderr
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT ")), None)
    assert line, out[-4000:]
    res = json.loads(line[len("RESULT ") :])
    assert res["returncode"] == 0, out[-4000:]
    assert res["errno_shim"]["status"] == "built"
    assert {"strtol", "read"} <= set(res["errno_shim"]["wrapped"])
    assert "RUN_OK" in proc.stdout, out[-4000:]
    assert "unsafe_initialize" not in proc.stdout
    assert "STRTOL errno=34 erange=34 v=9223372036854775807" in proc.stdout, out[-4000:]
    assert "READ errno=9 ebadf=9 n=-1" in proc.stdout, out[-4000:]
    # The target's errno = 0 reaches libc, so a successful call does not show a stale EBADF.
    assert "OKSTRTOL errno=0 v=12" in proc.stdout, out[-4000:]


# ---------------------------------------------------------------------------
# D3, D4, D5: LLD diagnostics, Libc call sites, Store block integer suffixes
# ---------------------------------------------------------------------------


def test_parse_undefined_fallbacks_accepts_lld_undefined_symbol():
    """D3: LLVM lld output 'undefined symbol: name' must be parsed."""
    log = (
        "ld.lld: error: undefined symbol: snprintf_va_3\n"
        ">>> referenced by fuzz_transport.c:123\n"
        "ld.lld: error: undefined symbol: fcntl_fallback_2\n"
        "ld.lld: error: undefined symbol: 'open_fallback_1'\n"
    )
    assert T.parse_undefined_fallbacks(log) == ["snprintf_va_3", "fcntl_fallback_2", "open_fallback_1"]


def test_find_errno_shim_calls_detects_calls_in_complex_statements():
    """D4: Libc calls in if-conditions, return statements, and ternary expressions must be found."""
    src = (
        "int __fc_eacsl_errno;\n"
        "extern int close(int fd);\n"
        "extern int fclose(void *f);\n"
        "extern ssize_t read(int fd, void *buf, size_t n);\n"
        "int f(void *f, int fd, char *buf) {\n"
        "  if (f) fclose(f);\n"
        "  if (close(fd) != 0) return -1;\n"
        "  return (ssize_t)read(fd, buf, 4);\n"
        "}\n"
    )
    calls = T.find_errno_shim_calls(src)
    assert "fclose" in calls
    assert "close" in calls
    assert "read" in calls


def test_build_errno_shim_object_logs_warning_on_unshimmed_libc_calls(tmp_path):
    """D4: When libc calls exist in source but receive no shim, a warning is emitted and recorded."""
    src = tmp_path / "mod.instrumented.c"
    # No __fc_eacsl_errno global, but close() is called
    src.write_text("void f(int fd) { close(fd); }\n", encoding="utf-8")
    with pytest.warns(UserWarning, match="libc call.*without errno shim.*close"):
        res = T.build_errno_shim_object(src, tmp_path / "shim")
    assert res["status"] == "none"
    assert res.get("unshimmed") == ["close"]


@pytest.mark.parametrize("suffix", ["4U", "4L", "4ULL", "4"])
def test_mark_formals_initialized_supports_all_integer_suffix_forms(suffix):
    """D5: Support integer suffixes in __e_acsl_store_block (U, L, ULL, bare)."""
    src = f"int f_struct(int k)\n{{\n  __e_acsl_store_block((void *)(& k),{suffix});\n  return k + 1;\n}}\n"
    patched, n = T.mark_formals_initialized(src)
    assert n == 1
    assert "__e_acsl_full_init((void *)(& k));" in patched


def test_mark_formals_initialized_warns_when_store_block_lines_exist_and_none_match():
    """D5: Warn when __e_acsl_store_block exists in source but none matches _STORE_BLOCK_LINE_RE."""
    src = "int f(int k) {\n  __e_acsl_store_block(bogus_syntax_here);\n  return k;\n}\n"
    with pytest.warns(UserWarning, match="__e_acsl_store_block lines exist in text but none matched"):
        patched, n = T.mark_formals_initialized(src)
    assert n == 0


@pytest.mark.parametrize("suffix", ["8UL", "8U", "8L", "8ULL", "8"])
def test_fix_readonly_scalar_globals_supports_all_integer_suffix_forms(suffix):
    """D5: fix_readonly_scalar_globals supports all integer suffix forms."""
    src = (
        f"  __e_acsl_store_block((void *)(& kMaxEmbeddedInt), {suffix});\n"
        "  __e_acsl_full_init((void *)(& kMaxEmbeddedInt));\n"
        "  __e_acsl_mark_readonly((void *)kMaxEmbeddedInt);\n"
    )
    patched, n = T.fix_readonly_scalar_globals(src)
    assert n == 1
    assert "__e_acsl_mark_readonly((void *)(& kMaxEmbeddedInt));" in patched


# ---------------------------------------------------------------------------
# String literals the linker tail-merges (c-ares run-1, ares_buf_split(buf, " ,", 2, ...))
# ---------------------------------------------------------------------------

GLOBALS_INIT_LITERALS_C = r"""int keep(void)
{
  __e_acsl_store_block((void *)",",2UL);
  return 0;
}

void __e_acsl_globals_init(void)
{
  static char __e_acsl_already_run = 0;
  if (! __e_acsl_already_run) {
    __e_acsl_already_run = 1;
    __e_acsl_store_block((void *)(tab),256UL);
    __e_acsl_full_init((void *)(& tab));
    __e_acsl_store_block((void *)" ,",3UL);
    __e_acsl_full_init((void *)(& " ,"));
    __e_acsl_mark_readonly((void *)" ,");
    __e_acsl_store_block((void *)(& counter),4UL);
    __e_acsl_full_init((void *)(& counter));
    __e_acsl_store_block((void *)"a\"b\n",5UL);
    __e_acsl_full_init((void *)(& "a\"b\n"));
    __e_acsl_mark_readonly((void *)"a\"b\n");
    __e_acsl_store_block((void *)",",2UL);
    __e_acsl_full_init((void *)(& ","));
    __e_acsl_mark_readonly((void *)",");
  }
  return;
}

void __e_acsl_globals_clean(void)
{
  __e_acsl_delete_block((void *)" ,");
}
"""


def test_order_literal_registrations_registers_the_enclosing_literal_last():
    patched, n = T.order_literal_registrations(GLOBALS_INIT_LITERALS_C)
    init = patched[patched.index("void __e_acsl_globals_init") : patched.index("void __e_acsl_globals_clean")]
    stores = re.findall(r"__e_acsl_store_block\(\(void \*\)(.*?),(\d+)UL\);", init)
    # Literals by ascending size in the literal slots; the other globals keep their place.
    assert stores == [("(tab)", "256"), (r'","', "2"), ("(& counter)", "4"), (r'" ,"', "3"), (r'"a\"b\n"', "5")]
    assert n == 3  # each of the three literal slots now holds another literal
    # Each literal keeps its full_init and mark_readonly lines right after its store_block.
    for lit in (r'","', r'" ,"', r'"a\"b\n"'):
        group = (
            f"    __e_acsl_store_block((void *){lit},",
            f"    __e_acsl_full_init((void *)(& {lit}));",
            f"    __e_acsl_mark_readonly((void *){lit});",
        )
        at = init.index(group[0])
        assert init[at:].split("\n")[1:3] == list(group[1:]), lit
    # Code outside __e_acsl_globals_init is untouched.
    assert patched.startswith(GLOBALS_INIT_LITERALS_C[: GLOBALS_INIT_LITERALS_C.index("void __e_acsl_globals_init")])
    assert patched.endswith(GLOBALS_INIT_LITERALS_C[GLOBALS_INIT_LITERALS_C.index("void __e_acsl_globals_clean") :])
    # Idempotent.
    assert T.order_literal_registrations(patched) == (patched, 0)


def test_order_literal_registrations_moves_calls_the_printer_wrapped():
    long_lit = '"' + "x" * 90 + '"'
    src = (
        "void __e_acsl_globals_init(void)\n{\n"
        f"    __e_acsl_store_block((void *){long_lit},\n                         91UL);\n"
        f"    __e_acsl_full_init((void *)(& {long_lit}));\n"
        f"    __e_acsl_mark_readonly((void *){long_lit});\n"
        '    __e_acsl_store_block((void *)"x",2UL);\n'
        '    __e_acsl_full_init((void *)(& "x"));\n'
        "  return;\n}\n"
    )
    patched, n = T.order_literal_registrations(src)
    assert n == 2
    body = patched.split("\n")
    assert body[2:4] == ['    __e_acsl_store_block((void *)"x",2UL);', '    __e_acsl_full_init((void *)(& "x"));']
    assert body[4:8] == src.split("\n")[2:6]  # the wrapped store_block keeps its two lines and its group
    assert sorted(patched.split("\n")) == sorted(src.split("\n"))


def test_order_literal_registrations_leaves_sources_without_literal_registrations_alone():
    assert T.order_literal_registrations("int main(void) { return 0; }\n") == ("int main(void) { return 0; }\n", 0)
    # Already shortest first (the wide literal's size is in bytes): nothing moves.
    ordered = GLOBALS_INIT_LITERALS_C.replace('","', 'L","').replace(",2UL", ",8UL").replace('" ,",3UL', '" ,",1UL')
    assert T.order_literal_registrations(ordered) == (ordered, 0)


LITERAL_SUFFIX_FUZZ_C = r"""#include <stddef.h>
#include <stdint.h>

#define TAIL "is the tail of a literal longer than sixty-four bytes, so that its block is a long one"

static int in_charset(const unsigned char *charset, size_t len, unsigned char c)
{
    size_t j;
    for (j = 0; j < len; j++) {
        if (charset[j] == c)
            return 1;
    }
    return 0;
}

static const char *comma(void) { return ","; }
static const char *tail(void) { return TAIL; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned char c = size > 0 ? data[0] : 0;
    int r = in_charset((const unsigned char *)" ,", 2, c);
    r += in_charset((const unsigned char *)"this " TAIL, sizeof("this " TAIL) - 1, c);
    r += comma()[0] == c;
    r += in_charset((const unsigned char *)tail(), sizeof(TAIL) - 1, c);
    return r & 0;
}
"""

LITERAL_IMAGE_SCRIPT = r"""set -e
cp -r /fixture /tmp/w && cd /tmp/w
python3 - <<'EOF'
import json, sys
from pathlib import Path
sys.path.insert(0, "/repo/scripts")
import run_eacsl_fuzz as R
res = R.compile_eacsl_binary(["mod.c"], Path("out/fuzz_mod"), cppflags="-I.", use_cache=False)
keys = ("returncode", "reason", "binary", "literal_registrations_reordered")
print("RESULT " + json.dumps({k: res.get(k) for k in keys}))
EOF
timeout 120 ./out/fuzz_mod.e-acsl -runs=200 > run.log 2>&1 && echo RUN_OK || tail -20 run.log
"""


@pytest.mark.integration
def test_tail_merged_string_literals_do_not_fail_valid_read_in_the_analysis_image(tmp_path):
    """c-ares run-1: `","` stored inside `" ,"` made `\\valid_read(charset + 1)` fail on every input."""
    from conftest import ANALYSIS_IMAGE, require_docker_images

    require_docker_images(ANALYSIS_IMAGE)
    (tmp_path / "mod.c").write_text(LITERAL_SUFFIX_FUZZ_C, encoding="utf-8")
    argv = ["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path}:/fixture:ro"]
    argv += ["-v", f"{REPO}:/repo:ro", ANALYSIS_IMAGE, LITERAL_IMAGE_SCRIPT]
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    out = proc.stdout + proc.stderr
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT ")), None)
    assert line, out[-4000:]
    res = json.loads(line[len("RESULT ") :])
    assert res["returncode"] == 0, out[-4000:]
    assert "RUN_OK" in proc.stdout, out[-4000:]
    # Patch 28 fixes tail-merged string literal registration in E-ACSL itself, so the post-pass reorder is None on patched images.
    assert res["literal_registrations_reordered"] is None or res["literal_registrations_reordered"], res


def test_rewrite_sync_builtins_restores_polymorphic_names_and_skips_comments_and_strings():
    src = (
        "/* compiler builtin:\n"
        "   int __sync_bool_compare_and_swap_uint64_t(unsigned long volatile *, unsigned long, unsigned long); */\n"
        'const char *msg = "__sync_fetch_and_add_int32_t(p, 1)";\n'
        "int f(unsigned long volatile *lock, unsigned long value, int volatile *cnt) {\n"
        "  int ok = __sync_bool_compare_and_swap_uint64_t(lock, 0UL, value);\n"
        "  int prev = __sync_fetch_and_add_int32_t(cnt, 1);\n"
        "  __sync_synchronize();\n"
        "  return ok + prev;\n"
        "}\n"
    )
    out, n = T.rewrite_sync_builtins(src)
    assert n == 2
    assert "__sync_bool_compare_and_swap(lock, 0UL, value);" in out
    assert "__sync_fetch_and_add(cnt, 1);" in out
    assert "__sync_synchronize();" in out
    # Comments and string literals stay intact.
    assert "int __sync_bool_compare_and_swap_uint64_t(unsigned long volatile *" in out
    assert '"__sync_fetch_and_add_int32_t(p, 1)"' in out
    assert T.rewrite_sync_builtins("int plain(void) { return 0; }\n") == ("int plain(void) { return 0; }\n", 0)


def test_errno_shim_discovers_and_wraps_close_dup2_and_fclose(tmp_path, modern_cli):
    instrumented = (
        "int __fc_eacsl_errno;\n"
        "extern int close(int __fd);\n"
        "extern int dup2(int __fd, int __fd2);\n"
        "extern int dup(int __fd);\n"
        "extern int fclose(void *__stream);\n"
        "int f(int fd, void *fp)\n"
        "{\n"
        "  int a = dup2(fd, 2);\n"
        "  int b = fclose(fp);\n"
        "  int c = close(fd);\n"
        "  return a + b + c;\n"
        "}\n"
    )
    assert T.find_errno_shim_calls(instrumented) == ["close", "dup2", "fclose"]
    fake = FakeEacslGcc(instrumented_text=instrumented)
    out_bin = tmp_path / "fuzz_stdio"
    res = R.compile_eacsl_binary([str(_src(tmp_path))], out_bin, runner=fake, use_cache=False)
    assert res["returncode"] == 0, res
    assert res["errno_shim"]["wrapped"] == ["close", "dup2", "fclose"]
    link = fake.calls[-1][fake.calls[-1].index("-l") + 1].split()
    assert "-Wl,--wrap=close,--wrap=dup2,--wrap=fclose" in link
    shim_src = (tmp_path / "fuzz_stdio_errno_shim" / "eacsl_errno_shim.c").read_text(encoding="utf-8")
    assert "if (a0 >= 0 && a0 <= 2) return 0;" in shim_src
    assert "if ((a1 == 1 || a1 == 2) && a0 != a1)" in shim_src
    assert "if (a0 == stdin || a0 == stdout || a0 == stderr)" in shim_src


STDIO_GUARD_FUZZ_C = r"""#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int p[2];
    (void)data;
    (void)size;
    if (pipe(p) != 0)
        return 0;

    /* 1. close(2) must pretend success without closing stderr. */
    errno = 0;
    int r_close2 = close(2);

    /* 2. dup2(fd, 2) and dup2(fd, 1) must fail with EBADF without redirecting stderr/stdout. */
    errno = 0;
    int r_dup2_err = dup2(p[1], 2);
    int e_dup2_err = errno;
    errno = 0;
    int r_dup2_out = dup2(p[1], 1);
    int e_dup2_out = errno;

    /* 3. dup2(2, 2) stays a POSIX no-op. */
    int r_dup2_self = dup2(2, 2);

    /* 4. Normal dup2 onto a non-stdio descriptor (>= 3) works and transfers data. */
    int spare = dup(p[1]);
    int r_dup2_norm = -1;
    int norm_ok = 0;
    if (spare >= 3) {
        r_dup2_norm = dup2(p[1], spare);
        if (r_dup2_norm == spare && write(spare, "OK", 2) == 2) {
            char buf[2] = {0, 0};
            if (read(p[0], buf, 2) == 2 && buf[0] == 'O' && buf[1] == 'K')
                norm_ok = 1;
        }
        close(spare);
    }

    /* 5. dup2(p[0], 0) keeps working for stdin harnesses (STDIN_FEED_PRELUDE). */
    int saved_stdin = dup(0);
    int r_dup2_in = dup2(p[0], 0);
    if (saved_stdin >= 3) {
        (void)dup2(saved_stdin, 0);
        close(saved_stdin);
    }
    close(p[0]);
    close(p[1]);

    /* 6. fclose(stderr/stdout/stdin) returns 0 without closing them or clobbering errno. */
    errno = EINVAL;
    int r_fc_err = fclose(stderr);
    int e_fc_err = errno;
    int r_fc_out = fclose(stdout);
    int r_fc_in = fclose(stdin);

    /* 7. Normal fopen/fclose on a regular file works normally. */
    int file_ok = 0;
    FILE *fp = fopen("/tmp/stdio_guard_probe.txt", "w");
    if (fp != NULL) {
        if (fputs("ok\n", fp) >= 0 && fclose(fp) == 0)
            file_ok = 1;
    }

    int w2 = (int)write(2, "STDERR_FD_OPEN\n", 15);
    fprintf(stderr, "STDIO_CHECK close2=%d dup2_err=%d/%d dup2_out=%d/%d self=%d dup2_in=%d norm=%d fc=%d/%d/%d/%d file=%d w2=%d ebadf=%d einval=%d\n",
            r_close2, r_dup2_err, e_dup2_err, r_dup2_out, e_dup2_out, r_dup2_self, r_dup2_in,
            norm_ok, r_fc_err, e_fc_err, r_fc_out, r_fc_in, file_ok, w2, EBADF, EINVAL);
    return 0;
}
"""

STDIO_GUARD_BUILD_SCRIPT = r"""set -e
cp -r /fixture /tmp/w && cd /tmp/w
python3 - <<'EOF'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/framac-pipeline/scripts")
import run_eacsl_fuzz as R
res = R.compile_eacsl_binary(["mod.c"], Path("out/fuzz_stdio"), cppflags="-I.", use_cache=False)
print("RESULT " + json.dumps({k: res.get(k) for k in ("returncode", "reason", "binary", "errno_shim")}))
EOF
./out/fuzz_stdio.e-acsl -runs=2 > run.out 2> run.err && echo RUN_OK
grep "^STDIO_CHECK " run.err | head -4
grep -c "^STDERR_FD_OPEN$" run.err | sed 's/^/STDERR_WRITES=/'
grep -c "Done 2 runs" run.err | sed 's/^/LIBFUZZER_DONE=/'
"""


@pytest.mark.integration
def test_stdio_guards_keep_stderr_open_after_close_dup2_and_fclose_in_the_analysis_image(tmp_path):
    """close(2), dup2(fd, 1|2) and fclose(stderr) keep stdio open while normal dup2/fclose and dup2(fd, 0) work."""
    from conftest import ANALYSIS_IMAGE, require_docker_images

    require_docker_images(ANALYSIS_IMAGE)
    (tmp_path / "mod.c").write_text(STDIO_GUARD_FUZZ_C, encoding="utf-8")
    argv = ["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path}:/fixture:ro"]
    argv += ["-v", f"{REPO / 'scripts'}:/opt/framac-pipeline/scripts:ro"]
    argv += ["-v", f"{REPO / 'templates'}:/opt/framac-pipeline/templates:ro", ANALYSIS_IMAGE, STDIO_GUARD_BUILD_SCRIPT]
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    out = proc.stdout + proc.stderr
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT ")), None)
    assert line, out[-4000:]
    res = json.loads(line[len("RESULT ") :])
    assert res["returncode"] == 0, out[-4000:]
    assert res["errno_shim"]["status"] == "built"
    assert {"close", "dup2", "fclose"} <= set(res["errno_shim"]["wrapped"])
    assert "RUN_OK" in proc.stdout, out[-4000:]
    expected = (
        "STDIO_CHECK close2=0 dup2_err=-1/9 dup2_out=-1/9 self=2 dup2_in=0 "
        "norm=1 fc=0/22/0/0 file=1 w2=15 ebadf=9 einval=22"
    )
    assert proc.stdout.count(expected) >= 2, out[-4000:]
    assert "STDERR_WRITES=2" in proc.stdout or "STDERR_WRITES=3" in proc.stdout, out[-4000:]
    assert "LIBFUZZER_DONE=1" in proc.stdout, out[-4000:]


PROMOTE_SCREEN_FUZZ_C = r"""#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/select.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    if (data[0] == 'H') {
        /* Blocking select() without EINTR retry: matches libmodbus _modbus_tcp_select hang. */
        fd_set rfds;
        FD_ZERO(&rfds);
        struct timeval tv = {30, 0};
        select(0, &rfds, NULL, NULL, &tv);
    } else if (data[0] == 'L') {
        volatile int x = 0;
        while (1)
            x++;
    } else if (data[0] == 'C') {
        abort();
    }
    return 0;
}
"""

PROMOTE_SCREEN_SCRIPT = r"""set -e
cp -r /fixture /tmp/w && cd /tmp/w
mkdir -p workspace/harnesses agents/breaker-1/scratch/seeds
clang -O1 -fsanitize=fuzzer mod.c -o workspace/harnesses/fuzz_demo.e-acsl
printf 'OK' > agents/breaker-1/scratch/seeds/clean.bin
printf 'HANG_SELECT' > agents/breaker-1/scratch/seeds/hang_select.bin
printf 'LOOP_SPIN' > agents/breaker-1/scratch/seeds/hang_spin.bin
printf 'CRASH' > agents/breaker-1/scratch/seeds/crash.bin
python3 - <<'EOF'
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/framac-pipeline/scripts")
import promote_artifact as P
out = P.promote_seeds(
    Path("/tmp/w"),
    "breaker-1",
    "demo",
    [
        "agents/breaker-1/scratch/seeds/clean.bin",
        "agents/breaker-1/scratch/seeds/hang_select.bin",
        "agents/breaker-1/scratch/seeds/hang_spin.bin",
        "agents/breaker-1/scratch/seeds/crash.bin",
    ],
    replay_timeout=2.0,
)
print("PROMOTE " + json.dumps(out))
EOF
"""


@pytest.mark.integration
def test_promote_seeds_pre_promotion_screen_refuses_hanging_seed_in_the_analysis_image(tmp_path):
    """End-to-end in the analysis image: select() and spin hangs without timeout- artifacts are refused; clean and crashing seeds promote."""
    from conftest import ANALYSIS_IMAGE, require_docker_images

    require_docker_images(ANALYSIS_IMAGE)
    (tmp_path / "mod.c").write_text(PROMOTE_SCREEN_FUZZ_C, encoding="utf-8")
    argv = ["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path}:/fixture:ro"]
    argv += ["-v", f"{REPO / 'scripts'}:/opt/framac-pipeline/scripts:ro"]
    argv += ["-v", f"{REPO / 'templates'}:/opt/framac-pipeline/templates:ro", ANALYSIS_IMAGE, PROMOTE_SCREEN_SCRIPT]
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    out = proc.stdout + proc.stderr
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("PROMOTE ")), None)
    assert line, out[-4000:]
    res = json.loads(line[len("PROMOTE ") :])
    assert [p["src"] for p in res["promoted"]] == [
        "agents/breaker-1/scratch/seeds/clean.bin",
        "agents/breaker-1/scratch/seeds/crash.bin",
    ], res
    assert res["refused_hanging"] == [
        {
            "src": "agents/breaker-1/scratch/seeds/hang_select.bin",
            "reason": "seed hung during pre-promotion screen (>2s)",
            "binary": "workspace/harnesses/fuzz_demo.e-acsl",
        },
        {
            "src": "agents/breaker-1/scratch/seeds/hang_spin.bin",
            "reason": "seed hung during pre-promotion screen (>2s)",
            "binary": "workspace/harnesses/fuzz_demo.e-acsl",
        },
    ], res
