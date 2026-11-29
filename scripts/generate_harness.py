#!/usr/bin/env python3
"""
Generates a per-module dual-use C harness
(supporting both Frama-C Eva via eva_main() and Clang LibFuzzer via LLVMFuzzerTestOneInput()),
and a structured sidecar JSON (harness_<module>.json) tracking sources, preprocessor and
linker flags, entry reachability, contract notes, and harness repair attempts (capped at 2).
The sidecar is what `pipeline_make.py gen` builds the module's Make recipes from.

By default the generated harness is probed with `clang -fsyntax-only` and any
headers (from the -I directories) that define identifiers the module header
uses without including are auto-#included before it ("auto-prelude"); disable
with --no-auto-prelude.
"""

import argparse
import contextlib
import inspect
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Collection, Iterator, Sequence
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from flag_validation import serialize_shell_flags, validate_path_arg  # noqa: E402
from framac_common import (  # noqa: E402
    ArtifactError,
    atomic_write_json,
    is_pre_c99_std,
    load_json_optional,
    load_json_strict,
    normalize_flag_args,
    utc_now,
)
from patterns import FUZZER_ENTRY_DEF_RE, FUZZER_INIT_DEF_RE  # noqa: E402

DEFAULT_TEMPLATE_DIR = Path("/opt/framac-pipeline/templates")
MAX_HARNESS_REPAIR_ATTEMPTS = 2
VALID_ENTRY_STYLES = (
    "buffer_len",
    "global_buffer",
    "struct_arg",
    "void_call",
    "c_string",
    "custom",
    "auto_prototype",
    "argv",
    "dispatch",
    "stdin",
)
# The entry styles that run a whole program through its `main`, renamed by -Dmain= in every build: `argv`
# passes the input as argv[1], `stdin` as the program's standard input.
MAIN_ENTRY_STYLES = ("argv", "stdin")
# The fuzz-side helper of a `stdin` harness, written after its headers (_stdin_invocations calls it). Each
# input becomes the whole of the program's standard input, for read(0, ...) and stdio on stdin alike,
# also on the second and later inputs of one process. Eva does not see it: there, main reads Frama-C's
# libc model of stdin. `__fpurge` is declared here: glibc and musl define it, and Frama-C's libc, which
# E-ACSL parses the harness with, has no <stdio_ext.h>.
STDIN_FEED_PRELUDE = """\
#if !defined(__FRAMAC__) || defined(__FRAMAC_EACSL__)
/* stdin entry style: each input becomes the program's whole standard input. */
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
extern void __fpurge(FILE *stream);
static int framac_stdin_feed(const uint8_t *buf, size_t len) {
    int fds[2];
    size_t off = 0;
    /* What stdio buffered or pushed back from the previous input goes, with its EOF and error flags. */
    __fpurge(stdin);
    clearerr(stdin);
    if (pipe(fds) != 0) {
        return -1;
    }
    /* Non-blocking: an input above the pipe's capacity fails here instead of hanging the fuzzer. */
    if (fcntl(fds[1], F_SETFL, O_NONBLOCK) == -1) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    while (off < len) {
        ssize_t n = write(fds[1], buf + off, len - off);
        if (n <= 0) {
            close(fds[0]);
            close(fds[1]);
            return -1;
        }
        off += (size_t)n;
    }
    /* The write end closed: the reader sees end of file after the input. */
    close(fds[1]);
    if (fds[0] != 0) {
        if (dup2(fds[0], 0) == -1) {
            close(fds[0]);
            return -1;
        }
        close(fds[0]);
    }
    return 0;
}
#endif"""
# Compile-time bit mask of dispatch cases a fuzz build skips (run_eacsl_fuzz.py campaign rounds):
# DISPATCH_SKIP_MACRO holds cases 0..63, DISPATCH_SKIP_MACRO_<k> cases 64k..64k+63. A harness whose
# guard carries DISPATCH_SKIP_ALL_MARKER reads every word; one generated before it reads cases 0..63 only.
# Harnesses generated from harness_dual.c.template also carry DISPATCH_RUNTIME_SKIP_MARKER and call
# DISPATCH_SKIP_FN so campaigns skip crashed cases at runtime via DISPATCH_SKIP_MACRO in the environment
# without recompiling.
DISPATCH_SKIP_MACRO = "FRAMAC_FUZZ_SKIP_CASES"
DISPATCH_SKIP_ALL_MARKER = "every dispatch case skippable"
DISPATCH_SKIP_FN = "framac_fuzz_skip_case"
DISPATCH_RUNTIME_SKIP_MARKER = "runtime dispatch case skip"
DISPATCH_RUNTIME_SKIP_MAX_CASES = 4096
# The dispatch selector: the input's first byte is the case index, and a byte at or above the case count
# runs no case (the input is rejected), so appending a case never changes the case an input selects. One
# byte selects at most DISPATCH_MAX_CASES cases. The sidecar records the encoding as `dispatch_selector`;
# a dispatch harness without it was generated with the older selector, the first byte modulo the case
# count (DISPATCH_SELECTOR_MODULO), and is still decoded that way.
DISPATCH_SELECTOR_IDENTITY = "identity"
DISPATCH_SELECTOR_MODULO = "modulo"
DISPATCH_MAX_CASES = 256
DISPATCH_IDENTITY_MARKER = "dispatch selector: identity"
# Above DISPATCH_MAX_CASES cases (D7) the selector is the first two input bytes, little-endian
# (`identity16`), with the same rejection at or above the case count. A harness with at most
# DISPATCH_MAX_CASES cases keeps the one-byte selector, its text and its harness_digest. Two bytes
# select at most DISPATCH_MAX_CASES_WIDE cases, the most a campaign can skip at run time.
DISPATCH_SELECTOR_IDENTITY16 = "identity16"
DISPATCH_MAX_CASES_WIDE = DISPATCH_RUNTIME_SKIP_MAX_CASES
DISPATCH_IDENTITY16_MARKER = "dispatch selector: identity16"
# The selector forms in harness text: `switch (harness_selector % <n>U)` (modulo) and
# `switch (harness_selector) { /* dispatch selector: identity, <n> cases */` (identity, or identity16).
DISPATCH_SWITCH_RE = re.compile(
    r"switch \(harness_selector % (?P<mod>\d+)U\)"
    r"|switch \(harness_selector\) \{ /\* dispatch selector: (?P<enc>identity|identity16), (?P<ident>\d+) cases \*/"
)
# Eva sharding (eva_shards.py): a shard is built with -DFRAMAC_EVA_SHARD and -DFRAMAC_EVA_SHARD_CASE_<k>
# for each case it keeps. Without FRAMAC_EVA_SHARD every case is there, as before.
EVA_SHARD_MACRO = "FRAMAC_EVA_SHARD"
_WORKSPACE_PREFIXES = (
    "/framac-run/workspace/work/",
    "/framac-run/workspace/baseline/",
    "workspace/work/",
    "workspace/baseline/",
    "/target/",
)


_C_IDENT_JUNK = re.compile(r"\W", re.ASCII)  # a module name in a C identifier


def resolve_template_dir() -> Path:
    if DEFAULT_TEMPLATE_DIR.exists():
        return DEFAULT_TEMPLATE_DIR
    return Path(__file__).resolve().parent.parent / "templates"


def _normalize_run_rel_dir(dir_str: str) -> str:
    norm = (dir_str or "").replace("\\", "/").strip()
    if norm.startswith("/framac-run/"):
        norm = norm[len("/framac-run/") :]
    elif norm == "/framac-run":
        norm = "."
    elif norm.startswith("/target/"):
        norm = f"workspace/work/{norm[len('/target/') :]}"
    elif norm == "/target":
        norm = "workspace/work"
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.rstrip("/") or "."


def _append_cppflag(cppflags: str, flag: str) -> str:
    existing = _split_cppflags(cppflags)
    if flag not in existing:
        existing.append(flag)
    return serialize_shell_flags(existing)


def _restore_unquoted_macro_tokens(tokens: list[str], dag_flag: str) -> list[str] | None:
    name, eq, value = dag_flag[2:].partition("=")
    if not (dag_flag.startswith("-D") and eq and any(q in value for q in "\"'")):
        return None
    try:
        unquoted = "".join(shlex.split(value))
    except ValueError:
        return None
    stripped = f"-D{name}={unquoted}"
    if stripped == dag_flag or stripped not in tokens:
        return None
    return [dag_flag if t == stripped else t for t in tokens]


def _restore_unquoted_macro(cppflags: str, dag_flag: str) -> str | None:
    """
    `cppflags` with the build's string-valued macro `dag_flag` (`-DLOCALEDIR="/usr/share/locale"`)
    in place of the same macro without its quotes (`-DLOCALEDIR=/usr/share/locale`), else None.
    The unquoted form is what a shell or shlex makes of the unit's DAG flags joined with spaces, as
    a `--cppflags` value typed from the DAG list is (a target fuzz module's, SKILL.md): it compiles
    `bindtextdomain("sudoers", /usr/share/locale)`. None when the caller gives no such token (its own
    other value for the macro is not rewritten here) or the DAG flag has no quotes.
    """
    restored = _restore_unquoted_macro_tokens(_split_cppflags(cppflags), dag_flag)
    return serialize_shell_flags(restored) if restored is not None else None


def _normalize_header_include(header_include: str | None, cppflags: str) -> tuple[str | None, str]:
    """
    If `header_include` is passed as a workspace/target file path (e.g.
    `workspace/work/src/LibPtfCom/PtfMsg.h`), add `-I<parent_dir>` to `cppflags`
    and emit `#include "PtfMsg.h"` so compilers running from any working directory
    resolve the header cleanly. Returns `(None, updated_flags)` when `header_include`
    is omitted or `"none"`.
    """
    norm = (header_include or "").replace("\\", "/").strip()
    updated_flags = (cppflags or "-I.").strip()
    if not norm or norm.lower() == "none":
        return None, updated_flags
    p = Path(norm)
    parent_posix = _normalize_run_rel_dir(p.parent.as_posix())
    has_ws_prefix = any(norm.startswith(pref) for pref in _WORKSPACE_PREFIXES)
    if (has_ws_prefix or p.is_file()) and parent_posix not in ("", "."):
        updated_flags = _append_cppflag(updated_flags, f"-I{parent_posix}")
        return p.name, updated_flags
    return norm, updated_flags


def _wrap_null_terminated(eva_inner: str, fuzz_inner: str) -> tuple[str, str]:
    eva_wrapped = f"input_buf[input_len < MAX_INPUT_SIZE ? input_len : (MAX_INPUT_SIZE - 1)] = 0;\n    {eva_inner}"
    fuzz_wrapped = (
        "uint8_t *cstr_buf = (uint8_t *)malloc(size + 1U);\n"
        "    if (cstr_buf != NULL) {\n"
        "        if (size > 0) { memcpy(cstr_buf, bounded_buf, size); }\n"
        "        cstr_buf[size] = 0;\n"
        "        fuzz_buf = cstr_buf;\n"
        f"        {fuzz_inner}\n"
        "        free(cstr_buf);\n"
        "    }"
    )
    return eva_wrapped, fuzz_wrapped


_PARAM_DECL_RE = re.compile(
    r"^(?P<type_part>.*?)(?P<stars>(?:\*\s*)+)?(?P<name>[A-Za-z_]\w*)\s*(?P<array>(?:\[[^\]]*\]\s*)+)?$"
)
_ARRAY_PTR_PARAM_RE = re.compile(r"^(?P<ret>.+?)\(\s*\*(?P<inner>[^)]*)\)\s*(?P<array>(?:\[[^\]]*\]\s*)+)$")
_FN_PTR_PARAM_RE = re.compile(r"^(?P<ret>.+?)\(\s*\*(?P<inner>[^)]*)\)\s*\((?P<args>.*)\)$")
_FN_TYPE_PARAM_RE = re.compile(r"^(?P<head>[^(]+)\((?P<args>.*)\)$")


def _format_c_decl(c_type: str, name: str) -> str:
    m = re.match(r"^(.*?)\s*((?:\[[^\]]*\])+)$", c_type.strip())
    if m:
        return f"{m.group(1)} {name}{m.group(2)};"
    return f"{c_type} {name};"


# A directive with its continuation lines: a backslash before the newline continues it (a `[^\n]*`
# would take that backslash and stop at the first line, leaving a macro's body in the text).
_C_PP_DIRECTIVE_RE = re.compile(r"^[ \t]*#(?:\\\r?\n|[^\n])*", re.MULTILINE)
# Statement keywords cannot start a declaration: a head that has one kept text of a statement.
_C_STATEMENT_KEYWORDS = frozenset(
    {"break", "case", "continue", "default", "do", "else", "for", "goto", "if", "return", "switch", "while"}
)
_CPP_GUARD_RE = re.compile(
    r"#[ \t]*if(?:def)?[ \t]+(?:defined[ \t]*\([ \t]*)?__cplusplus\b.*?#[ \t]*endif\b",
    re.DOTALL,
)
_C_TYPE_KEYWORDS = frozenset(
    {
        "void",
        "char",
        "short",
        "int",
        "long",
        "float",
        "double",
        "signed",
        "unsigned",
        "bool",
        "_Bool",
        "const",
        "volatile",
        "restrict",
        "__restrict",
        "__restrict__",
        "struct",
        "union",
        "enum",
    }
)
_C_QUALIFIER_OR_TAG_ONLY = frozenset(
    {
        "const",
        "volatile",
        "restrict",
        "__restrict",
        "__restrict__",
        "struct",
        "union",
        "enum",
    }
)


def _find_matching_paren(text: str, open_pos: int) -> int:
    """Return index of ')' matching '(' at `open_pos`, or -1 if unmatched."""
    depth = 0
    in_str: str | None = None
    i = open_pos
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _strip_gcc_attributes(text: str) -> str:
    """Remove `__attribute__((...))` and `__asm__(...)` / `asm(...)` clauses with balanced parens."""
    out: list[str] = []
    i = 0
    n = len(text)
    attr_re = re.compile(r"\b(?:__attribute__|__asm__|asm)\s*\(")
    while i < n:
        m = attr_re.search(text, i)
        if not m:
            out.append(text[i:])
            break
        out.append(text[i : m.start()])
        open_pos = m.end() - 1
        close_pos = _find_matching_paren(text, open_pos)
        if close_pos < 0:
            out.append(text[m.start() :])
            break
        i = close_pos + 1
    return "".join(out)


def _has_concrete_type_token(type_part: str) -> bool:
    tokens = re.findall(r"[A-Za-z_]\w*", type_part)
    return any(tok not in _C_QUALIFIER_OR_TAG_ONLY for tok in tokens)


def _parse_c_param(raw_param: str, index: int) -> dict[str, Any]:
    clean = " ".join(_strip_gcc_attributes(raw_param).replace("\n", " ").split()).strip()
    m_fp = _FN_PTR_PARAM_RE.match(clean)
    if m_fp:
        ret = m_fp.group("ret").strip()
        inner = m_fp.group("inner").strip()
        args = m_fp.group("args").strip()
        ident_matches = [
            tok
            for tok in re.findall(r"[A-Za-z_]\w*", inner)
            if tok not in ("const", "volatile", "restrict", "__restrict", "__restrict__")
        ]
        if ident_matches:
            name = ident_matches[-1]
            inner_quals = re.sub(rf"\b{re.escape(name)}\b", "", inner).strip()
        else:
            name = f"arg_{index}"
            inner_quals = inner
        star_part = f"* {inner_quals}".strip() if inner_quals else "*"
        full_type = f"{ret} ({star_part})({args})"
        return {
            "raw": clean,
            "type": full_type,
            "pointee_type": full_type,
            "name": name,
            "is_pointer": True,
            "is_fn_pointer": True,
            "is_const": False,
        }

    m_ft = _FN_TYPE_PARAM_RE.match(clean)
    if m_ft:
        head = m_ft.group("head").strip()
        args = m_ft.group("args").strip()
        m_head = re.match(r"^(?P<ret>.*?)\b(?P<name>[A-Za-z_]\w*)$", head)
        if m_head:
            cand_ret = m_head.group("ret").strip()
            cand_name = m_head.group("name").strip()
            if cand_name not in _C_TYPE_KEYWORDS and _has_concrete_type_token(cand_ret):
                ret = cand_ret
                name = cand_name
            else:
                ret = head
                name = f"arg_{index}"
        else:
            ret = head
            name = f"arg_{index}"
        full_type = f"{ret} (*)({args})"
        return {
            "raw": clean,
            "type": full_type,
            "pointee_type": full_type,
            "name": name,
            "is_pointer": True,
            "is_fn_pointer": True,
            "is_const": False,
        }

    m_ap = _ARRAY_PTR_PARAM_RE.match(clean)
    if m_ap:
        ret = m_ap.group("ret").strip()
        inner = m_ap.group("inner").strip()
        array = m_ap.group("array").strip()
        ident_matches = [
            tok
            for tok in re.findall(r"[A-Za-z_]\w*", inner)
            if tok not in ("const", "volatile", "restrict", "__restrict", "__restrict__")
        ]
        name = ident_matches[-1] if ident_matches else f"arg_{index}"
        inner_quals = re.sub(rf"\b{re.escape(name)}\b", "", inner).strip() if ident_matches else inner
        star_part = f"* {inner_quals}".strip() if inner_quals else "*"
        full_type = f"{ret} ({star_part}){array}"
        pointee_type = f"{ret} {array}".strip()
        return {
            "raw": clean,
            "type": full_type,
            "pointee_type": pointee_type,
            "name": name,
            "is_pointer": True,
            "is_fn_pointer": False,
            "is_const": "const" in ret,
        }

    m = _PARAM_DECL_RE.match(clean)
    if m:
        type_part = m.group("type_part").strip()
        stars = (m.group("stars") or "").strip()
        cand_name = m.group("name").strip()
        array = (m.group("array") or "").strip()
    else:
        type_part = ""
        stars = ""
        cand_name = ""
        array = ""

    if m and cand_name not in _C_TYPE_KEYWORDS and _has_concrete_type_token(type_part):
        name = cand_name
        dims = re.findall(r"\[[^\]]*\]", array) if array else []
        if len(dims) > 1:
            rest_dims = "".join(dims[1:])
            star_s = stars + " " if stars else ""
            full_type = f"{type_part} {star_s}(*){rest_dims}".strip()
            pointee_type = f"{type_part} {rest_dims}".strip()
        elif len(dims) == 1:
            full_type = f"{type_part} {stars}*".strip()
            pointee_type = type_part
        else:
            full_type = f"{type_part} {stars}".strip()
            pointee_type = type_part
    else:
        array_m = re.search(r"(?:\[[^\]]*\]\s*)+$", clean)
        if array_m:
            base = clean[: array_m.start()].strip()
            dims = re.findall(r"\[[^\]]*\]", array_m.group(0))
            if len(dims) > 1:
                rest_dims = "".join(dims[1:])
                full_type = f"{base} (*){rest_dims}".strip()
                pointee_type = f"{base} {rest_dims}".strip()
            else:
                full_type = f"{base} *".strip()
                pointee_type = base
            array = array_m.group(0).strip()
        else:
            full_type = clean
            pointee_type = clean  # no array dims: recomputed from full_type below
            array = ""
        name = f"arg_{index}"
        stars = "*" if "*" in full_type else ""

    is_pointer = ("*" in full_type) or bool(array)
    is_const = bool(re.search(r"\bconst\b", full_type))
    dims = re.findall(r"\[[^\]]*\]", array) if array else []
    if len(dims) <= 1:
        pointee_type = re.sub(r"\b(?:const|volatile|restrict|__restrict|__restrict__)\b", " ", full_type)
        pointee_type = pointee_type.replace("*", " ")
        pointee_type = " ".join(pointee_type.split()).strip() or "int"
        if pointee_type == "void":
            pointee_type = "uint8_t"

    return {
        "raw": clean,
        "type": full_type,
        "pointee_type": pointee_type,
        "name": name,
        "is_pointer": is_pointer,
        "is_fn_pointer": False,
        "is_const": is_const,
    }


def _split_top_level_params(params_raw: str) -> list[str]:
    """
    Split a C parameter or argument list on commas at top-level depth 0, counting
    parentheses, brackets and braces (so a compound-literal argument such as
    `(UsefulBuf){buf, sizeof(buf)}` stays one argument).
    """
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in params_raw:
        if ch in ("(", "[", "{"):
            depth += 1
            cur.append(ch)
        elif ch in (")", "]", "}"):
            if depth > 0:
                depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part and part != "...":
                parts.append(part)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail and tail != "...":
        parts.append(tail)
    return parts


def _strip_brace_bodies(text: str) -> str:
    """Replace top-level `{ ... }` blocks with `{}` so calls inside function bodies are ignored."""
    out: list[str] = []
    depth = 0
    in_str: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                if depth == 0:
                    out.append(text[i : i + 2])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            if depth == 0:
                out.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            if depth == 0:
                out.append(ch)
            i += 1
            continue
        if ch == "{":
            if depth == 0:
                out.append("{")
            depth += 1
            i += 1
            continue
        if ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0:
                    out.append("}")
            else:
                out.append("}")
            i += 1
            continue
        if depth == 0:
            out.append(ch)
        i += 1
    return "".join(out)


def _prepare_prototype_search_text(raw_text: str) -> str:
    """Strip comments, C++ extern guards, preprocessor directives, GCC attributes, and brace bodies."""
    no_comments = _strip_c_comments(raw_text)
    no_cpp_guards = _CPP_GUARD_RE.sub(" ", no_comments)
    no_pp = _C_PP_DIRECTIVE_RE.sub(" ", no_cpp_guards)
    no_attrs = _strip_gcc_attributes(no_pp)
    return _strip_brace_bodies(no_attrs)


def _collect_prototype_search_paths(
    header_include: str | None = None,
    sources: list[str] | None = None,
    cppflags: str = "-I.",
) -> list[Path]:
    search_paths: list[Path] = []
    include_dirs = _include_dirs_from_cppflags(cppflags)
    if header_include and header_include.lower() != "none":
        hp = Path(header_include.replace("\\", "/").strip())
        if hp.is_file():
            search_paths.append(hp)
        for inc_dir in include_dirs:
            cand = inc_dir / hp.name
            if cand.is_file() and cand not in search_paths:
                search_paths.append(cand)
        ws_cand = Path("workspace/work") / hp
        if ws_cand.is_file() and ws_cand not in search_paths:
            search_paths.append(ws_cand)

    for src in sources or []:
        sp = Path(src.replace("\\", "/").strip())
        if sp.is_file() and sp not in search_paths:
            search_paths.append(sp)
        for inc_dir in include_dirs:
            cand = inc_dir / sp.name
            if cand.is_file() and cand not in search_paths:
                search_paths.append(cand)
        ws_sp = Path("workspace/work") / sp
        if ws_sp.is_file() and ws_sp not in search_paths:
            search_paths.append(ws_sp)
    return search_paths


def _lookup_model_function(model: dict[str, Any] | None, entry_fn: str) -> dict[str, Any] | None:
    if not model or not isinstance(model, dict):
        return None
    fns = model.get("functions")
    if isinstance(fns, dict):
        for fid, rec in fns.items():
            if not isinstance(rec, dict):
                continue
            name = rec.get("name") or str(fid).rpartition("#")[2]
            if name == entry_fn:
                return rec
    return None


def _scan_raw_c_declaration(entry_fn: str, search_paths: list[Path]) -> tuple[str, str] | None:
    sig_head_re = re.compile(
        rf"(?P<head>(?:[\w]+(?:\s+|\s*\*+\s*))+\**\s*\b{re.escape(entry_fn)})\s*\(",
        re.DOTALL,
    )
    for path in search_paths:
        try:
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            text = _prepare_prototype_search_text(raw_text)
        except OSError:
            continue
        for m in sig_head_re.finditer(text):
            open_pos = m.end() - 1
            close_pos = _find_matching_paren(text, open_pos)
            if close_pos < 0:
                continue
            trailing = text[close_pos + 1 :].lstrip()
            if not trailing.startswith((";", "{")):
                continue
            words = m.group("head").split()
            cut = max((k + 1 for k, w in enumerate(words) if w in _C_STATEMENT_KEYWORDS), default=0)
            head = " ".join(words[cut:])
            if head == entry_fn:
                head = f"int {entry_fn}"
            head = re.sub(r"\b(?:static|inline|__inline__|__inline)\b\s*", "", head).strip() or f"int {entry_fn}"
            params_raw = text[open_pos + 1 : close_pos].strip()
            return head, params_raw
    return None


def extract_function_declaration(
    entry_fn: str,
    header_include: str | None = None,
    sources: list[str] | None = None,
    cppflags: str = "-I.",
    model: dict[str, Any] | None = None,
) -> str | None:
    """
    Extract a C forward declaration (`<ret> <entry_fn>(<params>);`) from `header_include` or `sources`,
    stripping any leading `static` storage class so a multi-TU harness can declare it when `--header` is omitted.
    """
    model_rec = _lookup_model_function(model, entry_fn)
    if model_rec and model_rec.get("signature"):
        sig = model_rec["signature"].strip().rstrip(";")
        return f"{sig};"

    search_paths = _collect_prototype_search_paths(header_include, sources, cppflags)
    scan = _scan_raw_c_declaration(entry_fn, search_paths)
    if scan is not None:
        head, params_raw = scan
        params_clean = " ".join(params_raw.split()).strip() or "void"
        return f"{head}({params_clean});"
    return None


_FUZZER_ENTRY_DEF_RE = FUZZER_ENTRY_DEF_RE
_FUZZER_INIT_DEF_RE = FUZZER_INIT_DEF_RE

# A target's own libFuzzer hooks, renamed by -D in the sidecar cppflags so the generated harness's
# LLVMFuzzerTestOneInput (and the E-ACSL runtime's LLVMFuzzerInitialize, templates/eacsl_runtime/
# fuzz_init.c, compiled without the cppflags) stay the only ones at link time. run_eacsl_fuzz.py treats
# every name with this prefix as harness code (no RTE selection, never a crash location).
TARGET_EMBEDDED_PREFIX = "__framac_target_embedded_"
TARGET_EMBEDDED_ENTRY = f"{TARGET_EMBEDDED_PREFIX}LLVMFuzzerTestOneInput"
TARGET_EMBEDDED_INIT = f"{TARGET_EMBEDDED_PREFIX}LLVMFuzzerInitialize"
DEFAULT_MAX_INPUT_SIZE = 1500
# A target fuzz module's input bound when neither --max-size nor fuzz_assets.json gives one.
TARGET_FUZZER_DEFAULT_MAX_INPUT_SIZE = 4096
_TARGET_FUZZER_ID_JUNK = re.compile(r"[^A-Za-z0-9_.+-]")


def _source_defines(src: str, pattern: re.Pattern[str], cppflags: str = "-I.") -> bool:
    for p in _collect_prototype_search_paths(None, [src], cppflags):
        try:
            text = _strip_c_comments(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if pattern.search(text):
            return True
    return False


def _source_defines_fuzzer_entry(src: str, cppflags: str = "-I.") -> bool:
    """Return True if `src` defines `LLVMFuzzerTestOneInput(...) { ... }`."""
    return _source_defines(src, _FUZZER_ENTRY_DEF_RE, cppflags)


def _source_defines_fuzzer_initialize(src: str, cppflags: str = "-I.") -> bool:
    """Return True if `src` defines `LLVMFuzzerInitialize(...) { ... }`."""
    return _source_defines(src, _FUZZER_INIT_DEF_RE, cppflags)


def _read_target_fuzzer_text(src: str) -> str | None:
    """The target fuzzer's text without comments: `src` itself, else under workspace/work/; None if missing."""
    sp = Path(src.replace("\\", "/").strip())
    for cand in (sp, Path("workspace/work") / sp):
        if cand.is_file():
            try:
                return _strip_c_comments(cand.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                return None
    return None


def resolve_target_fuzzer_id(src: str, explicit: str | None = None) -> str:
    """The target fuzz module's id: `explicit` (checked), else the source's stem with other chars as `_`."""
    if explicit is not None:
        if not explicit or _TARGET_FUZZER_ID_JUNK.search(explicit):
            raise ValueError(f"invalid --target-fuzzer-id {explicit!r}: use only [A-Za-z0-9_.+-]")
        return explicit
    stem = Path(src.replace("\\", "/").strip()).stem
    return _TARGET_FUZZER_ID_JUNK.sub("_", stem) or "fuzzer"


def target_fuzzer_max_input_size(out_dir: Path, src: str, fuzzer_id: str | None = None) -> int:
    """
    A target fuzz module's `max_input_size` without --max-size: the `suggested_max_input_size` of its
    row in workspace/reports/fuzz_assets.json (scripts/fuzz_assets.py; the row whose `work_path` is
    `src`, else whose `id` is `fuzzer_id`), else TARGET_FUZZER_DEFAULT_MAX_INPUT_SIZE.
    """
    norm_src = _normalize_run_rel_dir(src)
    for path in (out_dir.parent / "reports" / "fuzz_assets.json", Path("workspace/reports/fuzz_assets.json")):
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except OSError, ValueError:
            continue
        rows = data.get("fuzzers") if isinstance(data, dict) else None
        rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
        match = next(
            (
                r
                for r in rows
                if isinstance(r.get("work_path"), str) and _normalize_run_rel_dir(r["work_path"]) == norm_src
            ),
            None,
        )
        if match is None and fuzzer_id:
            match = next((r for r in rows if r.get("id") == fuzzer_id), None)
        size = match.get("suggested_max_input_size") if match else None
        if isinstance(size, int) and not isinstance(size, bool) and size > 0:
            return size
        break
    return TARGET_FUZZER_DEFAULT_MAX_INPUT_SIZE


# How long the target fuzzer's own preprocessing may take (its definitions are read from it).
_DRIVER_PREPROCESS_TIMEOUT_S = 120
_LINE_MARKER_RE = re.compile(r'^#\s+\d+\s+"((?:[^"\\]|\\.)*)"')
_C_BLANK_RE = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.DOTALL)
_C_DECL_SKIP_WORDS = frozenset({"typedef", "extern", "static", "_Static_assert"})
_FN_POINTER_NAME_RE = re.compile(r"\(\s*\*+\s*(?:(?:const|volatile|restrict)\s+)*([A-Za-z_]\w*)\s*\)")
_TRAILING_IDENT_RE = re.compile(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*$")


def _driver_own_text(preprocessed: str, driver: str) -> str:
    """The lines of `gcc -E` output that come from `driver` itself (line markers decide), the headers dropped."""
    want = _normalize_run_rel_dir(driver)
    keep = True
    out: list[str] = []
    for line in preprocessed.splitlines():
        m = _LINE_MARKER_RE.match(line)
        if m:
            name = _normalize_run_rel_dir(m.group(1).replace("\\\\", "\\"))
            keep = name == want or name.endswith("/" + want) or want.endswith("/" + name)
            continue
        if keep and not line.lstrip().startswith("#"):
            out.append(line)
    return "\n".join(out)


def _top_level_variable_names(text: str) -> list[str]:
    """
    The variables a C text defines at file scope with external linkage: every declarator of a top-level
    declaration that is not `typedef`, `extern` or `static` and declares no function. Comments and
    literals are blanked first; function bodies and brace initializers are skipped.
    """
    code = _C_BLANK_RE.sub(lambda m: " " * len(m.group(0)), text)
    code = "\n".join("" if ln.lstrip().startswith("#") else ln for ln in code.split("\n"))
    names: list[str] = []
    chunk: list[str] = []
    depth = 0
    brace_open = -1
    i = 0
    while i < len(code):
        ch = code[i]
        if ch == "{":
            if depth == 0:
                brace_open = len(chunk)
            depth += 1
            chunk.append(ch)
        elif ch == "}":
            depth = max(0, depth - 1)
            chunk.append(ch)
            if depth == 0:
                head = "".join(chunk[:brace_open]).rstrip()
                head = re.sub(r"__attribute__\s*\(\(.*\)\)\s*$", "", head).rstrip()
                if head.endswith(")") and "=" not in head:
                    chunk = []  # a function body: no `;` follows
        elif ch == ";" and depth == 0:
            names.extend(_declarator_names("".join(chunk)))
            chunk = []
        else:
            chunk.append(ch)
        i += 1
    return list(dict.fromkeys(names))


def _declarator_names(decl: str) -> list[str]:
    """The variable names one top-level declaration (without its `;`) defines; [] for a type or a prototype."""
    # The brace groups (a struct body, an initializer) blanked; `body_end`: where the type's own body ends.
    outside: list[str] = []
    depth = 0
    body_end = -1
    seen_equals = False
    for ch in decl:
        if ch == "{":
            depth += 1
            outside.append(" ")
        elif ch == "}":
            depth -= 1
            outside.append(" ")
            if depth == 0 and not seen_equals and body_end < 0:
                body_end = len(outside)
        elif depth > 0:
            outside.append(" ")
        else:
            seen_equals = seen_equals or ch == "="
            outside.append(ch)
    text = "".join(outside)
    if set(re.findall(r"[A-Za-z_]\w*", _split_top_level_equals(text))) & _C_DECL_SKIP_WORDS:
        return []
    declarators_from = body_end if body_end >= 0 else 0
    parts: list[str] = []
    level = 0
    current = ""
    for i, ch in enumerate(text):
        if ch in "([":
            level += 1
        elif ch in ")]":
            level -= 1
        if ch == "," and level == 0:
            parts.append(current)
            current = ""
        else:
            current += ch
        if i + 1 == declarators_from:
            current = " " * len(current)  # the type and its body name no variable
    parts.append(current)
    names: list[str] = []
    for n, part in enumerate(parts):
        lhs = _split_top_level_equals(part)
        fp = _FN_POINTER_NAME_RE.search(lhs)
        if fp:
            names.append(fp.group(1))
            continue
        if "(" in lhs:
            continue  # a prototype
        m = _TRAILING_IDENT_RE.search(lhs.rstrip())
        if not m or m.group(1) in _TYPE_KEYWORDS_FOR_DECLS:
            continue
        before = lhs[: m.start()].split()
        if (n == 0 and not before) or (before and before[-1] in ("struct", "union", "enum")):
            continue  # `struct s;` or a lone identifier: no object (a later declarator has no type of its own)
        names.append(m.group(1))
    return names


def _split_top_level_equals(part: str) -> str:
    """`part` up to its first `=` outside parentheses and brackets."""
    level = 0
    for i, ch in enumerate(part):
        if ch in "([":
            level += 1
        elif ch in ")]":
            level -= 1
        elif ch == "=" and level == 0:
            return part[:i]
    return part


_TYPE_KEYWORDS_FOR_DECLS = frozenset(
    {"int", "char", "long", "short", "unsigned", "signed", "float", "double", "void", "_Bool", "const", "volatile"}
)


def _preprocess_driver(driver: str, cppflags: str) -> str | None:
    """`gcc -E` of the target fuzzer with the harness flags (and the run snapshot's), or None when it fails."""
    from target_env import with_include_flags

    safe_driver = validate_path_arg(driver)
    try:
        flags = shlex.split(with_include_flags(cppflags))
    except ValueError:
        return None
    if shutil.which("gcc") is None:
        return None
    try:
        proc = subprocess.run(
            ["gcc", "-E", *flags, safe_driver],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_DRIVER_PREPROCESS_TIMEOUT_S,
            check=False,
        )
    except OSError, subprocess.SubprocessError:
        return None
    return proc.stdout if proc.returncode == 0 else None


def target_fuzzer_definitions(driver: str, cppflags: str) -> tuple[set[str], str]:
    """
    The functions and variables the target fuzzer `driver` defines with external linkage, and how they
    were read: `preprocessed` (its own lines of `gcc -E` with the harness flags, so `#ifdef` picks what the
    build compiles), else `source_text` (the file as it is, both branches of a conditional).
    """
    from c_definitions import extract_functions_from_code

    safe_driver = validate_path_arg(driver)
    path = Path(safe_driver)
    if not path.is_file():
        path = Path("workspace/work") / safe_driver
    pre = _preprocess_driver(path.as_posix(), cppflags)
    method = "preprocessed"
    text = _driver_own_text(pre, path.as_posix()) if pre is not None else None
    if text is None:
        method = "source_text"
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return set(), method
    names: set[str] = set()
    try:
        for fn in extract_functions_from_code(text, path=path.as_posix()):
            if "static" not in {t.text for t in fn.get("decl_tokens") or []}:
                names.add(str(fn["name"]))
    except Exception:  # noqa: BLE001 - an unreadable driver defines nothing we can name
        pass
    names.update(_top_level_variable_names(text))
    # Its entry points, under their own names or as the sidecar cppflags rename them: no unit file has them.
    names -= {"LLVMFuzzerTestOneInput", "LLVMFuzzerInitialize", TARGET_EMBEDDED_ENTRY, TARGET_EMBEDDED_INIT}
    return names, method


def _tree_rel(path: str) -> str:
    """A source as the DAG names it: run-relative `workspace/work/` and container prefixes dropped."""
    norm = _normalize_run_rel_dir(path)
    return norm[len("workspace/work/") :] if norm.startswith("workspace/work/") else norm


def target_fuzzer_link_sources(
    out_dir: Path, driver: str, sources: list[str], cppflags: str
) -> tuple[list[str], dict[str, Any] | None]:
    """
    The sources a target fuzz module links, and the record of how they were chosen (sidecar
    `target_fuzzer.link`; None, `sources` unchanged, without a DAG to read the definitions from). The target links its fuzzer against a few objects and libraries of its own
    choosing (sudo's `FUZZ_POLICY_OBJS`), and the fuzzer overrides functions and globals of the unit it
    exercises (`user_is_exempt`, `audit_msg`, `iolog_swapids`, `sudo_regex_compile_v1`): linked with the
    whole unit, it fails on "multiple definition" and Frama-C on "has different initializer" (sudo run-1).

    - The build capture links the fuzzer (`units[*].files` names it): its own files, `from: build_capture`
      with the `unit`. A file its libraries define is added by the link repair, as an archive member is.
    - Otherwise `sources` without every file that defines, with external linkage (the DAG's functions and
      the model's globals: what the link repair reads), a symbol the fuzzer defines itself:
      `from: unit` and `excluded_sources` [{source, symbols}], `definitions` saying how the fuzzer's own
      were read (`target_fuzzer_definitions`). A file the link repair adds back for another symbol
      it defines brings the conflict back: then the fuzzer needs the target's own object list.
    """
    import fuzz_build as fb

    reports = next(
        (d for d in (out_dir.parent / "reports", Path("workspace/reports")) if (d / "callgraph_dag.json").is_file()),
        None,
    )
    driver_rel = _tree_rel(driver)
    capture_dir = _capture_reports_dir(out_dir)
    capture = load_json_optional(capture_dir / "build_capture.json", None) if capture_dir is not None else None
    units = capture.get("units") if isinstance(capture, dict) else None
    for key, unit in sorted(units.items()) if isinstance(units, dict) else []:
        files = [str(f) for f in (unit or {}).get("files") or [] if isinstance(f, str)]
        if driver_rel in files:
            return [driver if f == driver_rel else f for f in files], {"from": "build_capture", "unit": key}
    if reports is None:
        return list(sources), None
    own, method = target_fuzzer_definitions(driver, cppflags)
    dag_path = reports / "callgraph_dag.json"
    dag = load_json_optional(dag_path, None)
    definers: dict[str, set[str]] = {}
    # Every file defining it, not the one the link repair picks: the fuzzer's own record may come first.
    for key, rec in ((dag or {}).get("functions") or {}).items() if isinstance(dag, dict) else []:
        if not isinstance(rec, dict) or rec.get("is_static") is True or rec.get("header"):
            continue
        name = str(rec.get("name") or str(key).split("#")[-1])
        file = str(rec.get("file") or "")
        if name in own and file and not file.lower().endswith((".h", ".hh", ".hpp", ".hxx", ".inc")):
            definers.setdefault(_tree_rel(file), set()).add(name)
    for name, recs in fb._model_global_variables(dag_path).items():
        if name in own:
            for rec in recs:
                definers.setdefault(_tree_rel(str(rec.get("file") or "")), set()).add(name)
    kept: list[str] = []
    excluded: list[dict[str, Any]] = []
    for src in sources:
        rel = _tree_rel(src)
        if rel != driver_rel and rel in definers:
            excluded.append({"source": src, "symbols": sorted(definers[rel])})
        else:
            kept.append(src)
    return kept, {"from": "unit", "excluded_sources": excluded, "definitions": method}


def _target_fuzzer_prelude(initialize: bool) -> str:
    """Declarations (and the run-once LLVMFuzzerInitialize call) a target fuzz harness needs."""
    lines = [
        "/* Target fuzz module: the target's own fuzz target, renamed by -D in the sidecar cppflags. */",
        f"int {TARGET_EMBEDDED_ENTRY}(const uint8_t *data, size_t size);",
    ]
    if initialize:
        lines += [
            f"int {TARGET_EMBEDDED_INIT}(int *argc, char ***argv);",
            "static int __framac_target_initialized = 0;",
            "static void __framac_target_initialize_once(void) {",
            '    static char framac_target_argv0[] = "framac_target_fuzzer";',
            "    static char *framac_target_argv[2] = {framac_target_argv0, NULL};",
            "    int framac_target_argc = 1;",
            "    char **framac_target_argvp = framac_target_argv;",
            "    if (__framac_target_initialized) {",
            "        return;",
            "    }",
            "    __framac_target_initialized = 1;",
            f"    (void){TARGET_EMBEDDED_INIT}(&framac_target_argc, &framac_target_argvp);",
            "}",
        ]
    return "\n".join(lines)


def _target_fuzzer_invocation(initialize: bool) -> str:
    """The call of the target's fuzz function on the harness's own copy of the input (both builds)."""
    call = f"(void){TARGET_EMBEDDED_ENTRY}(fuzz_buf, fuzz_len);"
    return f"__framac_target_initialize_once();\n    {call}" if initialize else call


def extract_function_prototype(
    entry_fn: str,
    header_include: str | None = None,
    sources: list[str] | None = None,
    cppflags: str = "-I.",
    model: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """
    Locate the C declaration or definition of `entry_fn` in `header_include` or `sources`
    and return its parsed parameter list.
    """
    model_rec = _lookup_model_function(model, entry_fn)
    if model_rec and model_rec.get("signature"):
        sig = model_rec["signature"]
        m = re.search(rf"\b{re.escape(entry_fn)}\s*\((?P<params>.*)\)$", sig.strip())
        if m:
            params_raw = m.group("params").strip()
            if not params_raw or params_raw == "void":
                return []
            parts = _split_top_level_params(params_raw)
            formals = list(model_rec.get("formals") or [])
            parsed_parts = []
            for idx, p in enumerate(parts):
                p_clean = p.strip()
                if idx < len(formals) and formals[idx] and not re.search(rf"\b{re.escape(formals[idx])}\b", p_clean):
                    p_clean = f"{p_clean} {formals[idx]}"
                parsed_parts.append(_parse_c_param(p_clean, idx))
            return parsed_parts

    search_paths = _collect_prototype_search_paths(header_include, sources, cppflags)
    scan = _scan_raw_c_declaration(entry_fn, search_paths)
    if scan is not None:
        _head, params_raw = scan
        if not params_raw or params_raw == "void":
            return []
        parts = _split_top_level_params(params_raw)
        return [_parse_c_param(p, idx) for idx, p in enumerate(parts)]

    raise ValueError(
        f"Could not locate C prototype for function {entry_fn!r} in header {header_include!r} or sources {sources!r}"
    )


def _find_declaring_header(entry_fn: str, cppflags: str, exclude: set[str], max_headers: int = 400) -> str | None:
    """
    Find a header in the -I directories that declares `entry_fn` (used when the requested
    --header does not declare the entry function, e.g. a public header while the entry
    lives in a module-internal header). Returns the header's include name, or None.
    """
    for inc_dir in _include_dirs_from_cppflags(cppflags):
        if not inc_dir.is_dir():
            continue
        for h in sorted(inc_dir.glob("*.h"))[:max_headers]:
            if h.name in exclude:
                continue
            try:
                if extract_function_declaration(entry_fn, str(h), None, cppflags) is not None:
                    return h.name
            except Exception:
                continue
    return None


def _validate_call_expr_arity(entry_fn: str, call_expr: str, sources: list[str], cppflags: str) -> None:
    """
    Validate a custom call expression's argument count against the entry function's
    definition parsed from `sources` (not the DAG's truncated params string, which has
    cost real runs wrong arities, e.g. crypt_init_chacha20_poly takes 9 parameters).
    """
    try:
        params = extract_function_prototype(entry_fn, None, sources, cppflags)
    except ValueError:
        return
    m = re.search(rf"\b{re.escape(entry_fn)}\s*\(", call_expr)
    if not m:
        return
    open_pos = m.end() - 1
    close_pos = _find_matching_paren(call_expr, open_pos)
    if close_pos < 0:
        return
    args_raw = call_expr[open_pos + 1 : close_pos].strip()
    argc = 0 if not args_raw or args_raw == "void" else len(_split_top_level_params(args_raw))
    if argc != len(params):
        raise ValueError(
            f"call_expr passes {argc} argument(s) to {entry_fn!r} but its definition in the sources "
            f"takes {len(params)}; check the arity against the definition, not the DAG params string"
        )


def _is_c_string_param(param: dict[str, Any], next_param: dict[str, Any] | None) -> bool:
    if not param["is_pointer"] or param.get("is_fn_pointer"):
        return False
    pt = param["pointee_type"]
    if pt != "char":
        return False
    if next_param and not next_param["is_pointer"]:
        next_name = next_param["name"].lower()
        if any(k in next_name for k in ("len", "size", "count", "cap")):
            return False
    return True


def _is_buf_len_pair(param: dict[str, Any], next_param: dict[str, Any] | None) -> bool:
    if not param["is_pointer"] or param.get("is_fn_pointer") or next_param is None or next_param["is_pointer"]:
        return False
    pt = param["pointee_type"].lower()
    next_pt = next_param["pointee_type"].lower()
    next_name = next_param["name"].lower()
    is_int_like = any(k in next_pt for k in ("int", "size_t", "ssize_t", "long", "short", "unsigned", "len", "word"))
    if not is_int_like:
        return False
    if any(k in pt for k in ("uint8_t", "unsigned char", "int8_t", "byte", "uchar")) or param["type"].replace(
        "const", ""
    ).strip().startswith("void"):
        return True
    if pt == "char" and any(k in next_name for k in ("len", "size", "count", "cap")):
        return True
    return False


def _build_auto_prototype_invocations(
    entry_fn: str,
    params: list[dict[str, Any]],
) -> tuple[str, str, bool]:
    """
    Synthesize dual Eva (`eva_main`) and LibFuzzer (`LLVMFuzzerTestOneInput`) argument
    unpacking and invocation statements from a parsed C parameter list.
    Returns `(eva_stmt, fuzz_stmt, needs_null_terminate)`.
    """
    if not params:
        return (
            f"(void)input_buf; (void)input_len; {entry_fn}();",
            f"(void)bounded_buf; {entry_fn}();",
            False,
        )

    eva_lines: list[str] = []
    fuzz_lines: list[str] = ["size_t fuzz_off = 0;"]
    eva_args: list[str] = []
    fuzz_args: list[str] = []
    needs_null_terminate = False
    used_primary_buf = False

    i = 0
    while i < len(params):
        p = params[i]
        next_p = params[i + 1] if (i + 1) < len(params) else None

        if _is_buf_len_pair(p, next_p):
            assert next_p is not None
            ptr_cast = f"({p['type']})"
            len_cast = f"({next_p['type']})"
            if not used_primary_buf:
                used_primary_buf = True
                eva_args.append(f"{ptr_cast}fuzz_buf")
                eva_args.append(f"{len_cast}fuzz_len")
                fuzz_args.append(f"{ptr_cast}(fuzz_buf + fuzz_off)")
                fuzz_args.append(f"{len_cast}(fuzz_len - fuzz_off)")
            else:
                vname = f"arg_{i}"
                eva_lines.append(f"uint8_t {vname}[MAX_INPUT_SIZE];")
                eva_lines.append(f"Frama_C_make_unknown((char *){vname}, sizeof({vname}));")
                eva_args.append(f"{ptr_cast}{vname}")
                eva_args.append(f"{len_cast}sizeof({vname})")
                fuzz_lines.append(f"uint8_t {vname}[MAX_INPUT_SIZE];")
                fuzz_lines.append(f"memset({vname}, 0, sizeof({vname}));")
                fuzz_args.append(f"{ptr_cast}{vname}")
                fuzz_args.append(f"{len_cast}sizeof({vname})")
            i += 2
            continue

        if _is_c_string_param(p, next_p):
            ptr_cast = f"({p['type']})"
            if not used_primary_buf:
                used_primary_buf = True
                needs_null_terminate = True
                eva_args.append(f"{ptr_cast}fuzz_buf")
                fuzz_args.append(f"{ptr_cast}(fuzz_buf + fuzz_off)")
            else:
                vname = f"arg_{i}"
                eva_lines.append(f"char {vname}[MAX_INPUT_SIZE + 1];")
                eva_lines.append(f"Frama_C_make_unknown({vname}, MAX_INPUT_SIZE);")
                eva_lines.append(f"{vname}[MAX_INPUT_SIZE] = '\\0';")
                eva_args.append(f"{ptr_cast}{vname}")
                fuzz_lines.append(f"char {vname}[MAX_INPUT_SIZE + 1];")
                fuzz_lines.append(f"memset({vname}, 0, sizeof({vname}));")
                fuzz_args.append(f"{ptr_cast}{vname}")
            i += 1
            continue

        if p.get("is_fn_pointer"):
            eva_args.append("NULL")
            fuzz_args.append("NULL")
            i += 1
            continue

        if p["is_pointer"]:
            pt = p["pointee_type"]
            vname = f"arg_{i}"
            eva_lines.append(_format_c_decl(pt, vname))
            eva_lines.append(f"Frama_C_make_unknown((char *)&{vname}, sizeof({vname}));")
            eva_args.append(f"&{vname}")

            fuzz_lines.append(_format_c_decl(pt, vname))
            fuzz_lines.append(f"memset(&{vname}, 0, sizeof({vname}));")
            fuzz_lines.append(
                f"if (fuzz_len >= fuzz_off + sizeof({vname})) {{ "
                f"memcpy(&{vname}, fuzz_buf + fuzz_off, sizeof({vname})); "
                f"fuzz_off += sizeof({vname}); }}"
            )
            fuzz_args.append(f"&{vname}")
            i += 1
            continue

        # Scalar integer / enum / struct-by-value parameter
        st = p["pointee_type"]
        vname = f"arg_{i}"
        eva_lines.append(_format_c_decl(st, vname))
        eva_lines.append(f"Frama_C_make_unknown((char *)&{vname}, sizeof({vname}));")
        eva_args.append(vname)

        fuzz_lines.append(_format_c_decl(st, vname))
        fuzz_lines.append(f"memset(&{vname}, 0, sizeof({vname}));")
        fuzz_lines.append(
            f"if (fuzz_len >= fuzz_off + sizeof({vname})) {{ "
            f"memcpy(&{vname}, fuzz_buf + fuzz_off, sizeof({vname})); "
            f"fuzz_off += sizeof({vname}); }}"
        )
        fuzz_args.append(vname)
        i += 1

    if not used_primary_buf:
        eva_lines.insert(0, "(void)fuzz_buf; (void)fuzz_len;")
        fuzz_lines.insert(0, "(void)fuzz_buf; (void)fuzz_len;")

    eva_lines.append(f"{entry_fn}({', '.join(eva_args)});")
    fuzz_lines.append(f"{entry_fn}({', '.join(fuzz_args)});")
    eva_stmt = "\n    ".join(eva_lines)
    fuzz_stmt = "\n    ".join(fuzz_lines)
    return eva_stmt, fuzz_stmt, needs_null_terminate


def dispatch_selector_of_text(text: str) -> tuple[str, int] | None:
    """(encoding, case count) of the dispatch switch in harness text, or None when it has none."""
    m = DISPATCH_SWITCH_RE.search(text)
    if not m:
        return None
    if m.group("ident") is not None:
        return str(m.group("enc")), int(m.group("ident"))
    return DISPATCH_SELECTOR_MODULO, int(m.group("mod"))


def dispatch_selector_of(sidecar: dict[str, Any] | None, text: str | None = None) -> str:
    """
    The selector encoding of a dispatch harness: the sidecar's `dispatch_selector`; without a sidecar,
    the harness text's switch. A sidecar without the field is a harness generated before the field
    existed, which selects modulo the case count. A crash artifact's stamp reads the same way.
    """
    if isinstance(sidecar, dict):
        raw = sidecar.get("dispatch_selector")
        return raw if raw in (DISPATCH_SELECTOR_IDENTITY, DISPATCH_SELECTOR_IDENTITY16) else DISPATCH_SELECTOR_MODULO
    found = dispatch_selector_of_text(text) if text else None
    return found[0] if found else DISPATCH_SELECTOR_MODULO


def dispatch_selector_for(n_cases: int) -> str:
    """The selector _build_dispatch_invocation generates for `n_cases` cases."""
    return DISPATCH_SELECTOR_IDENTITY16 if n_cases > DISPATCH_MAX_CASES else DISPATCH_SELECTOR_IDENTITY


def dispatch_selector_width(selector: str) -> int:
    """How many leading input bytes select the case: 2 for `identity16`, else 1."""
    return 2 if selector == DISPATCH_SELECTOR_IDENTITY16 else 1


def dispatch_case_of(first_byte: int, n_cases: int, selector: str) -> int | None:
    """
    The case an input whose selector value is `first_byte` runs (the first byte, or for `identity16`
    the first two bytes little-endian: dispatch_case_of_bytes), or None when the harness rejects it.
    """
    if n_cases <= 0:
        return None
    if selector in (DISPATCH_SELECTOR_IDENTITY, DISPATCH_SELECTOR_IDENTITY16):
        return first_byte if first_byte < n_cases else None
    return first_byte % n_cases


def dispatch_case_of_bytes(prefix: bytes, n_cases: int, selector: str) -> int | None:
    """
    The case an input starting with `prefix` runs: its first dispatch_selector_width(selector) bytes,
    little-endian, decoded by dispatch_case_of. None when the input is shorter than the selector (the
    harness rejects it) or the harness rejects the value.
    """
    width = dispatch_selector_width(selector)
    if len(prefix) < width:
        return None
    return dispatch_case_of(int.from_bytes(prefix[:width], "little"), n_cases, selector)


def _build_dispatch_invocation(cases: list[str], *, runtime_skip: bool = False) -> str:
    """
    One harness that drives several API calls: the first input byte is the index of the case to run
    (identity selector) and the rest of the input is the case's `fuzz_buf`/`fuzz_len`. A first byte at
    or above the case count runs no case and is rejected, so a case appended later never changes the
    case an existing input (corpus, seed, crash file) selects. One byte selects at most
    DISPATCH_MAX_CASES cases. Above that (D7), the first two input bytes, little-endian, are the case
    index (`identity16`, marker DISPATCH_IDENTITY16_MARKER) and the case gets the input after them; a
    harness with at most DISPATCH_MAX_CASES cases is generated exactly as before. More than
    DISPATCH_MAX_CASES_WIDE cases is a ValueError, never a harness whose last cases are never fuzzed.
    Eva sees an unknown selector, so one analysis covers every case (the values at or above the count
    run nothing). Cases must not `return` (the fuzz side frees its buffer after).

    A campaign that already crashed in some cases skips them on the next round via the runtime
    `FRAMAC_FUZZ_SKIP_CASES` environment variable (`runtime_skip=True`, checked by `framac_fuzz_skip_case`)
    or, for compile-time builds, `-DFRAMAC_FUZZ_SKIP_CASES=<bit mask>` (bit i skips case i, cases 0..63)
    and `-DFRAMAC_FUZZ_SKIP_CASES_<k>=<mask>` for cases 64k..64k+63, so the known crash stops ending
    every run. A word not given skips nothing. Eva never sees it.

    Each case also sits in `#if !defined(FRAMAC_EVA_SHARD) || defined(FRAMAC_EVA_SHARD_CASE_<k>)`: an
    Eva shard keeps only its cases in the source (eva_shards.py). The preprocessor keeps line numbers, so
    an obligation has the same (file, line) in every shard that keeps it.

    An input that runs no case (no selector byte, a selector at or above the case count, a skipped
    case) calls FRAMAC_FUZZ_REJECT(): the fuzz entry returns -1 for it, so libFuzzer keeps it out of the
    corpus; in eva_main the macro is empty. A hand-written case whose own length guard turns the input
    away before any call does the same.
    """
    stmts = [c.strip() for c in cases if c and c.strip()]
    if not stmts:
        raise ValueError("entry_style 'dispatch' requires at least one --dispatch-case")
    n = len(stmts)
    if n > DISPATCH_MAX_CASES_WIDE:
        raise ValueError(
            f"a dispatch harness selects its case with at most two input bytes and skips at most "
            f"{DISPATCH_MAX_CASES_WIDE} cases, so it holds at most {DISPATCH_MAX_CASES_WIDE} cases; this one has "
            f"{n}. Split the module into sub-module harnesses (--scope-file), each with at most "
            f"{DISPATCH_MAX_CASES_WIDE} cases"
        )
    case = "harness_selector"
    wide = dispatch_selector_for(n) == DISPATCH_SELECTOR_IDENTITY16
    marker = DISPATCH_IDENTITY16_MARKER if wide else DISPATCH_IDENTITY_MARKER
    switch_head = f"    switch (harness_selector) {{ /* {marker}, {n} cases */"
    # The selector bytes leave the input before the case runs. The same number of lines either way.
    prelude = (
        [
            "if (fuzz_len > 1) {",
            "    uint16_t harness_selector = (uint16_t)(fuzz_buf[0] | (fuzz_buf[1] << 8));",
            "    fuzz_buf += 2;",
            "    fuzz_len -= 2;",
        ]
        if wide
        else [
            "if (fuzz_len > 0) {",
            "    uint8_t harness_selector = fuzz_buf[0];",
            "    fuzz_buf += 1;",
            "    fuzz_len -= 1;",
        ]
    )
    n_words = (n + 63) // 64
    # The mask word of the selected case: word k for cases 64k..64k+63 (no comma, so the -D values
    # never pass through a comma-separated option list).
    word = f"(unsigned long long)({DISPATCH_SKIP_MACRO}_{n_words - 1})" if n_words > 1 else ""
    for k in range(n_words - 2, -1, -1):
        name = DISPATCH_SKIP_MACRO if k == 0 else f"{DISPATCH_SKIP_MACRO}_{k}"
        word = f"({case} < {64 * (k + 1)}U ? (unsigned long long)({name}) : {word})"
    if n_words == 1:
        word = f"((unsigned long long)({DISPATCH_SKIP_MACRO}))"
    if runtime_skip:
        skip_guard = f"#if defined({DISPATCH_SKIP_MACRO}) || defined({DISPATCH_SKIP_FN})"
        lines = [
            *prelude,
            skip_guard,
            "    int harness_skip_case = 0;",
            f"#ifdef {DISPATCH_SKIP_MACRO}",
            f"    /* {DISPATCH_SKIP_ALL_MARKER}: {DISPATCH_SKIP_MACRO}_<k> holds cases 64k..64k+63 */",
        ]
        for k in range(1, n_words):
            lines += [
                f"#ifndef {DISPATCH_SKIP_MACRO}_{k}",
                f"#define {DISPATCH_SKIP_MACRO}_{k} 0ULL",
                "#endif",
            ]
        lines += [
            f"    if ((({word} >> ({case} & 63U)) & 1ULL) != 0ULL) {{ harness_skip_case = 1; }}",
            "#endif",
            f"#ifdef {DISPATCH_SKIP_FN}",
            f"    if (!harness_skip_case && {DISPATCH_SKIP_FN}({case})) {{ harness_skip_case = 1; }}",
            "#endif",
            "    if (!harness_skip_case)",
            "#endif",
            switch_head,
        ]
        for i, stmt in enumerate(stmts):
            lines += [
                f"#if !defined({EVA_SHARD_MACRO}) || defined({EVA_SHARD_MACRO}_CASE_{i})",
                f"    case {i}U: {{ {stmt} }} break;",
                "#endif",
            ]
        lines += [
            # A selector at or above the case count runs no case.
            "    default: FRAMAC_FUZZ_REJECT(); break;",
            "    }",
            skip_guard,
            "    else { FRAMAC_FUZZ_REJECT(); }",
            "#endif",
            "} else { FRAMAC_FUZZ_REJECT(); }",
        ]
        return "\n    ".join(lines)
    # Joined with a newline plus 4 spaces under the template's indent, so nested lines carry 4 more.
    lines = [
        *prelude,
        f"#ifdef {DISPATCH_SKIP_MACRO}",
        f"    /* {DISPATCH_SKIP_ALL_MARKER}: {DISPATCH_SKIP_MACRO}_<k> holds cases 64k..64k+63 */",
    ]
    for k in range(1, n_words):
        lines += [
            f"#ifndef {DISPATCH_SKIP_MACRO}_{k}",
            f"#define {DISPATCH_SKIP_MACRO}_{k} 0ULL",
            "#endif",
        ]
    lines += [
        f"    if ((({word} >> ({case} & 63U)) & 1ULL) == 0ULL)",
        "#endif",
        switch_head,
    ]
    for i, stmt in enumerate(stmts):
        # An Eva shard keeps only its own cases (eva_shards.py): the others leave the source, so Eva never
        # enters them, where a run-time test on the unknown selector would still take every branch.
        lines += [
            f"#if !defined({EVA_SHARD_MACRO}) || defined({EVA_SHARD_MACRO}_CASE_{i})",
            f"    case {i}U: {{ {stmt} }} break;",
            "#endif",
        ]
    lines += [
        # A selector at or above the case count runs no case.
        "    default: FRAMAC_FUZZ_REJECT(); break;",
        "    }",
        # A case the campaign skips calls nothing: libFuzzer keeps the input out of the corpus (H3).
        f"#ifdef {DISPATCH_SKIP_MACRO}",
        "    else { FRAMAC_FUZZ_REJECT(); }",
        "#endif",
        # No selector byte: no case runs.
        "} else { FRAMAC_FUZZ_REJECT(); }",
    ]
    return "\n    ".join(lines)


def _build_invocations(
    entry_fn: str,
    entry_style: str,
    global_buf: str | None = None,
    global_len: str | None = None,
    struct_type: str | None = None,
    call_expr: str | None = None,
    eva_expr: str | None = None,
    fuzz_expr: str | None = None,
    null_terminate: bool = False,
    auto_params: list[dict[str, Any]] | None = None,
    dispatch_cases: list[str] | None = None,
    main_arity: int | None = None,
) -> tuple[str, str]:
    # `main_arity`: the number of parameters of a `stdin` entry's main (None when unknown: argc, argv).
    if entry_style == "dispatch":
        stmt = _build_dispatch_invocation(dispatch_cases or [])
        if null_terminate:
            return _wrap_null_terminated(stmt, stmt)
        return stmt, stmt
    if entry_style == "auto_prototype":
        eva_stmt, fuzz_stmt, auto_nt = _build_auto_prototype_invocations(entry_fn, auto_params or [])
        if null_terminate or auto_nt:
            return _wrap_null_terminated(eva_stmt, fuzz_stmt)
        return eva_stmt, fuzz_stmt
    if entry_style == "buffer_len":
        eva_call, fuzz_call = f"{entry_fn}(input_buf, input_len);", f"{entry_fn}(bounded_buf, size);"
        if null_terminate:
            return _wrap_null_terminated(f"{entry_fn}(fuzz_buf, fuzz_len);", f"{entry_fn}(fuzz_buf, fuzz_len);")
        return eva_call, fuzz_call
    if entry_style == "c_string":
        call_stmt = f"{entry_fn}((const char *)fuzz_buf);"
        return _wrap_null_terminated(call_stmt, call_stmt)
    if entry_style == "custom":
        e_stmt = (eva_expr or call_expr or "").strip()
        f_stmt = (fuzz_expr or call_expr or "").strip()
        if not e_stmt or not f_stmt:
            raise ValueError("entry_style 'custom' requires --call-expr (or both --eva-expr and --fuzz-expr)")
        if null_terminate:
            return _wrap_null_terminated(e_stmt, f_stmt)
        return e_stmt, f_stmt
    if entry_style == "global_buffer":
        if not global_buf:
            raise ValueError("entry_style 'global_buffer' requires global_buf")
        len_eva = f" {global_len} = input_len;" if global_len else ""
        len_fuzz = f" {global_len} = size;" if global_len else ""
        eva_call = (
            f"if (input_len > 0) {{ memcpy((void *){global_buf}, input_buf, input_len); }}{len_eva} {entry_fn}();"
        )
        fuzz_call = f"if (size > 0) {{ memcpy((void *){global_buf}, bounded_buf, size); }}{len_fuzz} {entry_fn}();"
        if null_terminate:
            eva_nt = (
                f"if (input_len > 0) {{ memcpy((void *){global_buf}, input_buf, input_len); }}\n"
                f"    ((char *){global_buf})[input_len < MAX_INPUT_SIZE ? input_len : (MAX_INPUT_SIZE - 1)] = 0;"
                f"{len_eva} {entry_fn}();"
            )
            fuzz_nt = (
                f"if (size > 0) {{ memcpy((void *){global_buf}, bounded_buf, size); }}\n"
                f"    ((char *){global_buf})[size < MAX_INPUT_SIZE ? size : (MAX_INPUT_SIZE - 1)] = 0;"
                f"{len_fuzz} {entry_fn}();"
            )
            return eva_nt, fuzz_nt
        return eva_call, fuzz_call
    if entry_style == "struct_arg":
        if not struct_type:
            raise ValueError("entry_style 'struct_arg' requires struct_type")
        eva_call = (
            f"{struct_type} target_arg;\n"
            f"    Frama_C_make_unknown((char *)&target_arg, sizeof(target_arg));\n"
            f"    (void)input_buf; (void)input_len;\n"
            f"    {entry_fn}(&target_arg);"
        )
        fuzz_call = (
            f"{struct_type} target_arg;\n"
            f"    memset(&target_arg, 0, sizeof(target_arg));\n"
            f"    if (size > 0) {{ memcpy(&target_arg, bounded_buf, size < sizeof(target_arg) ? size : sizeof(target_arg)); }}\n"
            f"    {entry_fn}(&target_arg);"
        )
        return eva_call, fuzz_call
    if entry_style == "void_call":
        return f"(void)input_buf; (void)input_len; {entry_fn}();", f"(void)bounded_buf; {entry_fn}();"
    if entry_style == "argv":
        # CLI-style entry (main(argc, argv)), modeled on upstream share/libc/eva_stubs.c
        # (vendored as docs/upstream/sources/eva_stubs.c). Eva side: nondet argc in [0..5] and five
        # 256-byte argv buffers made unknown. Fuzz side: argv[1] is the input as a NUL-terminated
        # string. The target's main is renamed via -Dmain=__framac_target_main in the sidecar
        # cppflags (see generate_module_harness), so libFuzzer's main does not clash at link time;
        # the -D renames this call and main's declaration consistently. That declaration is the
        # module header's when it declares main, else the one generate_module_harness writes into
        # the harness (_argv_entry_declaration).
        eva_call = (
            "(void)input_buf; (void)input_len; (void)fuzz_buf; (void)fuzz_len;\n"
            "    int argc = Frama_C_interval(0, 5);\n"
            "    char argv0[256], argv1[256], argv2[256], argv3[256], argv4[256];\n"
            "    char *argv[6] = {argv0, argv1, argv2, argv3, argv4, 0};\n"
            "    //@ loop unroll 5;\n"
            "    for (int i = 0; i < 5; i++) {\n"
            "        Frama_C_make_unknown(argv[i], 255);\n"
            "        argv[i][255] = 0;\n"
            "    }\n"
            f"    {entry_fn}(argc, argv);"
        )
        fuzz_call = (
            "char argv1[MAX_INPUT_SIZE + 1];\n"
            "    if (size > 0) { memcpy(argv1, bounded_buf, size); }\n"
            "    argv1[size < MAX_INPUT_SIZE ? size : MAX_INPUT_SIZE] = 0;\n"
            '    char *argv[2] = {(char *)"prog", argv1};\n'
            f"    {entry_fn}(2, argv);"
        )
        return eva_call, fuzz_call
    if entry_style == "stdin":
        return _stdin_invocations(entry_fn, main_arity)
    raise ValueError(f"invalid entry_style: {entry_style!r}")


def _stdin_main_call(entry_fn: str, main_arity: int | None) -> str:
    """
    The call of a `stdin` entry's main: no arguments for a `main(void)` (or K&R `main()`), else the
    program name alone (argc 1), with an empty environment for a three-parameter main.
    """
    if main_arity == 0:
        return f"{entry_fn}();"
    lines = ['char framac_argv0[5] = "prog";', "char *argv[2] = {framac_argv0, 0};"]
    if main_arity is not None and main_arity >= 3:
        lines.append("char *envp[1] = {0};")
        lines.append(f"{entry_fn}(1, argv, envp);")
    else:
        lines.append(f"{entry_fn}(1, argv);")
    return "\n    ".join(lines)


def _stdin_invocations(entry_fn: str, main_arity: int | None) -> tuple[str, str]:
    """
    A program that reads its input from stdin, driven through its `main` (renamed by -Dmain= like an
    `argv` entry). Eva side: main reads Frama-C's libc model of stdin (`__fc_stdin` for stdio, fd 0 for
    `read`), whose contents are any bytes. Fuzz side: framac_stdin_feed (STDIN_FEED_PRELUDE, written
    after the harness's headers) makes the input the whole of fd 0, through a fresh pipe per input, after
    dropping what stdio buffered from the previous input and its EOF flag; an input it cannot feed (larger
    than the pipe's capacity, 64 KiB on Linux) is rejected.
    """
    call = _stdin_main_call(entry_fn, main_arity)
    eva_call = "(void)input_buf; (void)input_len; (void)fuzz_buf; (void)fuzz_len;\n    " + call
    fuzz_call = (
        "if (framac_stdin_feed(bounded_buf, size) != 0) {\n"
        "        FRAMAC_FUZZ_REJECT();\n"
        "    } else {\n"
        "        " + call.replace("\n    ", "\n        ") + "\n"
        "    }"
    )
    return eva_call, fuzz_call


# ---------------------------------------------------------------------------
# Automatic prelude resolution
#
# Module headers in real targets are frequently not self-sufficient: they use
# typedefs, enum constants, or macros defined in a sibling "root" header that
# they never include themselves. resolve_prelude_headers() compiles the
# generated harness with `clang -fsyntax-only` (LibFuzzer branch, i.e. without
# -D__FRAMAC__), collects unresolved identifiers from the diagnostics, finds
# the header in the -I directories that defines them, and #includes it before
# the module header. This replaces the manual
# `--header <root>.h --extra-include <mod>.h` workaround.
# ---------------------------------------------------------------------------

DEFAULT_PRELUDE_MAX_ITERATIONS = 3
_PRELUDE_CLANG_TIMEOUT_S = 120
_DIAG_SYMBOL_RE = re.compile(
    r"^(?P<file>.*?):\d+:\d+:\s+(?:fatal\s+)?error:\s+"
    r"(?:unknown type name|use of undeclared identifier)\s+'(?P<sym>[A-Za-z_]\w*)'",
    re.MULTILINE,
)
_DIAG_FATAL_RE = re.compile(r"^(?P<line>.*?:\d+:\d+:\s+fatal error:.*)$", re.MULTILINE)
_DIAG_ERROR_RE = re.compile(r"^(?P<line>.*?:\d+:\d+:\s+(?:fatal\s+)?error:.*)$", re.MULTILINE)
_C_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_C_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_ENUM_BODY_RE = re.compile(r"\benum\b[^{;]*\{[^{}]*\}", re.DOTALL)


def _normalize_windows_cppflags_backslashes(flags: str) -> str:
    """Convert Windows path backslashes to `/` without corrupting POSIX shell escapes."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(flags)
    while i < n:
        ch = flags[i]
        if quote == "'":
            out.append(ch)
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n:
                nxt = flags[i + 1]
                if nxt in ('"', "\\", "$", "`"):
                    out.append(ch)
                    out.append(nxt)
                    i += 2
                    continue
                out.append("/")
                i += 1
                continue
            out.append(ch)
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = flags[i + 1]
            if nxt in ('"', "'", "\\", "$", "`", " ", "\t", "\n"):
                out.append(ch)
                out.append(nxt)
                i += 2
                continue
            out.append("/")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_cppflags(cppflags: str) -> list[str]:
    flags = cppflags or ""
    if os.name == "nt":
        # shlex (POSIX mode) treats backslashes as escapes; Windows paths use them as separators.
        flags = _normalize_windows_cppflags_backslashes(flags)
    return shlex.split(flags)


def _include_dirs_from_cppflags(cppflags: str) -> list[Path]:
    """Return the -I directories (both `-Idir` and `-I dir` forms) in command-line order, de-duplicated."""
    tokens = _split_cppflags(cppflags)
    dirs: list[Path] = []
    seen: set[str] = set()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        value: str | None = None
        if tok == "-I":
            if i + 1 < len(tokens):
                value = tokens[i + 1]
                i += 1
        elif tok.startswith("-I") and len(tok) > 2:
            value = tok[2:]
        i += 1
        if value is None:
            continue
        key = os.path.normcase(os.path.normpath(value))
        if key in seen:
            continue
        seen.add(key)
        dirs.append(Path(value))
    return dirs


def _candidate_headers(include_dirs: list[Path]) -> list[Path]:
    """
    List *.h files directly inside each -I directory (non-recursive). A basename
    found in an earlier -I directory shadows later ones, mirroring how the
    compiler resolves `#include "<basename>"`.
    """
    seen_names: set[str] = set()
    headers: list[Path] = []
    for d in include_dirs:
        if not d.is_dir():
            continue
        try:
            entries = sorted(d.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for p in entries:
            if p.suffix.lower() != ".h" or not p.is_file():
                continue
            if p.name in seen_names:
                continue
            seen_names.add(p.name)
            headers.append(p)
    return headers


def _strip_c_comments(text: str) -> str:
    return _C_LINE_COMMENT_RE.sub("", _C_BLOCK_COMMENT_RE.sub(" ", text))


def _header_defines_symbol(text: str, symbol: str) -> bool:
    """Heuristic check whether comment-stripped header `text` defines `symbol`."""
    s = re.escape(symbol)
    patterns = (
        # typedef unsigned char Boolean_T;  /  typedef uint8_t Buf_T[4];
        rf"\btypedef\b[^;{{}}]*\b{s}\s*(?:\[[^\]]*\]\s*)*;",
        # typedef void (*Handler_T)(int);
        rf"\btypedef\b[^;{{}}]*\(\s*\*\s*{s}\s*\)",
        # } Mode_T;  /  } Mode_T, *PMode_T;  (closing a typedef struct/union/enum)
        rf"\}}[^;{{}}]*?\b{s}\s*[,;]",
        # #define CMD_NAME_MAX_LEN 32
        rf"^[ \t]*#[ \t]*define[ \t]+{s}\b",
    )
    for pat in patterns:
        if re.search(pat, text, re.MULTILINE):
            return True
    enum_const = re.compile(rf"[{{,]\s*{s}\s*(?:=|,|\}})")
    return any(enum_const.search(m.group(0)) for m in _ENUM_BODY_RE.finditer(text))


def _parse_symbol_diagnostics(output: str) -> dict[str, list[str]]:
    """Map unresolved symbol -> list of files the diagnostic was reported in (discovery order)."""
    found: dict[str, list[str]] = {}
    for m in _DIAG_SYMBOL_RE.finditer(output or ""):
        sym = m.group("sym")
        fpath = m.group("file").strip()
        files = found.setdefault(sym, [])
        if fpath not in files:
            files.append(fpath)
    return found


# Identifiers the C library and POSIX define, and the system header that does: they are never in a
# project header, so the -I search cannot find them (a declaration synthesized without --header that
# names `jmp_buf` or `FILE`). Used only when no project header defines the identifier.
_STD_HEADER_OF: dict[str, str] = {
    **dict.fromkeys(("jmp_buf", "sigjmp_buf"), "<setjmp.h>"),
    **dict.fromkeys(("FILE", "fpos_t", "EOF", "BUFSIZ"), "<stdio.h>"),
    **dict.fromkeys(("va_list",), "<stdarg.h>"),
    **dict.fromkeys(("size_t", "ptrdiff_t", "wchar_t", "NULL", "max_align_t"), "<stddef.h>"),
    **dict.fromkeys(
        (
            *(f"{u}int{w}{n}_t" for u in ("", "u") for w in ("", "_least", "_fast") for n in (8, 16, 32, 64)),
            *(f"{u}INT{n}_MAX" for u in ("", "U") for n in (8, 16, 32, 64)),
            "intptr_t",
            "uintptr_t",
            "intmax_t",
            "uintmax_t",
            "SIZE_MAX",
        ),
        "<stdint.h>",
    ),
    **dict.fromkeys(("bool", "true", "false"), "<stdbool.h>"),
    **dict.fromkeys(("CHAR_BIT", "INT_MAX", "INT_MIN", "UINT_MAX", "LONG_MAX", "LONG_MIN", "ULONG_MAX"), "<limits.h>"),
    **dict.fromkeys(("time_t", "clock_t"), "<time.h>"),
    **dict.fromkeys(("ssize_t", "off_t", "pid_t", "mode_t", "uid_t", "gid_t"), "<sys/types.h>"),
    **dict.fromkeys(("errno",), "<errno.h>"),
    **dict.fromkeys(("sig_atomic_t",), "<signal.h>"),
    **dict.fromkeys(("wint_t", "mbstate_t"), "<wchar.h>"),
    **dict.fromkeys(("socklen_t",), "<sys/socket.h>"),
    **dict.fromkeys(
        ("pthread_t", "pthread_mutex_t", "pthread_cond_t", "pthread_once_t", "pthread_key_t", "pthread_attr_t"),
        "<pthread.h>",
    ),
}


_INCLUDED_FROM_RE = re.compile(r"^In file included from (?P<file>.+?):(?P<line>\d+):\s*$")
_DIAG_SYMBOL_LINE_RE = re.compile(
    r"^(?P<file>.*?):(?P<line>\d+):\d+:\s+(?:fatal\s+)?error:\s+"
    r"(?:unknown type name|use of undeclared identifier)\s+'(?P<sym>[A-Za-z_]\w*)'"
)
_INCLUDE_LINE_RE = re.compile(r"^\s*#\s*include\b")


def _diagnostic_roots(output: str, harness_file: Path, lines: list[str]) -> dict[str, set[str] | None]:
    """
    For each unresolved identifier, the harness `#include` lines (their text) its errors are reached
    through: the first `In file included from <harness>:N:` of the include chain clang prints above an
    error in a header. clang prints that chain only when it differs from the previous diagnostic's, so a
    header error without one is reached through the last chain printed. None for an identifier one of whose
    errors is in the harness's own code, or reached through no `#include` line of the harness: the caller
    then keeps the module header as the place.
    """
    name = harness_file.name
    roots: dict[str, set[str] | None] = {}
    chain_root: int | None = None  # the harness line of the last include chain clang printed
    in_chain = False
    for line in output.splitlines():
        m = _INCLUDED_FROM_RE.match(line)
        if m:
            if not in_chain:
                in_chain = True
                from_harness = Path(m.group("file").replace("\\", "/")).name == name
                chain_root = int(m.group("line")) if from_harness else None
            continue
        in_chain = False
        d = _DIAG_SYMBOL_LINE_RE.match(line)
        if not d:
            continue
        sym = d.group("sym")
        in_harness = Path(d.group("file").replace("\\", "/")).name == name
        text = lines[chain_root - 1].strip() if chain_root is not None and 0 < chain_root <= len(lines) else ""
        known = roots.get(sym, set())
        if in_harness or not _INCLUDE_LINE_RE.match(text):
            roots[sym] = None
        elif known is not None:
            roots[sym] = known | {text}
    return roots


def _merge_roots(roots_of: dict[str, set[str] | None], header: str, roots: set[str] | None) -> None:
    """Add one identifier's roots to the header's that defines it; None (no place known) wins."""
    known = roots_of.get(header, set())
    roots_of[header] = None if roots is None or known is None else known | roots


def _first_line_of(lines: list[str], texts: set[str] | None, limit: int | None = None) -> int | None:
    """The index of the first of `lines` (above `limit`) whose stripped text is one of `texts`, or None."""
    if not texts:
        return None
    end = len(lines) if limit is None else limit
    return next((i for i in range(end) if lines[i].strip() in texts), None)


def _insert_prelude_includes(
    harness_file: Path,
    header_include: str,
    new_headers: list[tuple[str, str | None]],
    anchor: str | None = None,
    roots: dict[str, set[str] | None] | None = None,
) -> None:
    """
    Insert `#include "<hdr>"` lines into the harness. Each entry is (header,
    before) where `before` is an already-included prelude header that depends
    on `header` (it must therefore come first), or None to insert directly
    before the module header line (preserving discovery order). Without a module
    header line, the headers go before `anchor`, the first line of the harness's
    header slot (a declaration synthesized from the sources needs them too).

    When clang showed where the identifiers a header resolves are reached from (`roots[hdr]`: the
    harness `#include` lines their include chains start at, `_diagnostic_roots`), the header goes right
    before the first of them instead. The module header may not need it at all: it may be the target's
    configuration header (`--header config.h`), which every target file includes first, and a project
    header put above it is read without the configuration macros (sudo run-1: `sudo_iolog.h` above
    `config.h` lost its `HAVE_ZLIB_H` union member, and the harness's `struct iolog_file` no longer
    matched the library's: "Definitions of struct iolog_file are not isomorphic").
    """
    lines = harness_file.read_text(encoding="utf-8").splitlines(keepends=True)
    module_line = f'#include "{header_include}"'

    def _find(target: str) -> int | None:
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped == target or stripped.startswith(target + " "):
                return idx
        return None

    for hdr, before in new_headers:
        idx = _find(f'#include "{before}"') if before else None
        if idx is None:
            idx = _first_line_of(lines, (roots or {}).get(hdr))
        if idx is None:
            idx = _find(module_line)
        if idx is None and anchor and anchor.strip():
            idx = _find(anchor.strip())
        if idx is None:
            # Module header line not found: insert before the first quoted include, else at the top.
            idx = next((i for i, line in enumerate(lines) if line.lstrip().startswith('#include "')), 0)
        spelled = hdr if hdr.startswith("<") else f'"{hdr}"'
        lines.insert(idx, f"#include {spelled} /* auto-prelude */\n")
    harness_file.write_text("".join(lines), encoding="utf-8")


_QUOTED_INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"')
EXTRA_INCLUDE_FIRST_MARK = "/* auto-prelude: moved before the header that needs it */"


def _move_extra_include_first(
    harness_file: Path,
    extra: str,
    header_include: str,
    failing_names: set[str],
    anchor: str | None = None,
    roots: set[str] | None = None,
) -> str | None:
    """
    Move the `#include "<extra>"` line of the harness up, before the first of: the module header line
    (without one, the `anchor` line), and any earlier quoted include of a file in `failing_names` (the
    basenames clang reported the unresolved identifiers in). When clang showed which harness includes the
    errors are reached through (`roots`, `_diagnostic_roots`), it goes before the first of those above it
    instead, never above a module header that needed nothing (`_insert_prelude_includes`). Returns the
    harness text as it was, to restore when the move does not help, or None when the line is not below
    such a line (nothing moved).
    """
    before_text = harness_file.read_text(encoding="utf-8")
    lines = before_text.splitlines(keepends=True)
    src = next(
        (i for i, line in enumerate(lines) if (m := _QUOTED_INCLUDE_RE.match(line)) and m.group(1) == extra), None
    )
    if src is None:
        return None
    dst: int | None = _first_line_of(lines, roots, src)
    for i, line in enumerate(lines[:src] if dst is None else []):
        m = _QUOTED_INCLUDE_RE.match(line)
        included = m.group(1) if m else None
        if (
            (included is not None and header_include and included == header_include)
            or (included is not None and Path(included).name in failing_names)
            or (not header_include and anchor and anchor.strip() and line.strip() == anchor.strip())
        ):
            dst = i
            break
    if dst is None:
        return None
    lines.pop(src)
    lines.insert(dst, f'#include "{extra}" {EXTRA_INCLUDE_FIRST_MARK}\n')
    harness_file.write_text("".join(lines), encoding="utf-8")
    return before_text


def resolve_prelude_headers(
    harness_file: Path,
    cppflags: str,
    header_include: str,
    max_iterations: int = DEFAULT_PRELUDE_MAX_ITERATIONS,
    clang: str | None = None,
    runner: Callable[..., Any] = subprocess.run,
    anchor: str | None = None,
    extra_includes: list[str] | None = None,
) -> dict[str, Any]:
    """
    Make the harness self-sufficient by auto-including the headers that define
    identifiers the module header uses but does not declare.

    Runs `clang -fsyntax-only -x c <cppflags> <harness_file>` (without
    -D__FRAMAC__ so the LibFuzzer branch is checked), parses `unknown type name`
    and `use of undeclared identifier` diagnostics, searches *.h files in the
    -I directories for a definition (typedef, closing `} X;`, `#define X`, enum
    constant) and rewrites the harness so the defining headers are included
    before `#include "<header_include>"` (without one, before the `anchor` line:
    the first line of the harness's header slot), or, when the identifiers failed
    only in an include below it, right before that include: the module header may
    be the target's `config.h`, which must stay first. Repeats up to `max_iterations`
    rewrite rounds, re-running clang after each one.

    Identifiers no header of the -I directories defines (the search reads only the
    `*.h` files directly in them, so not `libxml/tree.h`) may still be defined by one
    of the harness's own `extra_includes` (`--extra-include`), which come after the
    module header: each is moved in turn before the module header (or the earlier
    include the identifiers failed in) and clang runs again. The move is kept when
    identifiers are resolved by it and none is new, else undone. The moved headers
    are returned as `extra_includes_first`, in the order the harness includes them.

    Returns a dict with `status` ("clean" | "resolved" | "unresolved" |
    "skipped"), `prelude_headers` (basenames as included), `unresolved_symbols`,
    `iterations` (number of clang runs), `extra_includes_first` and, when skipped,
    `reason`.

    clang also gets the run snapshot's `-idirafter` options (scripts/target_env.py), as every other
    compile of the target does: a header the build generated (libpng's `pnglibconf.h`) is only there.
    They are not searched for definitions and not recorded in the sidecar.
    """
    from target_env import with_include_flags

    harness_file = Path(harness_file)
    result: dict[str, Any] = {
        "status": "skipped",
        "prelude_headers": [],
        "unresolved_symbols": [],
        "iterations": 0,
        "extra_includes_first": [],
    }
    clang_bin = clang or shutil.which("clang")
    if not clang_bin:
        result["reason"] = "clang not found"
        return result

    include_dirs = _include_dirs_from_cppflags(cppflags)
    module_line_include = (header_include or "").replace("\\", "/").strip()
    harness_resolved = harness_file.resolve()
    header_cache: dict[Path, str] = {}

    def _header_text(p: Path) -> str:
        if p not in header_cache:
            try:
                header_cache[p] = _strip_c_comments(p.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                header_cache[p] = ""
        return header_cache[p]

    cmd = [
        clang_bin,
        "-fsyntax-only",
        "-fno-color-diagnostics",
        "-ferror-limit=0",
        "-x",
        "c",
        *_split_cppflags(with_include_flags(cppflags)),
        str(harness_file),
    ]
    prelude: list[str] = []
    moved_first: list[str] = []
    max_rounds = max(0, int(max_iterations))
    rounds = 0
    pending: tuple[Any, str] | None = None  # the clang run that accepted a moved extra include

    def _moved_in_order() -> list[str]:
        try:
            text = harness_file.read_text(encoding="utf-8")
        except OSError:
            return list(moved_first)
        found = [m.group(1) for line in text.splitlines() if (m := _QUOTED_INCLUDE_RE.match(line))]
        return [h for h in found if h in moved_first]

    def _move_an_extra_include(symbols: dict[str, list[str]], output: str) -> tuple[Any, str] | None:
        """
        The last resort before `unresolved` (no header of the -I directories defines what is left, or
        the rewrite rounds are spent). One of the harness's own extra includes may define it, through
        a header in a subdirectory or a system one, which the search does not read; but it comes
        after the header that needs it. Move each in turn before that header and let clang judge: a
        move is kept only when identifiers are resolved, none is new and fewer errors are left.
        Returns the clang run of the move kept (process, output), or None when none helps.
        """
        failing_all = {Path(f.replace("\\", "/")).name for files in symbols.values() for f in files}
        n_errors = len(_DIAG_ERROR_RE.findall(output))
        sym_roots = _diagnostic_roots(output, harness_file, harness_file.read_text(encoding="utf-8").splitlines())
        roots: set[str] | None = set()
        for sym in symbols:
            mine = sym_roots.get(sym)
            roots = None if mine is None or roots is None else roots | mine
        for ext in extra_includes or []:
            if ext in moved_first:
                continue
            before_text = _move_extra_include_first(harness_file, ext, module_line_include, failing_all, anchor, roots)
            if before_text is None:
                continue
            try:
                trial = runner(cmd, capture_output=True, text=True, check=False, timeout=_PRELUDE_CLANG_TIMEOUT_S)
            except OSError, subprocess.SubprocessError:
                harness_file.write_text(before_text, encoding="utf-8")
                return None
            result["iterations"] += 1
            trial_output = f"{getattr(trial, 'stderr', '') or ''}\n{getattr(trial, 'stdout', '') or ''}"
            if (
                set(_parse_symbol_diagnostics(trial_output)) < set(symbols)
                and len(_DIAG_ERROR_RE.findall(trial_output)) < n_errors
            ):
                moved_first.append(ext)
                return trial, trial_output
            harness_file.write_text(before_text, encoding="utf-8")
        return None

    while True:
        if pending is not None:
            (proc, output), pending = pending, None
        else:
            try:
                proc = runner(cmd, capture_output=True, text=True, check=False, timeout=_PRELUDE_CLANG_TIMEOUT_S)
            except (OSError, subprocess.SubprocessError) as exc:
                result.update(status="skipped", reason=f"clang invocation failed: {exc}", prelude_headers=list(prelude))
                return result
            result["iterations"] += 1
            output = f"{getattr(proc, 'stderr', '') or ''}\n{getattr(proc, 'stdout', '') or ''}"
        symbols = _parse_symbol_diagnostics(output)
        result["prelude_headers"] = list(prelude)
        result["extra_includes_first"] = _moved_in_order()

        if not symbols:
            fatal = _DIAG_FATAL_RE.search(output)
            if fatal and not prelude:
                # e.g. module header not found: nothing this resolver can fix.
                result.update(status="skipped", reason=f"clang fatal error: {fatal.group('line').strip()}")
            elif getattr(proc, "returncode", 0) != 0:
                err_m = _DIAG_ERROR_RE.search(output)
                err_line = (
                    err_m.group("line").strip()
                    if err_m
                    else (
                        output.strip().splitlines()[0].strip()
                        if output.strip()
                        else f"clang exited with {proc.returncode}"
                    )
                )
                result.update(status="error", reason=f"clang compile error: {err_line}", unresolved_symbols=[])
            else:
                result.update(status="resolved" if prelude or moved_first else "clean", unresolved_symbols=[])
            return result

        if rounds >= max_rounds:
            pending = _move_an_extra_include(symbols, output)
            if pending is not None:
                continue
            result.update(status="unresolved", unresolved_symbols=list(symbols))
            result["reason"] = f"prelude iteration cap ({max_rounds}) reached"
            return result

        # Collect candidate definitions for every unresolved symbol.
        candidates: dict[str, list[Path]] = {}
        std_headers: dict[str, str] = {}
        for sym, failing_files in symbols.items():
            failing_names = {Path(f.replace("\\", "/")).name for f in failing_files}
            cands: list[Path] = []
            for hdr in _candidate_headers(include_dirs):
                if hdr.resolve() == harness_resolved or hdr.name in prelude:
                    continue
                # A header cannot be its own prelude: skip it when the symbol failed inside it.
                if hdr.name in failing_names:
                    continue
                if _header_defines_symbol(_header_text(hdr), sym):
                    cands.append(hdr)
            candidates[sym] = cands
            if not cands and sym in _STD_HEADER_OF and _STD_HEADER_OF[sym] not in prelude:
                std_headers[sym] = _STD_HEADER_OF[sym]

        coverage: dict[Path, int] = {}
        for cands in candidates.values():
            for hdr in cands:
                coverage[hdr] = coverage.get(hdr, 0) + 1

        new_headers: list[tuple[str, str | None]] = []
        chosen_names: list[str] = []
        unresolved: list[str] = []
        # The harness includes each chosen header's identifiers are reached through: it goes before the
        # first of them (None: one of its identifiers failed elsewhere, the module header is the place).
        sym_roots = _diagnostic_roots(output, harness_file, harness_file.read_text(encoding="utf-8").splitlines())
        roots_of: dict[str, set[str] | None] = {}
        for sym, cands in candidates.items():
            failing_names = {Path(f.replace("\\", "/")).name for f in symbols[sym]}
            if not cands:
                std = std_headers.get(sym)
                if std is None:
                    unresolved.append(sym)
                elif std not in chosen_names:
                    chosen_names.append(std)
                    new_headers.append((std, None))
                if std is not None:
                    _merge_roots(roots_of, std, sym_roots.get(sym))
                continue
            best = sorted(cands, key=lambda p: (-coverage[p], len(str(p)), str(p)))[0]
            _merge_roots(roots_of, best.name, sym_roots.get(sym))
            if best.name in chosen_names:
                continue
            # If the symbol failed inside an earlier prelude header, the new header must precede it.
            before = next((h for h in prelude if h in failing_names), None)
            chosen_names.append(best.name)
            new_headers.append((best.name, before))

        if not new_headers:
            pending = _move_an_extra_include(symbols, output)
            if pending is not None:
                continue
            result.update(status="unresolved", unresolved_symbols=unresolved or list(symbols))
            result["reason"] = "no defining header found in -I directories"
            return result

        _insert_prelude_includes(harness_file, module_line_include, new_headers, anchor, roots_of)
        for hdr_name, before in new_headers:
            if before and before in prelude:
                prelude.insert(prelude.index(before), hdr_name)
            else:
                prelude.append(hdr_name)
        result["prelude_headers"] = list(prelude)
        rounds += 1


def _normalize_dag_cppflag(tok: str) -> str:
    if tok.startswith("-I") and len(tok) > 2:
        norm_dir = _normalize_run_rel_dir(tok[2:])
        return f"-I{norm_dir}"
    return tok


def _normalize_cppflags_dirs(cppflags: str) -> str:
    """Normalize container-absolute `-I/framac-run/...` or `-I/target/...` flags and deduplicate."""
    tokens = _split_cppflags(cppflags)
    out: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "-I" and i + 1 < len(tokens):
            norm_tok = f"-I{_normalize_run_rel_dir(tokens[i + 1])}"
            i += 2
        else:
            norm_tok = _normalize_dag_cppflag(tok)
            i += 1
        if norm_tok.startswith(("-I", "-D", "-U", "-std=")) and norm_tok in out:
            continue
        out.append(norm_tok)
    # Quoted so a value such as -DLOG_PATH="log.txt" keeps its quotes through later shlex splits.
    return serialize_shell_flags(out) or "-I."


def _dag_module_info(dag: dict, module_name: str, unit: str | None = None) -> dict | None:
    """
    The DAG record whose build flags a harness takes: its module's when it is a DAG module, else its
    link unit's (step I5b: the build's own flags, which a path module's scan can contradict). The unit
    is `unit` (given, the sidecar's, or inferred), else the path module's or the cluster's unit.
    """
    modules = dag.get("modules") or {}
    if isinstance(modules.get(module_name), dict):
        return modules[module_name]
    split = (dag.get("submodules") or {}).get(module_name)
    for name in (unit, (dag.get("unit_of_lexer_module") or {}).get(module_name), (split or {}).get("unit")):
        if name and isinstance(modules.get(name), dict):
            return modules[name]
    lexer = (dag.get("lexer_modules") or {}).get(module_name)
    return lexer if isinstance(lexer, dict) else None


def _merge_dag_module_cppflags(module_name: str, out_dir: Path, cppflags: str, unit: str | None = None) -> str:
    """
    If `callgraph_dag.json` exists next to `out_dir` (e.g. `workspace/reports/callgraph_dag.json`),
    normalize and merge its discovered `-I`/`-D` flags and force-included files for `module_name` (its
    link unit's, `_dag_module_info`) into `cppflags`.
    """
    cppflags = _normalize_cppflags_dirs(cppflags)
    dag_candidates = [
        out_dir.parent / "reports" / "callgraph_dag.json",
        Path("workspace/reports/callgraph_dag.json"),
    ]
    for dag_path in dag_candidates:
        if not dag_path.is_file():
            continue
        try:
            dag = json.loads(dag_path.read_text(encoding="utf-8"))
        except OSError, ValueError:
            continue
        dag = dag if isinstance(dag, dict) else {}
        mod_info = _dag_module_info(dag, module_name, unit)
        if not isinstance(mod_info, dict):
            continue
        tokens = _split_cppflags(cppflags)
        caller_has_std = any(t.startswith("-std=") and not is_pre_c99_std(t) for t in tokens)
        for raw_flag in mod_info.get("cppflags") or []:
            if not isinstance(raw_flag, str) or not raw_flag.strip():
                continue
            norm_flag = _normalize_dag_cppflag(raw_flag.strip())
            if not norm_flag.startswith(("-I", "-D", "-U", "-std=")):
                continue
            # Not carried into the harness: a macro value with whitespace (the build allowlist,
            # pipeline_make.check_flags, and e-acsl-gcc's re-split of its flag values both refuse
            # it), and pre-C99 `-std=` flags (the harness code is ours, and needs C99 or later where
            # a build may say -std=c89). A string-valued macro (`-DLOCALEDIR="/usr/share/locale"`)
            # is carried: every flag string keeps it shell-quoted (`_append_cppflag`), and the E-ACSL
            # frontend quotes it again for the shell Frama-C runs its preprocessor through
            # (eacsl_toolchain.build_eacsl_flag_sets). C99+ `-std=` flags (e.g. `-std=c11`,
            # `-std=gnu11`, `-std=c17`) are preserved on link units so WP, Eva and E-ACSL see the
            # build's language standard unless the caller already supplied a C99+ `-std=`.
            if norm_flag.startswith("-D") and any(c.isspace() for c in norm_flag):
                continue
            if norm_flag.startswith("-std=") and (is_pre_c99_std(norm_flag) or caller_has_std):
                continue
            if norm_flag.startswith("-I") and len(norm_flag) > 2:
                validate_path_arg(norm_flag[2:])
            restored = _restore_unquoted_macro_tokens(tokens, norm_flag)
            if restored is not None:
                tokens = restored
            elif norm_flag not in tokens:
                tokens.append(norm_flag)
        # The unit's force-included files (`-include config.h` in the build): without them the
        # harness compiles different code than the build does.
        forced = {tokens[i + 1] for i, t in enumerate(tokens[:-1]) if t in ("-include", "-imacros")}
        for raw in mod_info.get("force_includes") or []:
            if not isinstance(raw, str) or not raw.strip():
                continue
            path = validate_path_arg(_normalize_run_rel_dir(raw))
            if path not in forced:
                tokens.extend(["-include", path])
                forced.add(path)
        cppflags = serialize_shell_flags(tokens) or "-I."
        break
    return cppflags


def _capture_reports_dir(out_dir: Path) -> Path | None:
    """The reports directory holding the run's build capture: next to `out_dir`, else the run's."""
    return next(
        (d for d in (out_dir.parent / "reports", Path("workspace/reports")) if (d / "build_capture.json").is_file()),
        None,
    )


def _capture_source_include_dirs(module_name: str, out_dir: Path, sources: Sequence[str], cppflags: str) -> str:
    """
    `cppflags` with the `-I` / `-iquote` directories the build capture's compiles of the harness `sources`
    search and the flags lack (include_context.source_include_dirs): a source of another link unit (a
    target fuzz module's, a cluster's) is parsed with the module's one set of flags, which must find its
    headers too. Said on stderr; the build adds the same for the sources a link repair adds.
    """
    import include_context as ic

    reports = _capture_reports_dir(out_dir)
    if reports is None or not sources:
        return cppflags
    capture = load_json_optional(reports / "build_capture.json", None)
    dag = load_json_optional(reports / "callgraph_dag.json", None)
    if not isinstance(capture, dict):
        return cppflags
    target_dir = dag.get("target_dir") if isinstance(dag, dict) else None
    out, added = ic.source_include_dirs(cppflags, list(sources), capture, str(target_dir) if target_dir else None)
    if added:
        _feature_warn(
            module_name,
            f"added the include directories of other link units' sources from the build capture: {' '.join(added)}",
        )
    return out


def _drop_pre_c99_std(module_name: str, cppflags: str) -> str:
    """
    `cppflags` without a language standard older than C99 (`-std=gnu90`, `-ansi`), said on stderr. It
    comes from `--cppflags` (the unit's build flags, as for a target fuzzer) or a non-link-unit DAG
    module. The harness code is ours and C99, and Frama-C prints C99 (`restrict` in glibc prototypes),
    which E-ACSL then compiles with these flags: dropped, as the DAG path drops pre-C99 `-std=`.
    """
    tokens = _split_cppflags(cppflags)
    dropped = [t for t in tokens if is_pre_c99_std(t)]
    if not dropped:
        return cppflags
    print(
        f"[generate_harness] {module_name}: dropped {' '.join(dict.fromkeys(dropped))} from the harness "
        "cppflags: the harness and E-ACSL's printed code need C99 or later",
        file=sys.stderr,
    )
    return serialize_shell_flags([t for t in tokens if not is_pre_c99_std(t)]) or "-I."


FEATURE_MACROS_WHY = (
    "the macros the target's command line and own files define before its compiles first enter a system "
    "header, and that a system header tests (glibc's features.h reads _GNU_SOURCE once): -D flags in the "
    "cppflags, so every compile of the harness has them before its first system header, whatever it "
    "force-includes (fc_compat_types.h for Eva and the E-ACSL frontend)"
)
_FEATURE_WARNED: set[tuple[str, str]] = set()


def _feature_warn(module_name: str, text: str) -> None:
    """Say `text` on stderr once per process: an --api generation writes the harness many times."""
    if (module_name, text) not in _FEATURE_WARNED:
        _FEATURE_WARNED.add((module_name, text))
        print(f"[generate_harness] {module_name}: {text}", file=sys.stderr)


def _includes_header(compile_rec: dict, header: str) -> bool:
    """Whether a capture compile's dependency list (`headers`, tree-relative) names the harness header `header`."""
    name = header.replace("\\", "/").strip().lstrip("./")
    return any(h == name or h.endswith("/" + name) for h in (str(x) for x in compile_rec.get("headers") or []))


def _target_feature_macros(
    module_name: str, out_dir: Path, sources: Sequence[str], cppflags: str, headers: Sequence[str] = ()
) -> tuple[str, dict[str, Any] | None]:
    """
    `cppflags` with the target's feature-test macros (scripts/include_context.py `feature_macros_of`) as
    `-D` flags, and the sidecar's `feature_macros` record, or None when there is none. They come from
    `gcc -E -dD` of the build capture's compiles of the harness's `sources` in the DAG's `target_dir`
    that include one of the harness's `headers` (all of them when none does): the macros every one of
    those defines identically before it first enters a system header, and that a system header tests
    (nginx's `_GNU_SOURCE` and `_FILE_OFFSET_BITS`, from ngx_linux_config.h). Those are the translation
    units whose context the harness, which includes the same headers, must have. The flags reach the
    other sources' compiles too (one cppflags per module): `other_sources` lists them. A macro the
    flags already define the same way is `given`; one they define otherwise is the caller's: kept,
    listed in `conflicts` and said on stderr. A compile that cannot be preprocessed (no gcc, an error,
    a timeout) is said on stderr and listed in `failed`; the macros come from the others. Without a
    capture, a compile of the sources or a tree, or with no such macro and no failure, `cppflags` is
    returned unchanged and nothing is recorded.
    """
    import include_context as ic

    reports = next(
        (d for d in (out_dir.parent / "reports", Path("workspace/reports")) if (d / "build_capture.json").is_file()),
        None,
    )
    if reports is None or not sources:
        return cppflags, None
    capture = load_json_optional(reports / "build_capture.json", None)
    dag = load_json_optional(reports / "callgraph_dag.json", None)
    if not isinstance(capture, dict):
        return cppflags, None
    dag = dag if isinstance(dag, dict) else {}
    target_dir = str(dag.get("target_dir") or "").replace("\\", "/")
    prefixes = [target_dir, target_dir[len("/framac-run/") :] if target_dir.startswith("/framac-run/") else ""]
    compiles = ic.compiles_of_sources(capture, sources, [p for p in prefixes if p])
    if not compiles:
        return cppflags, None
    with_headers = [c for c in compiles if any(_includes_header(c, h) for h in headers)]
    scanned = with_headers or compiles
    derived = ic.feature_macros_of(scanned, ic.context_tree(dag, capture))
    if derived["failed"]:
        first = derived["failed"][0]
        _feature_warn(
            module_name,
            f"{len(derived['failed'])} of the module's compiles could not be preprocessed for the target's "
            f"feature-test macros, which are derived from the others only (sidecar feature_macros.failed); "
            f"first: {first['source']}: {first['error']}",
        )
    if not derived["macros"] and not derived["differing"] and not derived["failed"]:
        return cppflags, None
    merged = ic.merge_feature_macros(_split_cppflags(cppflags), derived["macros"])
    for flag in merged["flags"]:
        cppflags = _append_cppflag(cppflags, flag)
    record: dict[str, Any] = {
        "source": "build_capture",
        "why": FEATURE_MACROS_WHY,
        "compiles": derived["compiles"],
        "command": derived.get("command"),
        "macros": derived["macros"],
        "flags": merged["flags"],
    }
    others = sorted({str(c["source"]) for c in compiles if c not in scanned})
    for key, value in (
        ("headers", list(headers) if with_headers else []),
        ("other_sources", others),
        ("late", derived.get("late") or {}),
        ("given", merged["given"]),
        ("conflicts", merged["conflicts"]),
        ("not_carried", merged["not_carried"]),
        ("differing", derived["differing"]),
        ("failed", derived["failed"]),
    ):
        if value:
            record[key] = value
    for c in merged["conflicts"]:
        _feature_warn(
            module_name,
            f"the cppflags give {c['given']}, the target's compiles `{c['derived']}` before their first system "
            "header: kept the cppflags' (sidecar feature_macros.conflicts)",
        )
    for d in derived["differing"]:
        _feature_warn(
            module_name,
            f"{d['macro']} is not defined the same way before the first system header in every compile of the "
            f"harness's sources, so it is left out of the cppflags: {d['compiles']}",
        )
    for n in merged["not_carried"]:
        _feature_warn(module_name, f"feature macro {n['macro']} cannot be passed as a flag ({n['why']}): `{n['line']}`")
    return cppflags, record


def _merge_dag_module_ldflags(module_name: str, out_dir: Path, ldflags: str, unit: str | None = None) -> str:
    """
    `ldflags` followed by the libraries the module's link unit links from outside the project (the
    DAG's `ldflags`, `-lz -lm`), those not already given. The sidecar carries them to every build.
    """
    for dag_path in (out_dir.parent / "reports" / "callgraph_dag.json", Path("workspace/reports/callgraph_dag.json")):
        if not dag_path.is_file():
            continue
        try:
            dag = json.loads(dag_path.read_text(encoding="utf-8"))
        except OSError, ValueError:
            continue
        mod_info = _dag_module_info(dag if isinstance(dag, dict) else {}, module_name, unit)
        if not isinstance(mod_info, dict):
            continue
        try:
            given = shlex.split(ldflags)
        except ValueError:
            return ldflags
        extra = [o for o in mod_info.get("ldflags") or [] if isinstance(o, str) and o.strip() and o not in given]
        return shlex.join([*given, *extra]) if extra else ldflags
    return ldflags


_HARNESS_IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b")


def _infer_harness_unit(
    out_dir: Path, module_name: str, *snippets: str | None, sources: list[str] | None = None
) -> str | None:
    """The link unit of a new harness module, from the run's DAG (module_map.infer_unit, by DAG key)."""
    from module_map import infer_unit

    for dag_path in (out_dir.parent / "reports" / "callgraph_dag.json", Path("workspace/reports/callgraph_dag.json")):
        if dag_path.is_file():
            try:
                dag = json.loads(dag_path.read_text(encoding="utf-8"))
            except OSError, ValueError:
                continue
            idents = sorted({i for s in snippets if s for i in _HARNESS_IDENT_RE.findall(s)})
            return infer_unit(dag if isinstance(dag, dict) else None, module_name, idents, sources)
    return None


def _resolve_overlay_source(work_dir: Path, cand: str) -> str:
    """
    Resolve a run-relative source path against the `workspace/work` overlay by suffix
    match, so DAG entries stored as bare names (`misc.c`) or with a stale directory still
    point at the real overlay file (`workspace/work/src/misc.c`).
    """
    p = Path(cand.replace("\\", "/").strip())
    if p.is_file() or p.is_absolute():
        return cand
    if work_dir.is_dir():
        rel = cand[len("workspace/work/") :] if cand.startswith("workspace/work/") else cand
        matches = sorted(work_dir.glob(f"**/{rel}"), key=lambda m: (len(m.parts), m.as_posix()))
        if matches:
            return f"workspace/work/{matches[0].relative_to(work_dir).as_posix()}"
    return cand


def _link_module_sets(dag: dict[str, Any]) -> dict[str, set[str]] | None:
    """
    Per DAG module (link unit), the modules whose definitions its link can hold: the unit, the project
    modules it links (transitively), and, since a library is linked like the programs that use it, every
    project library linked by a program (or library) whose link holds it. A static archive records no
    links of its own (sudo's libsudo_iolog.a calls libsudo_util and libsudo_eventlog, which its programs
    link next to it). A program nothing links (an executable, a plugin) is in no other module's set.
    None when the DAG has no link units.
    """
    modules = dag.get("modules") or {}
    if dag.get("module_kind") != "link_unit" or not isinstance(modules, dict):
        return None
    import unit_split

    closures = {str(k): unit_split.unit_closure_modules(dag, str(k)) for k in modules}
    sets = {k: set(c) for k, c in closures.items()}
    for closure in closures.values():
        for lib in closure[1:]:
            sets[lib].update(closure[1:])
    return sets


def _dag_unit_key(dag: dict[str, Any], unit: str | None) -> str | None:
    """The DAG module key of link unit `unit`, given as its key or as its path (`lib/util/.libs/libsudo_util.so.0.0.0`)."""
    modules = dag.get("modules") or {}
    if not unit or not isinstance(modules, dict):
        return None
    if isinstance(modules.get(unit), dict):
        return unit
    return next((str(k) for k, m in modules.items() if isinstance(m, dict) and m.get("unit") == unit), None)


_LINE_MARKER_FLAGS_RE = re.compile(r'^#\s*\d+\s+"((?:[^"\\]|\\.)*)"((?:\s+\d+)*)\s*$')
_DECLARATOR_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _system_declared_names(preprocessed: str) -> set[str]:
    """
    The names `gcc -E` output `preprocessed` declares as functions in system headers (line-marker flag 3):
    every identifier followed by `(` on a system header's lines, a superset of what they declare.
    """
    names: set[str] = set()
    in_system = False
    for line in preprocessed.splitlines():
        marker = _LINE_MARKER_FLAGS_RE.match(line)
        if marker:
            in_system = "3" in marker.group(2).split()
        elif in_system and "(" in line:
            names.update(_DECLARATOR_RE.findall(line))
    return names


def _driver_system_names(driver: str, cppflags: str) -> set[str]:
    """The function names target fuzzer `driver` gets from system headers (its `gcc -E`), none when that fails."""
    path = Path(driver)
    if not path.is_file():
        path = Path("workspace/work") / driver
    pre = _preprocess_driver(path.as_posix(), cppflags)
    return _system_declared_names(pre) if pre else set()


def _merge_dag_harness_sources(
    out_dir: Path,
    sources: list[str],
    include_source: bool,
    *invocation_snippets: str | None,
    module_name: str | None = None,
    flow_meta: dict[str, Any] | None = None,
    unit: str | None = None,
    system_names: Collection[str] = (),
) -> list[str]:
    """
    If `callgraph_dag.json` exists next to `out_dir` and `include_source` is False,
    inspect identifiers referenced in the harness invocation snippets (`entry_fn`,
    `call_expr`, `eva_expr`, `fuzz_expr`, a target fuzzer's whole text), resolve any in-tree
    functions or header `static inline` wrappers via the DAG, and append their module
    `required_sources` (preserving `workspace/work/` prefix conventions from `sources` and
    respecting explicit sub-module slices).

    Only code names something: comments and string or character literals are masked first (sudo's
    fuzz_sudo_conf.c printed "Set disable_coredump %s" and pulled in sudo's front end).

    A system function the target also defines (sudo's own program interposes libc's getenv and putenv
    in src/env_hooks.c) is the system's for a harness whose link holds no such definition: with the
    harness's link unit `unit` known (a link-unit DAG), a system name resolves only to a definition that
    link can hold (`_link_module_sets`, or a file of `sources`). A name is a system one when
    `system_names` holds it (what the target fuzzer's system headers declare, `_driver_system_names`)
    or when a final link of the target (a program or shared library, never an archive) calls it as an
    external function without linking any of its project
    definitions. Any other name resolves as it always did, wherever it is defined: a fuzzer's own link
    can add another program's objects (sudo's fuzz_sudoers links visudo's check_aliases.o). The names
    left out are recorded in `flow_meta["names_outside_link"]` (name and the DAG keys of the definitions
    it would have taken).

    For an address-flow cluster (`module_name` is a DAG submodule with `reach: address_flow`,
    scripts/unit_split.py), the files appended are instead those of the address-flow reach of the
    cluster's anchors and the functions the harness names (`_flow_harness_sources`): the cluster's
    `build_sources` when it names none outside the cluster. A lexer module's closure follows every
    signature-matched indirect edge, and on nginx is the whole program.
    """
    norm_sources = [_normalize_run_rel_dir(s) for s in sources if isinstance(s, str) and s.strip()]
    if include_source or not norm_sources:
        return list(norm_sources)
    dag_candidates = [
        out_dir.parent / "reports" / "callgraph_dag.json",
        Path("workspace/reports/callgraph_dag.json"),
    ]
    dag: dict[str, Any] | None = None
    for dag_path in dag_candidates:
        if not dag_path.is_file():
            continue
        try:
            loaded = json.loads(dag_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                dag = loaded
                break
        except OSError, ValueError:
            continue
    if not dag:
        return list(norm_sources)

    functions_map = dag.get("functions") or {}
    modules_map = dag.get("modules") or {}
    if not isinstance(functions_map, dict) or not isinstance(modules_map, dict):
        return list(norm_sources)

    from acsl_ast import mask_comments_and_literals

    referenced_idents: set[str] = set()
    for snippet in invocation_snippets:
        if snippet:
            code = mask_comments_and_literals(snippet, acsl="blank", on_error="mask")
            referenced_idents.update(_HARNESS_IDENT_RE.findall(code))

    def _in_sources(file: object) -> bool:
        return isinstance(file, str) and any(s == file or s.endswith("/" + file) for s in norm_sources)

    # A name defined in several files is keyed `file#name` in the DAG, never by the name alone.
    colliding: dict[str, list[str]] = {}
    for key, rec in functions_map.items():
        if "#" in str(key) and isinstance(rec, dict) and rec.get("name"):
            colliding.setdefault(str(rec["name"]), []).append(str(key))

    # What each link unit's link can hold (None: no link units), the harness's (None: no filter), and
    # the link units each definition is compiled into.
    link_sets = _link_module_sets(dag)
    unit_key = _dag_unit_key(dag, unit) if link_sets is not None else None
    link_modules = link_sets.get(unit_key) if link_sets is not None and unit_key else None
    module_of_unit = {
        str(m.get("unit")): str(k) for k, m in modules_map.items() if isinstance(m, dict) and m.get("unit")
    }
    external_of: dict[str, list[str]] = {}
    if link_modules is not None:
        for mod_key, info in modules_map.items():
            if not isinstance(info, dict) or info.get("kind") == "static_lib":
                # An archive's link is not final: what it calls a program may define (sudo's fuzz stub
                # library calls sudo_gettime_mono_v1, which libsudo_util defines).
                continue
            for callee in info.get("external_callees") or []:
                if isinstance(callee, str):
                    external_of.setdefault(callee, []).append(str(mod_key))

    def _def_modules(key: str) -> set[str]:
        rec = functions_map.get(key) or {}
        mods = {module_of_unit.get(str(u)) for u in rec.get("units") or []} | {rec.get("module")}
        return {m for m in mods if isinstance(m, str)}

    def _system_name(ident: str) -> bool:
        """Whether `ident` is a system function: declared by the system headers, or one a final link calls as such."""
        if ident in system_names:
            return True
        keys = [ident] if ident in functions_map else colliding.get(ident) or []
        defs = [k for k in keys if isinstance(functions_map.get(k), dict) and not functions_map[k].get("is_static")]
        return any(
            not any(_def_modules(k) & (link_sets or {}).get(mod, set()) for k in defs)
            for mod in external_of.get(ident) or []
        )

    def _linkable(ident: str, key: str) -> bool:
        """Whether the harness may mean definition `key` of `ident` (always, but for a system name its link lacks)."""
        rec = functions_map.get(key)
        if link_modules is None or not isinstance(rec, dict) or rec.get("header") or rec.get("model_only"):
            return True
        if _def_modules(key) & link_modules or _in_sources(rec.get("file")):
            return True
        return not _system_name(ident)

    def _colliding_keys(ident: str) -> list[str]:
        """The definition the harness means: one in its sources, else the only external one it may mean."""
        keys = sorted(colliding.get(ident) or [])
        in_sources = [k for k in keys if _in_sources(functions_map[k].get("file"))]
        if in_sources:
            return in_sources
        external = [k for k in keys if not functions_map[k].get("is_static") and _linkable(ident, k)]
        if len(external) > 1 and link_modules is not None:
            # Several programs define it: the one the harness's link holds, when exactly one does.
            external = [k for k in external if _def_modules(k) & link_modules]
        return external if len(external) == 1 else []

    aliases = dag.get("macro_aliases") or {}
    target_fns: set[str] = set()
    outside_link: dict[str, set[str]] = {}

    def _take(ident: str, keys: list[str]) -> None:
        for key in keys:
            if _linkable(ident, key):
                target_fns.add(key)
            else:
                outside_link.setdefault(ident, set()).add(key)

    for ident in referenced_idents:
        if ident in functions_map:
            _take(ident, [ident])
        else:
            meant = _colliding_keys(ident)
            target_fns.update(meant)
            outs = [k for k in sorted(colliding.get(ident) or []) if not functions_map[k].get("is_static")]
            if not meant and outs and not any(_linkable(ident, k) for k in outs):
                # Every external definition lies outside the link (an ambiguous name stays silent).
                outside_link.setdefault(ident, set()).update(outs)
        # A macro alias the build defines (the Phase 0 model's): alias -> DAG keys it expands to.
        # Judged by the function's own name: `strlcpy` expanding to the project's `sudo_strlcpy` is no
        # system function, whatever libc declares.
        alias_keys = aliases.get(ident) if isinstance(aliases, dict) else None
        for key in [alias_keys] if isinstance(alias_keys, str) else alias_keys or []:
            if isinstance(key, str) and isinstance(functions_map.get(key), dict):
                _take(str(functions_map[key].get("name") or key.rpartition("#")[2]), [key])
    if outside_link and flow_meta is not None:
        flow_meta["names_outside_link"] = [
            {"name": name, "definitions": sorted(keys)} for name, keys in sorted(outside_link.items())
        ]

    global_vars_map = dag.get("global_variables") or {}
    target_globals: set[str] = set()
    if isinstance(global_vars_map, dict) and global_vars_map:
        globs_by_name: dict[str, list[str]] = {}
        for gid, grec in global_vars_map.items():
            if not isinstance(grec, dict):
                continue
            gname = str(grec.get("name") or str(gid).rpartition("#")[2])
            if gname:
                globs_by_name.setdefault(gname, []).append(str(gid))
        for ident in referenced_idents:
            if ident in global_vars_map:
                target_globals.add(ident)
                continue
            cands = sorted(globs_by_name.get(ident) or [])
            if not cands:
                continue
            in_src = [
                g
                for g in cands
                if any(
                    s == global_vars_map[g].get("file") or s.endswith("/" + str(global_vars_map[g].get("file")))
                    for s in norm_sources
                )
            ]
            if in_src:
                target_globals.update(in_src)
                continue
            ext = [g for g in cands if not global_vars_map[g].get("static")]
            if len(ext) == 1:
                target_globals.add(ext[0])
            elif len(cands) == 1:
                target_globals.add(cands[0])

    flow_rels = _flow_harness_sources(dag, module_name, target_fns, target_globals, meta_out=flow_meta)
    if not target_fns and not target_globals and flow_rels is None:
        return list(norm_sources)

    # Determine whether `sources` uses a prefix like `workspace/work/`
    prefix = ""
    first_norm = norm_sources[0]
    if first_norm.startswith("workspace/work/"):
        prefix = "workspace/work/"
    elif (out_dir.parent / "work").is_dir() and first_norm.startswith(
        (out_dir.parent / "work").as_posix().rstrip("/") + "/"
    ):
        prefix = (out_dir.parent / "work").as_posix().rstrip("/") + "/"

    def _rel_path(p: str) -> str:
        clean = _normalize_run_rel_dir(p)
        return clean[len(prefix) :] if (prefix and clean.startswith(prefix)) else clean

    caller_rel_set = {_rel_path(s) for s in norm_sources}
    merged = list(norm_sources)
    seen_rel = set(caller_rel_set)
    # The unit module owning each source (a link-unit DAG's `files` partition the sources).
    owner_of: dict[str, str] = {}
    for mod_key, info in modules_map.items():
        for f in (info.get("files") if isinstance(info, dict) else None) or []:
            if isinstance(f, str):
                owner_of.setdefault(f, str(mod_key))

    def _append(rel: str) -> None:
        rel_clean = _rel_path(rel)
        if rel_clean in seen_rel:
            return
        cand = f"{prefix}{rel_clean}" if (prefix and not rel_clean.startswith(prefix)) else rel_clean
        merged.append(_resolve_overlay_source(out_dir.parent / "work", cand))
        seen_rel.add(rel_clean)

    if flow_rels is not None:
        for rel in flow_rels:
            _append(rel)
        return merged

    for fn_name in sorted(target_fns):
        fn_rec = functions_map.get(fn_name)
        if not isinstance(fn_rec, dict) or fn_rec.get("model_only"):
            # A function the real build does not define (nettle's getopt, which glibc provides): its
            # model file is not one the build compiles, and the harness links the build's definition.
            continue
        mod_name = fn_rec.get("module")
        mod_info = modules_map.get(mod_name) if isinstance(mod_name, str) else None
        # With link units (step I5b) a callee's sources are its lexer module's closure, as before,
        # not its whole unit's: a unit can hold files only some builds compile (x509-parser.c's
        # Frama-C-only `main`), and a harness should pull in what its callees need. A lexer module is
        # a directory, though, and can span units (libpng's contrib/ holds eight programs, each with
        # its own `main`): a file another unit owns is dropped unless the function's unit links it.
        # The project libraries the unit links come in whole, as the build links them: the model
        # parses each unit apart, so no call edge leads from a program into its library.
        unit_list = (
            [s for s in mod_info["required_sources"] if isinstance(s, str)]
            if isinstance(mod_info, dict) and isinstance(mod_info.get("required_sources"), list)
            else []
        )
        unit_sources = set(unit_list)
        lexer_info = (dag.get("lexer_modules") or {}).get(fn_rec.get("lexer_module") or "")
        if isinstance(lexer_info, dict) and isinstance(lexer_info.get("required_sources"), list):
            closure = [s for s in lexer_info["required_sources"] if isinstance(s, str)]
            kept = [s for s in closure if owner_of.get(s) in (None, mod_name) or s in unit_sources]
            fn_file = fn_rec.get("file")
            kept = kept or ([fn_file] if isinstance(fn_file, str) else [])
            kept += [s for s in unit_list if owner_of.get(s) not in (None, mod_name) and s not in kept]
            mod_info = {"required_sources": kept}
        extra_rels: list[str] = []
        if isinstance(mod_info, dict) and isinstance(mod_info.get("required_sources"), list):
            extra_rels.extend(s for s in mod_info["required_sources"] if isinstance(s, str))
        elif isinstance(fn_rec.get("file"), str):
            extra_rels.append(fn_rec["file"])
        for rel in extra_rels:
            _append(rel)
    return merged


def _flow_harness_sources(
    dag: dict[str, Any],
    module_name: str | None,
    named: set[str],
    extra_globals: set[str] | None = None,
    *,
    meta_out: dict[str, Any] | None = None,
) -> list[str] | None:
    """
    The files (as the DAG names them) a harness of address-flow cluster `module_name` compiles: the
    `build_sources` (scripts/unit_split.py `build_plan`) of the address-flow reach of the cluster's
    anchors and of the unit/linked-library functions (`named`) and globals (`extra_globals`) the
    harness names. Without any extra function or global outside the cluster, returns the cluster's
    own `build_sources`. When widened, records `flow_build_sources` in `meta_out` (so `harness_<mod>.json`
    stays synchronized with `fuzz_build._flow_cluster_files`) and warns on stderr if the widened
    reach exceeds `dag["unit_split"]` thresholds. None when `module_name` is no address-flow cluster.
    """
    sub = (dag.get("submodules") or {}).get(module_name or "")
    if (
        not isinstance(sub, dict)
        or sub.get("reach") != "address_flow"
        or not isinstance(sub.get("build_sources"), list)
    ):
        return None
    import unit_split

    functions = dag.get("functions") or {}
    global_vars = dag.get("global_variables") or {}
    unit_name = str(sub.get("unit") or "")
    own_keys, all_keys = unit_split.unit_closure_keys(dag, unit_name)
    all_set = set(all_keys)
    own_set = set(own_keys)
    sub_fns = set(sub.get("functions") or [])
    sub_globs = set(sub.get("globals") or [])
    extra_fns = {k for k in named if k in all_set} - sub_fns
    extra_g = {g for g in (extra_globals or ()) if g in global_vars} - sub_globs
    if not extra_fns and not extra_g:
        return [str(f) for f in sub["build_sources"]]
    starts = [*(sub.get("anchors") or []), *sorted(extra_fns)]
    fns, globs = unit_split.flow_reach(functions, global_vars, starts, all_set, extra_globals=extra_g)
    widened = [
        str(f)
        for f in unit_split.build_plan(functions, global_vars, own_keys, fns, globs, closure_keys=all_keys)[
            "build_sources"
        ]
    ]
    base_set = {str(f) for f in sub["build_sources"]}
    if set(widened) != base_set:
        if meta_out is not None:
            meta_out["flow_build_sources"] = widened
        if "over_limit" not in sub:
            limits = dag.get("unit_split") or {}
            max_fns = int(limits.get("max_functions") or unit_split.MAX_FUNCTIONS)
            max_lines = int(limits.get("max_lines") or unit_split.MAX_LINES)
            n_fns, n_lines = unit_split.unit_size(functions, fns & own_set)
            if n_fns > max_fns or n_lines > max_lines:
                print(
                    f"warning: harness for {module_name} widened address-flow reach to {n_fns} functions / "
                    f"{n_lines} lines (exceeds cluster limit {max_fns} functions / {max_lines} lines)",
                    file=sys.stderr,
                )
    return widened


def _entry_file(functions: dict, entry_fn: str, sources: list[str]) -> str | None:
    """
    The file (as the DAG names it) of the entry function the harness calls: the one among the harness's
    sources defining a function of that name, when exactly one does. None otherwise.
    """
    srcs = [s for s in _norm_scope_files(sources) if s]
    name = entry_fn.split("#")[-1]
    files = set()
    for key, rec in functions.items():
        if not isinstance(rec, dict) or (rec.get("name") or str(key).split("#")[-1]) != name:
            continue
        f = str(rec.get("file") or "").replace("\\", "/")
        if f and any(s == f or s.endswith("/" + f) or f.endswith("/" + s) for s in srcs):
            files.add(f)
    return files.pop() if len(files) == 1 else None


def _trust_reachability(out_dir: Path, entry_fn: str, sources: list[str] | None = None) -> tuple[str, str] | None:
    """
    The entry function's reachability from its trust (scripts/trust.py, step I7), read from the run's
    DAG: (`untrusted_surface` at a trust boundary, else `internal_api`; `trust:<deciding rule>`). The
    entry function's own record decides when the harness's `sources` name its file, so a same-named
    function elsewhere keeps its own trust; otherwise same-named records merge (untrusted wins).
    None when the DAG or the function's trust is missing.
    """
    from trust import function_trust, reachability_of

    for dag_path in (out_dir.parent / "reports" / "callgraph_dag.json", Path("workspace/reports/callgraph_dag.json")):
        if not dag_path.is_file():
            continue
        try:
            dag = json.loads(dag_path.read_text(encoding="utf-8"))
        except OSError, ValueError:
            continue
        functions = dag.get("functions") if isinstance(dag, dict) else None
        if not isinstance(functions, dict):
            continue
        entry_file = _entry_file(functions, entry_fn, sources or [])
        trust = function_trust(functions, entry_fn, entry_file) if entry_file else None
        if trust is None:
            trust = function_trust(functions, entry_fn)
        if trust is None:
            for key in (dag.get("macro_aliases") or {}).get(entry_fn) or []:
                trust = trust or function_trust(functions, key)
        reach = reachability_of(trust)
        if reach and trust is not None:
            return reach, f"trust:{trust.get('source')}"
        return None
    return None


_FUZZ_FN_BLOCK_RE = re.compile(
    r"/\*\s*\n\s*\*\s*LibFuzzer Entry Point.*?^int LLVMFuzzerTestOneInput\(const uint8_t \*data, size_t size\)\s*\{.*?^\}",
    re.DOTALL | re.MULTILINE,
)


def _main_entry_params(
    entry_fn: str, sources: list[str], cppflags: str, headers: Sequence[str] = ()
) -> list[dict[str, Any]] | None:
    """
    The parameters of a program's `main` (an `argv` or `stdin` entry): the definition in `sources`
    decides; without one, the first of the harness's `headers` that declares it does. None when
    neither shows it.
    """
    for hdr, srcs in ((None, sources), *((h, None) for h in headers if h)):
        try:
            return extract_function_prototype(entry_fn, hdr, srcs, cppflags)
        except ValueError:
            continue
    return None


def _check_argv_entry(
    module_name: str, entry_fn: str, sources: list[str], cppflags: str, headers: Sequence[str] = ()
) -> None:
    """
    An argv entry calls `main(argc, argv)`: a `main(void)` takes no arguments, so the input cannot
    reach it that way (it reads stdin, a fixed file, or nothing). Fail with what to do instead of
    writing a harness that does not compile. A main found in neither the sources nor the headers
    (_main_entry_params) is left to the compiler.
    """
    params = _main_entry_params(entry_fn, sources, cppflags, headers)
    if params is None or params:
        return
    raise ValueError(
        f"{entry_fn}() of module {module_name!r} takes no arguments: an argv harness cannot pass it the "
        "input. If the program reads its input from stdin, give --entry-style stdin. If it reads no input, "
        f"record the gap: harness_reach.py exempt --module {module_name} --reason '<why>'; otherwise give "
        "--entry-style custom with --call-expr."
    )


def _argv_entry_declaration(entry_fn: str, sources: list[str], cppflags: str) -> str:
    """
    The declaration of an argv entry (`main`) for a harness whose headers do not declare it: a
    program's main is rarely in its module header, and calling it undeclared is an implicit function
    declaration, an error under clang and E-ACSL. The target's own definition gives it (so a
    `const char *argv[]` main keeps its types), else the canonical `int <entry_fn>(int argc, char **argv);`.
    Written into the harness, it is renamed by the sidecar's -Dmain= together with the call.
    """
    decl = extract_function_declaration(entry_fn, None, sources, cppflags)
    return decl or f"int {entry_fn}(int argc, char **argv);"


@contextlib.contextmanager
def harness_files_kept_on_failure(out_dir: Path, module_name: str) -> Iterator[None]:
    """
    Run a harness generation so that a failure leaves harness_<module>.{c,json} as they were before
    it (the previous files back, or none): a half-written harness must not reach the reach gate or
    `pipeline_make.py gen`. Nested uses restore to the state the outermost one saw.
    """
    paths = [out_dir / f"harness_{module_name}.c", out_dir / f"harness_{module_name}.json"]
    saved: dict[Path, bytes | None] = {}
    for path in paths:
        try:
            saved[path] = path.read_bytes()
        except OSError:
            saved[path] = None
    try:
        yield
    except BaseException:
        for path, data in saved.items():
            try:
                if data is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_bytes(data)
            except OSError:
                pass
        raise


def generate_module_harness(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """
    Write harness_<module>.{c,json} (_generate_module_harness has the parameters). A generation that
    fails, including a harness that does not compile once the prelude is resolved
    (`fail_on_compile_error`, on by default), leaves the previous files as they were.
    """
    bound = inspect.signature(_generate_module_harness).bind(*args, **kwargs)
    with harness_files_kept_on_failure(Path(bound.arguments["out_dir"]), str(bound.arguments["module_name"])):
        return _generate_module_harness(*args, **kwargs)


def _generate_module_harness(
    module_name: str,
    sources: list[str],
    header_include: str | None,
    entry_fn: str,
    max_input_size: int,
    cppflags: str,
    out_dir: Path,
    reachability: str | None = None,
    contract_notes: list[str] | None = None,
    entry_style: str = "buffer_len",
    global_buf: str | None = None,
    global_len: str | None = None,
    struct_type: str | None = None,
    include_source: bool = False,
    stubbed_callees: list[str] | None = None,
    extra_includes: list[str] | None = None,
    static_analysis_includes: list[str] | None = None,
    compat_includes: list[str] | None = None,
    self_harnessed: bool = False,
    call_expr: str | None = None,
    eva_expr: str | None = None,
    fuzz_expr: str | None = None,
    null_terminate: bool = False,
    auto_args: bool = False,
    auto_prelude: bool = True,
    prelude_max_iterations: int = DEFAULT_PRELUDE_MAX_ITERATIONS,
    prelude_clang: str | None = None,
    prelude_runner: Callable[..., Any] | None = None,
    ldflags: str = "",
    dispatch_cases: list[str] | None = None,
    unit: str | None = None,
    scope_files: list[str] | None = None,
    target_fuzzer: str | None = None,
    target_fuzzer_id: str | None = None,
    fail_on_compile_error: bool = True,
    file_scope: list[str] | None = None,
) -> dict[str, Any]:
    # `file_scope`: one-line definitions placed right after the headers (the --api generator's callback
    # stubs, api_harness.callback_stub), so cases can name them.
    # A target fuzz module (--target-fuzzer): the harness calls the target's own fuzz function, renamed
    # by -D (see the rename path below), on its own copy of the input. It answers for its fuzzer file only.
    target_fuzzer_record: dict[str, Any] | None = None
    target_fuzzer_snippet: str | None = None
    if target_fuzzer is not None:
        if self_harnessed:
            raise ValueError("--target-fuzzer and --self-harnessed are mutually exclusive")
        if not unit:
            raise ValueError("--target-fuzzer requires --unit (the link unit the fuzzer exercises)")
        tf_src = _normalize_run_rel_dir(target_fuzzer)
        if Path(tf_src).suffix.lower() != ".c":
            raise ValueError(f"--target-fuzzer {target_fuzzer!r}: only C fuzz targets (.c) are supported")
        target_fuzzer_snippet = _read_target_fuzzer_text(tf_src)
        if target_fuzzer_snippet is None:
            raise ValueError(f"--target-fuzzer {target_fuzzer!r}: file not found")
        if not _FUZZER_ENTRY_DEF_RE.search(target_fuzzer_snippet):
            raise ValueError(f"--target-fuzzer {target_fuzzer!r} does not define LLVMFuzzerTestOneInput")
        target_fuzzer_record = {
            "id": resolve_target_fuzzer_id(tf_src, target_fuzzer_id),
            "source": tf_src,
            "initialize": bool(_FUZZER_INIT_DEF_RE.search(target_fuzzer_snippet)),
        }
        norm_given = [_normalize_run_rel_dir(s) for s in sources if isinstance(s, str) and s.strip()]
        sources = list(sources) if tf_src in norm_given else [*sources, tf_src]
        entry_fn = TARGET_EMBEDDED_ENTRY
        entry_style = "buffer_len"
        auto_args = False
        scope_files = [tf_src]
    if auto_args:
        entry_style = "auto_prototype"
    # Reachability: explicit, else from the entry function's trust (step I7), else from the entry style.
    # A target fuzz target takes untrusted input by definition.
    reachability_source = "explicit"
    if reachability is None and target_fuzzer_record is not None:
        reachability, reachability_source = "untrusted_surface", "target_fuzzer"
    if reachability is None:
        from_trust = _trust_reachability(out_dir, entry_fn, sources)
        if from_trust is not None:
            reachability, reachability_source = from_trust
        else:
            reachability = "internal_api" if entry_style == "auto_prototype" else "untrusted_surface"
            reachability_source = "entry_style"
    if reachability not in ("untrusted_surface", "internal_api"):
        raise ValueError(f"invalid reachability: {reachability!r}")
    if entry_style not in VALID_ENTRY_STYLES:
        raise ValueError(f"invalid entry_style: {entry_style!r}")

    effective_self_harnessed = bool(self_harnessed or entry_fn == "LLVMFuzzerTestOneInput")

    tpl_dir = resolve_template_dir()
    harness_tpl = (tpl_dir / "harness_dual.c.template").read_text(encoding="utf-8")

    out_dir.mkdir(parents=True, exist_ok=True)
    harness_file = out_dir / f"harness_{module_name}.c"
    harness_meta_file = out_dir / f"harness_{module_name}.json"
    norm_ldflags = (ldflags or "").strip()

    # A repair that regenerates the harness keeps what its previous sidecar recorded (see below).
    previous = load_json_optional(harness_meta_file, {})
    previous = previous if isinstance(previous, dict) else {}
    # The link unit this harness module belongs to (step I5b; scripts/module_map.py): given, kept from
    # the previous sidecar, else inferred from the DAG. Null without link units (path modules). The
    # harness takes its unit's build flags, so a cluster or a freely named harness gets them too.
    unit = (
        unit
        or previous.get("unit")
        or _infer_harness_unit(
            out_dir, module_name, entry_fn, call_expr, eva_expr, fuzz_expr, *(dispatch_cases or []), sources=sources
        )
    )
    # The files whose functions a sub-module answers for at the reach gate (module_map.scope_functions):
    # given, else kept from the previous sidecar; empty means the sidecar's `sources`.
    scope = previous_scope_files(previous) if scope_files is None else _norm_scope_files(scope_files)

    norm_header, norm_cppflags = _normalize_header_include(header_include, cppflags)
    norm_cppflags = _merge_dag_module_cppflags(module_name, out_dir, norm_cppflags, unit)
    norm_cppflags = _drop_pre_c99_std(module_name, norm_cppflags)
    norm_ldflags = _merge_dag_module_ldflags(module_name, out_dir, norm_ldflags, unit)
    norm_extra_includes: list[str] = []
    for ext_inc in extra_includes or []:
        nh, norm_cppflags = _normalize_header_include(ext_inc, norm_cppflags)
        if nh and nh not in norm_extra_includes and nh != norm_header:
            norm_extra_includes.append(nh)

    # Target-compat headers (e.g. completing opaque external handles for E-ACSL's
    # _Alignof checks) are included source-side, after the module header — never via
    # `-include` in cppflags: force-including them re-registers libc properties per
    # merged translation unit and crashes the Frama-C kernel ("trying to register
    # twice property 'assumes nonnull_p'").
    norm_compat_includes: list[str] = []
    for ci in compat_includes or []:
        nh, norm_cppflags = _normalize_header_include(ci, norm_cppflags)
        if nh and nh not in norm_compat_includes and nh != norm_header and nh not in norm_extra_includes:
            norm_compat_includes.append(nh)

    # Before any probe reads them: the prelude probe, the --api layout and case probes, every build.
    norm_cppflags, feature_macros = _target_feature_macros(
        module_name, out_dir, sources, norm_cppflags, [h for h in (norm_header, *norm_extra_includes) if h]
    )

    norm_static_includes: list[str] = []
    for sa_inc in static_analysis_includes or []:
        raw_sa = (sa_inc or "").replace("\\", "/").strip()
        if not raw_sa:
            continue
        norm_sa = validate_path_arg(_normalize_run_rel_dir(raw_sa))
        sa_parent = _normalize_run_rel_dir(Path(norm_sa).parent.as_posix())
        if sa_parent not in ("", "."):
            norm_cppflags = _append_cppflag(norm_cppflags, f"-I{validate_path_arg(sa_parent)}")
        existing_tokens = _split_cppflags(norm_cppflags)
        if norm_sa not in existing_tokens:
            existing_tokens.extend(["-include", norm_sa])
            norm_cppflags = serialize_shell_flags(existing_tokens)
        if norm_sa not in norm_static_includes:
            norm_static_includes.append(norm_sa)

    if include_source:
        for src in sources:
            src_path = Path(src.replace("\\", "/").strip())
            src_parent = _normalize_run_rel_dir(src_path.parent.as_posix())
            if src_parent not in ("", "."):
                norm_cppflags = _append_cppflag(norm_cppflags, f"-I{src_parent}")
            else:
                ws_cand = Path("workspace/work") / src_path.name
                out_ws_cand = out_dir.parent / "work" / src_path.name
                if ws_cand.is_file() or out_ws_cand.is_file() or (out_dir.parent / "work").is_dir():
                    norm_cppflags = _append_cppflag(norm_cppflags, "-Iworkspace/work")

    # The --header must actually declare the entry function. When it does not (e.g. the
    # public header while the entry lives in a module-internal header), find the header
    # in the -I directories that does declare it and include it alongside.
    # A target fuzz module skips it: no header declares the renamed fuzz function.
    if norm_header and not effective_self_harnessed and target_fuzzer_record is None:
        if extract_function_declaration(entry_fn, norm_header, None, norm_cppflags) is None:
            declaring = _find_declaring_header(
                entry_fn, norm_cppflags, exclude={norm_header, *norm_extra_includes, *norm_compat_includes}
            )
            if declaring:
                norm_extra_includes.append(declaring)

    auto_params: list[dict[str, Any]] | None = None
    auto_needs_nt = False
    if entry_style == "auto_prototype":
        auto_params = extract_function_prototype(entry_fn, header_include, sources, norm_cppflags)
        _, _, auto_needs_nt = _build_auto_prototype_invocations(entry_fn, auto_params)

    effective_null_terminate = bool(null_terminate or entry_style == "c_string" or auto_needs_nt)
    main_arity: int | None = None
    if entry_style == "argv":
        _check_argv_entry(
            module_name,
            entry_fn,
            sources,
            norm_cppflags,
            headers=[norm_header or "", *norm_extra_includes, *norm_compat_includes],
        )
    elif entry_style == "stdin":
        main_params = _main_entry_params(
            entry_fn, sources, norm_cppflags, headers=[norm_header or "", *norm_extra_includes, *norm_compat_includes]
        )
        main_arity = None if main_params is None else len(main_params)
    if entry_style in MAIN_ENTRY_STYLES:
        # Rename the target's main in every build of this module (Eva and fuzz alike): the harness
        # calls main, and the -D renames that call together with the target's definition, so
        # libFuzzer's own main is the only main at link time.
        norm_cppflags = _append_cppflag(norm_cppflags, "-Dmain=__framac_target_main")
    eva_call, fuzz_call = _build_invocations(
        entry_fn=entry_fn,
        entry_style=entry_style,
        global_buf=global_buf,
        global_len=global_len,
        struct_type=struct_type,
        call_expr=call_expr,
        eva_expr=eva_expr,
        fuzz_expr=fuzz_expr,
        null_terminate=effective_null_terminate,
        auto_params=auto_params,
        dispatch_cases=dispatch_cases,
        main_arity=main_arity,
    )
    if entry_style == "dispatch" and target_fuzzer_record is None:
        fuzz_disc = _build_dispatch_invocation(dispatch_cases or [], runtime_skip=True)
        if effective_null_terminate:
            _, fuzz_call = _wrap_null_terminated(eva_call, fuzz_disc)
        else:
            fuzz_call = fuzz_disc
    if target_fuzzer_record is not None:
        # The copy in fuzz_buf (never libFuzzer's `data`) is what E-ACSL's initialization checks need.
        tf_call = _target_fuzzer_invocation(bool(target_fuzzer_record["initialize"]))
        if effective_null_terminate:
            eva_call, fuzz_call = _wrap_null_terminated(tf_call, tf_call)
        else:
            eva_call, fuzz_call = tf_call, tf_call
    norm_dispatch_cases = [c.strip() for c in dispatch_cases or [] if c and c.strip()]
    arity_expr = call_expr or eva_expr or fuzz_expr or " ".join(norm_dispatch_cases)
    if arity_expr:
        _validate_call_expr_arity(entry_fn, arity_expr, sources, norm_cppflags)
    flow_meta: dict[str, Any] = {}
    sources = _merge_dag_harness_sources(
        out_dir,
        sources,
        include_source,
        entry_fn,
        call_expr,
        eva_expr,
        fuzz_expr,
        *norm_dispatch_cases,
        # The unit functions the target's fuzzer calls pull in their sources too.
        target_fuzzer_snippet,
        module_name=module_name,
        flow_meta=flow_meta,
        unit=unit,
        # The functions the fuzzer gets from system headers are the system's unless its link defines them.
        system_names=(
            _driver_system_names(target_fuzzer_record["source"], norm_cppflags) if target_fuzzer_record else ()
        ),
    )
    for left in flow_meta.get("names_outside_link") or []:
        _feature_warn(
            module_name,
            f"`{left['name']}` is a system function here: the target defines it only outside what {unit} "
            f"links ({', '.join(left['definitions'])}), so no source was pulled in for it (sidecar names_outside_link)",
        )
    if target_fuzzer_record is not None:
        # The fuzzer overrides functions and globals of its unit: not linked with the files defining them.
        sources, tf_link = target_fuzzer_link_sources(out_dir, target_fuzzer_record["source"], sources, norm_cppflags)
        if tf_link is not None:
            target_fuzzer_record["link"] = tf_link
        for ex in (tf_link or {}).get("excluded_sources") or []:
            _feature_warn(
                module_name,
                f"left {ex['source']} out of the target fuzzer's sources: the fuzzer defines "
                f"{', '.join(ex['symbols'])} itself (sidecar target_fuzzer.link.excluded_sources)",
            )
    # A source of another link unit brings that unit's include directories.
    norm_cppflags = _capture_source_include_dirs(module_name, out_dir, sources, norm_cppflags)

    inc_lines: list[str] = []
    if norm_header:
        inc_lines.append(f'#include "{norm_header}"')
    for ext_h in norm_extra_includes:
        inc_lines.append(f'#include "{ext_h}"')
    for ci in norm_compat_includes:
        inc_lines.append(f'#include "{ci}"')

    embedded_fuzzer_in_sources = any(_source_defines_fuzzer_entry(s, norm_cppflags) for s in sources)
    rename_embedded_fuzzer = bool(embedded_fuzzer_in_sources and not effective_self_harnessed)
    # A source's own LLVMFuzzerInitialize is renamed too: the E-ACSL init hook (fuzz_init.c) defines the
    # real one, and the harness never does (a target fuzz harness calls the renamed one itself).
    rename_embedded_init = bool(
        not effective_self_harnessed and any(_source_defines_fuzzer_initialize(s, norm_cppflags) for s in sources)
    )

    if include_source:
        for src in sources:
            src_path = Path(src.replace("\\", "/").strip())
            renames = []
            if rename_embedded_fuzzer and _source_defines_fuzzer_entry(src, norm_cppflags):
                renames.append(("LLVMFuzzerTestOneInput", TARGET_EMBEDDED_ENTRY))
            if rename_embedded_init and _source_defines_fuzzer_initialize(src, norm_cppflags):
                renames.append(("LLVMFuzzerInitialize", TARGET_EMBEDDED_INIT))
            inc_lines.extend(f"#define {name} {embedded}" for name, embedded in renames)
            inc_lines.append(f'#include "{src_path.name}"')
            inc_lines.extend(f"#undef {name}" for name, _ in renames)
    else:
        if rename_embedded_fuzzer:
            norm_cppflags = _append_cppflag(norm_cppflags, f"-DLLVMFuzzerTestOneInput={TARGET_EMBEDDED_ENTRY}")
        if rename_embedded_init:
            norm_cppflags = _append_cppflag(norm_cppflags, f"-DLLVMFuzzerInitialize={TARGET_EMBEDDED_INIT}")
        # A target fuzz module's declarations come below, with its run-once initialization.
        if not norm_header and target_fuzzer_record is None:
            if effective_self_harnessed:
                inc_lines.append("int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);")
            elif entry_style in MAIN_ENTRY_STYLES:
                inc_lines.append(_argv_entry_declaration(entry_fn, sources, norm_cppflags))
            else:
                synth_decl = extract_function_declaration(entry_fn, None, sources, norm_cppflags)
                if synth_decl:
                    inc_lines.append(synth_decl)
        elif effective_self_harnessed:
            inc_lines.append("int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);")
        elif (
            entry_style in MAIN_ENTRY_STYLES
            and target_fuzzer_record is None
            and not any(
                extract_function_declaration(entry_fn, h, None, norm_cppflags) is not None
                for h in (norm_header, *norm_extra_includes, *norm_compat_includes)
            )
        ):
            # The module header (and the headers included beside it) do not declare main: declare
            # it after them, so its parameter types are known, and before the calls below.
            inc_lines.append(_argv_entry_declaration(entry_fn, sources, norm_cppflags))
    if target_fuzzer_record is not None:
        inc_lines.append(_target_fuzzer_prelude(bool(target_fuzzer_record["initialize"])))
    if entry_style == "stdin" and target_fuzzer_record is None:
        # Last, so it never becomes the prelude resolution's anchor; the fuzz call uses it.
        inc_lines.append(STDIN_FEED_PRELUDE)

    if not inc_lines:
        inc_lines.append("/* No external module header required */")

    rendered_tpl = harness_tpl
    if effective_self_harnessed:
        rendered_tpl = _FUZZ_FN_BLOCK_RE.sub(
            "/* Self-harnessed slice: LLVMFuzzerTestOneInput is defined by the target source. */",
            rendered_tpl,
        )
    elif rename_embedded_fuzzer and not include_source:
        rendered_tpl = rendered_tpl.replace(
            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {",
            "#undef LLVMFuzzerTestOneInput\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {",
        )

    main_def_re = re.compile(r"\bmain\s*\([^;{}]*\)\s*\{")
    has_main_def = False
    capture_path = Path("workspace/reports/build_capture.json")
    if not capture_path.is_file():
        capture_path = Path(out_dir).parent.parent / "reports/build_capture.json"
    if capture_path.is_file():
        try:
            capture = json.loads(capture_path.read_text(encoding="utf-8"))
            for src in sources or []:
                src_posix = src.replace("\\", "/").strip()
                for c in capture.get("compiles") or []:
                    if not isinstance(c, dict):
                        continue
                    c_file = str(c.get("file") or "").replace("\\", "/")
                    if c_file.endswith(src_posix) or src_posix.endswith(c_file):
                        for fid in c.get("defined_functions") or []:
                            if str(fid).rpartition("#")[2] == "main":
                                has_main_def = True
                                break
                    if has_main_def:
                        break
                if has_main_def:
                    break
        except OSError, ValueError:
            pass

    if not has_main_def:
        from acsl_ast import mask_comments_and_literals

        for src in sources or []:
            sp = Path(src.replace("\\", "/").strip())
            cands = [sp, Path("workspace/work") / sp]
            for c in cands:
                if c.is_file():
                    try:
                        content = c.read_text(encoding="utf-8", errors="replace")
                        cleaned = mask_comments_and_literals(content)
                        if main_def_re.search(cleaned):
                            has_main_def = True
                            break
                    except OSError:
                        pass
            if has_main_def:
                break

    if has_main_def:
        main_flag = f"-Dmain=__framac_module_main_{_C_IDENT_JUNK.sub('_', module_name)}"
        existing_tokens = _split_cppflags(norm_cppflags)
        if not any(t.startswith("-Dmain=") for t in existing_tokens):
            existing_tokens.append(main_flag)
            norm_cppflags = serialize_shell_flags(existing_tokens)

    harness_content = (
        rendered_tpl.replace("{{MODULE_NAME}}", module_name)
        .replace('#include "{{MODULE_HEADER}}"', "\n".join([*inc_lines, *(file_scope or [])]))
        .replace("{{MAX_INPUT_SIZE}}", str(max_input_size))
        .replace("{{TARGET_INVOCATION_EVA}}", eva_call)
        .replace("{{TARGET_INVOCATION_FUZZ}}", fuzz_call)
    )

    harness_file.write_text(harness_content, encoding="utf-8")

    if auto_prelude:
        prelude = resolve_prelude_headers(
            harness_file,
            norm_cppflags,
            norm_header or "",
            max_iterations=prelude_max_iterations,
            clang=prelude_clang,
            runner=prelude_runner or subprocess.run,
            # The header slot's first line: without a --header, the declaration synthesized from
            # the sources sits there, and the headers defining its types must come before it.
            anchor=inc_lines[0],
            extra_includes=norm_extra_includes,
        )
    else:
        prelude = {"status": "disabled", "prelude_headers": [], "unresolved_symbols": [], "iterations": 0}
    prelude_fields = {
        "prelude_headers": list(prelude.get("prelude_headers") or []),
        "prelude_status": prelude.get("status"),
        "prelude_unresolved": list(prelude.get("unresolved_symbols") or []),
    }
    if prelude.get("reason"):
        prelude_fields["prelude_reason"] = prelude["reason"]
    if prelude.get("extra_includes_first"):
        # The `extra_includes` the harness includes before `header` instead of after it, in the order
        # it includes them: the prelude resolution moved them there because the header (or an earlier
        # include) needs what they define. Absent when none was moved.
        prelude_fields["extra_includes_first"] = list(prelude["extra_includes_first"])

    # A repair that regenerates the harness keeps the count `--record-repair` kept, or the
    # repair cap would reset on every repair and the loop would never end.
    try:
        repair_attempts = max(0, int(previous.get("repair_attempts") or 0))
    except TypeError, ValueError:
        repair_attempts = 0
    repair_history = previous.get("repair_history")
    repair_history = list(repair_history) if isinstance(repair_history, list) else []
    # Gaps accepted at the reachability gate (harness_reach.py exempt) survive regeneration too.
    reach_exempt = previous.get("reach_exempt")
    reach_exempt = dict(reach_exempt) if isinstance(reach_exempt, dict) else {}

    sidecar = {
        "module": module_name,
        "unit": unit,
        "harness_file": str(harness_file).replace("\\", "/"),
        "sources": list(sources),
        "scope_files": scope,
        "header": norm_header,
        "extra_includes": norm_extra_includes,
        "static_analysis_includes": norm_static_includes,
        "compat_includes": norm_compat_includes,
        "cppflags": norm_cppflags,
        "ldflags": norm_ldflags,
        "entry_fn": entry_fn,
        "entry_style": entry_style,
        # The globals a `global_buffer` entry writes the input into: workspace_overlay's trust-boundary
        # check treats them as entry parameters. Null for every other entry style.
        "global_buf": global_buf if entry_style == "global_buffer" else None,
        "global_len": (global_len or None) if entry_style == "global_buffer" else None,
        "self_harnessed": effective_self_harnessed,
        "null_terminate": effective_null_terminate,
        "call_expr": call_expr,
        "eva_expr": eva_expr,
        "fuzz_expr": fuzz_expr,
        "dispatch_cases": norm_dispatch_cases if entry_style == "dispatch" else [],
        "dispatch_case_count": len(norm_dispatch_cases) if entry_style == "dispatch" or norm_dispatch_cases else 0,
        "include_source": include_source,
        "stubbed_callees": sorted(set(stubbed_callees or [])),
        "reachability": reachability,
        "reachability_source": reachability_source,
        "max_input_size": max_input_size,
        "contract_notes": list(contract_notes or []),
        "repair_attempts": repair_attempts,
        "max_repair_attempts": MAX_HARNESS_REPAIR_ATTEMPTS,
        "repair_history": repair_history,
        "reach_exempt": reach_exempt,
        **prelude_fields,
    }
    if entry_style == "dispatch" and target_fuzzer_record is None:
        # The harness written above selects with _build_dispatch_invocation's identity selector, two
        # bytes wide above DISPATCH_MAX_CASES cases.
        sidecar["dispatch_selector"] = dispatch_selector_for(len(norm_dispatch_cases))
    if target_fuzzer_record is not None:
        sidecar["target_fuzzer"] = dict(target_fuzzer_record)
    if feature_macros is not None:
        # What _target_feature_macros added to `cppflags`, and from which compiles. Absent without one.
        sidecar["feature_macros"] = feature_macros
    if flow_meta.get("flow_build_sources"):
        sidecar["flow_build_sources"] = list(flow_meta["flow_build_sources"])
    if flow_meta.get("names_outside_link"):
        sidecar["names_outside_link"] = list(flow_meta["names_outside_link"])
    write_sidecar(harness_meta_file, sidecar)

    if (
        prelude.get("status") == "unresolved"
        and prelude_fields["prelude_unresolved"]
        and prelude.get("iterations", 0) > 0
    ):
        raise ValueError(
            "harness for module "
            f"{module_name!r} has unresolved identifiers after automatic prelude resolution: "
            f"{', '.join(prelude_fields['prelude_unresolved'])}. "
            "Pass the defining root header manually (--header <root>.h --extra-include <mod>.h), "
            "add its directory to --cppflags with -I, or disable resolution with --no-auto-prelude."
        )
    if fail_on_compile_error and prelude.get("status") == "error":
        # The harness was written but clang refuses it: a harness that cannot be built is not a harness.
        raise ValueError(
            f"harness for module {module_name!r} does not compile: {prelude.get('reason') or 'clang error'}"
        )

    return {
        "module": module_name,
        "harness_file": str(harness_file),
        "harness_meta": str(harness_meta_file),
        "sources": sources,
        "header": norm_header,
        "extra_includes": norm_extra_includes,
        "static_analysis_includes": norm_static_includes,
        "compat_includes": norm_compat_includes,
        "cppflags": norm_cppflags,
        "ldflags": norm_ldflags,
        "entry_fn": entry_fn,
        "entry_style": entry_style,
        "self_harnessed": effective_self_harnessed,
        "null_terminate": effective_null_terminate,
        "include_source": include_source,
        "reachability": reachability,
        "reachability_source": reachability_source,
        "max_input_size": max_input_size,
        "scope_files": scope,
        **({"target_fuzzer": dict(target_fuzzer_record)} if target_fuzzer_record is not None else {}),
        **prelude_fields,
    }


def _norm_scope_files(files: list[str]) -> list[str]:
    """Scope files as module_map compares them: run-relative, `/`-separated, without `workspace/work/`."""
    out: list[str] = []
    for f in files:
        p = str(f).strip().replace("\\", "/")
        while p.startswith("./"):
            p = p[2:]
        p = p[len("workspace/work/") :] if p.startswith("workspace/work/") else p
        if p and p not in out:
            out.append(p)
    return out


def previous_scope_files(previous: dict[str, Any]) -> list[str]:
    """The `scope_files` a previous sidecar recorded (empty when it has none)."""
    raw = previous.get("scope_files")
    return _norm_scope_files([f for f in raw if isinstance(f, str)]) if isinstance(raw, list) else []


SIDECAR_SCHEMA = "harness_sidecar"


def write_sidecar(path: Path, sidecar: dict[str, Any]) -> dict[str, Any]:
    """
    Write a harness sidecar after checking it against schemas/harness_sidecar.schema.json: schema
    problems go to its `warnings` (validate_artifacts.py run-dir fails on them), never stop the write.
    """
    from validate_artifacts import schema_warning

    sidecar.pop("warnings", None)
    warning = schema_warning(SIDECAR_SCHEMA, sidecar)
    if warning:
        sidecar["warnings"] = [warning]
    atomic_write_json(path, sidecar)
    return sidecar


def record_harness_repair(harness_meta_path: Path, reason: str) -> dict[str, Any]:
    """Increment repair_attempts in harness_<module>.json and report whether the cap (2) is reached."""
    meta = load_json_strict(harness_meta_path)
    attempts = int(meta.get("repair_attempts", 0)) + 1
    max_attempts = int(meta.get("max_repair_attempts", MAX_HARNESS_REPAIR_ATTEMPTS))
    meta["repair_attempts"] = attempts
    history = list(meta.get("repair_history") or [])
    history.append({"attempt": attempts, "reason": reason, "timestamp": utc_now()})
    meta["repair_history"] = history
    write_sidecar(harness_meta_path, meta)
    return {
        "module": meta.get("module"),
        "repair_attempts": attempts,
        "max_repair_attempts": max_attempts,
        "exhausted": attempts >= max_attempts,
    }


def _restore_file(path: Path, data: bytes | None) -> None:
    """Put `data` back at `path` atomically (a temp file in the same directory, then a rename); None removes it."""
    if data is None:
        path.unlink(missing_ok=True)
        return
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_restore_")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def _rolled_back_on_failure(paths: list[Path] | None) -> Iterator[None]:
    """
    Run a `--record-repair` regeneration so that any failure (an exception of any kind, from the
    attempt count's write to the final sidecar write) puts every file in `paths` back as it was before:
    the harness is unchanged and no repair attempt is consumed. None: no repair, nothing to roll back.
    """
    saved: dict[Path, bytes | None] = {}
    for path in dict.fromkeys(Path(p).resolve() for p in paths or []):
        try:
            saved[path] = path.read_bytes()
        except FileNotFoundError:
            saved[path] = None
    try:
        yield
    except BaseException:
        for path, data in saved.items():
            with contextlib.suppress(OSError):
                _restore_file(path, data)
        raise


def _with_repair_result(result: dict[str, Any], repair_res: dict[str, Any] | None) -> str:
    """The JSON a generation prints, with the repair's attempt count when it recorded one."""
    if repair_res is not None:
        result["repair_recorded"] = repair_res
        result["repair_attempts"] = repair_res["repair_attempts"]
        result["exhausted"] = repair_res["exhausted"]
    return json.dumps(result, indent=2)


def _generation_failed(exc: Exception, *, repair: bool) -> int:
    """
    Report a failed generation as `{"ok": false, "error": ...}` and exit 1. Without `--record-repair`,
    only the errors a generation reports (ValueError, ApiHarnessError) are; anything else propagates.
    """
    if not repair and not isinstance(exc, ValueError):
        raise exc
    print(json.dumps({"ok": False, "error": str(exc) or type(exc).__name__}, indent=2))
    return 1


def _bind_flag_values(argv: list[str]) -> list[str]:
    """
    argparse reads a lone value such as `--ldflags -lbsd` as an unknown option; bind the value of
    --cppflags / --ldflags with `=` so single flags work as well as quoted flag lists.
    """
    return normalize_flag_args(argv, ("--cppflags", "--ldflags"))


def _has_generation_flags(raw_argv: list[str]) -> bool:
    """True when `raw_argv` supplies any harness-generation flag alongside `--record-repair` / `--reason`."""
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok in ("--record-repair", "--reason"):
            i += 2
            continue
        if tok.startswith(("--record-repair=", "--reason=")):
            i += 1
            continue
        if tok.startswith("-"):
            return True
        i += 1
    return False


def _flag_passed(raw_argv: list[str], flag: str) -> bool:
    """True when `flag` (`--out-dir`, `--entry-style`, ...) was explicitly passed in `raw_argv`."""
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok in ("--record-repair", "--reason"):
            i += 2
            continue
        if tok.startswith(("--record-repair=", "--reason=")):
            i += 1
            continue
        if tok == flag or tok.startswith(f"{flag}="):
            return True
        i += 1
    return False


def main(argv: list[str] | None = None) -> int:
    raw_argv = _bind_flag_values(list(argv) if argv is not None else sys.argv[1:])
    parser = argparse.ArgumentParser(description="Generate Dual-Use Eva + E-ACSL LibFuzzer Harness.")
    parser.add_argument("--module", help="Module slice identifier (e.g. snmpv3)")
    parser.add_argument(
        "--unit",
        default=None,
        help="Link unit (DAG module) this harness belongs to when it is a sub-module (default: inferred)",
    )
    parser.add_argument("--sources", nargs="+", help="List of C source files in the module slice")
    parser.add_argument(
        "--header",
        default=None,
        help=(
            "Optional module header to include in harness (or 'none'). With --api and no --header, the "
            "headers come from the build capture: the unit's public headers and the internal ones that "
            "declare an entry point (api_harness.capture_headers); 'none' turns that off."
        ),
    )
    parser.add_argument("--entry-fn", help="Target entry function accepting (buf, len) or LLVMFuzzerTestOneInput")
    parser.add_argument(
        "--max-size",
        type=int,
        default=None,
        help=(
            f"Max symbolic/fuzzer buffer size in bytes (default: {DEFAULT_MAX_INPUT_SIZE}; with --target-fuzzer, "
            "the fuzzer's suggested_max_input_size in workspace/reports/fuzz_assets.json, else "
            f"{TARGET_FUZZER_DEFAULT_MAX_INPUT_SIZE})"
        ),
    )
    parser.add_argument("--cppflags", default="-I.", help="Extra preprocessor flags")
    parser.add_argument(
        "--ldflags",
        default="",
        help="Linker flags the module's fuzz builds need (e.g. '-lbsd -lm'); recorded in the sidecar for pipeline_make.py",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("workspace/harnesses"))
    parser.add_argument(
        "--reachability",
        choices=["untrusted_surface", "internal_api"],
        default=None,
        help=(
            "Reachability classification of the entry function (default: from its trust in the DAG, "
            "untrusted_surface at a trust boundary; without trust, internal_api for auto_prototype, "
            "else untrusted_surface)"
        ),
    )
    parser.add_argument(
        "--entry-style",
        choices=list(VALID_ENTRY_STYLES),
        default="buffer_len",
        help="Entry invocation pattern: buffer_len (default), c_string, global_buffer, struct_arg, void_call, custom, auto_prototype, argv (CLI main(argc, argv); defaults automatically when --entry-fn is main), dispatch (first input byte selects one of the --dispatch-case statements), or stdin (CLI main reading its input from stdin: the input becomes the program's standard input)",
    )
    parser.add_argument(
        "--auto-args",
        action="store_true",
        help="Synthesize argument bindings automatically from the C prototype of --entry-fn (sets --entry-style=auto_prototype and defaults --reachability=internal_api)",
    )
    parser.add_argument("--global-buf", default=None, help="Global buffer symbol when --entry-style=global_buffer")
    parser.add_argument(
        "--global-len", default=None, help="Optional global length symbol when --entry-style=global_buffer"
    )
    parser.add_argument(
        "--struct-type", default=None, help="C struct type (e.g. 'Anomaly_T') when --entry-style=struct_arg"
    )
    parser.add_argument(
        "--extra-include", action="append", default=[], help="Additional header to #include in the harness (repeatable)"
    )
    parser.add_argument(
        "--static-analysis-include",
        action="append",
        default=[],
        help="Header to force-include via -include in sidecar cppflags so Eva, WP, guardrail, and merge re-checks inherit it (repeatable)",
    )
    parser.add_argument(
        "--compat-include",
        action="append",
        default=[],
        help=(
            "Target-compat header (e.g. completing opaque external handles for E-ACSL _Alignof checks) "
            "to #include source-side in the harness after the module header — never via -include, which "
            "crashes the Frama-C kernel with duplicate libc property registration (repeatable)"
        ),
    )
    parser.add_argument(
        "--self-harnessed",
        action="store_true",
        help="Target already defines LLVMFuzzerTestOneInput; emit only eva_main in the generated harness",
    )
    parser.add_argument(
        "--target-fuzzer",
        default=None,
        help=(
            "A C fuzz target the analysed project ships (defines LLVMFuzzerTestOneInput, e.g. "
            "workspace/work/fuzz/fuzz_parse.c): generate a target fuzz module whose harness calls it, renamed "
            f"to {TARGET_EMBEDDED_ENTRY}, on a copy of the input; requires --unit; sets --entry-fn, "
            "--entry-style buffer_len and --scope-file; adds the file to --sources"
        ),
    )
    parser.add_argument(
        "--target-fuzzer-id",
        default=None,
        help="Id of the --target-fuzzer recorded in the sidecar (default: the file's stem, chars [A-Za-z0-9_.+-])",
    )
    parser.add_argument(
        "--call-expr",
        default=None,
        help="Custom C invocation statements using fuzz_buf and fuzz_len when --entry-style=custom",
    )
    parser.add_argument(
        "--eva-expr", default=None, help="Custom Eva invocation statements (overrides --call-expr for eva_main)"
    )
    parser.add_argument(
        "--fuzz-expr",
        default=None,
        help="Custom LibFuzzer invocation statements (overrides --call-expr for LLVMFuzzerTestOneInput)",
    )
    parser.add_argument(
        "--dispatch-case",
        action="append",
        default=[],
        help=(
            "One API-call case for --entry-style=dispatch (repeatable): C statements using fuzz_buf and "
            "fuzz_len (the input after the selector bytes: one, two above 256 cases); must respect the "
            "callee's contract and never return. "
            "With --api: a hand-written case appended after the generated ones (for a function in api_skipped), "
            "one line of C; kept by a later --api run without the flag, replaced by one with it "
            "(--dispatch-case '' drops them)"
        ),
    )
    parser.add_argument(
        "--null-terminate", action="store_true", help="Guarantee fuzz_buf is NUL-terminated in both Eva and LibFuzzer"
    )
    parser.add_argument(
        "--include-source",
        action="store_true",
        help="Include target .c source(s) directly in the harness translation unit for static-function visibility",
    )
    parser.add_argument(
        "--stubbed-callee", action="append", default=[], help="External/I/O callee stubbed by the harness (repeatable)"
    )
    parser.add_argument("--contract-note", action="append", default=[], help="Entry contract note (repeatable)")
    parser.add_argument(
        "--scope-file",
        action="append",
        default=None,
        help=(
            "Source file whose functions this harness module answers for at the reach gate, when it is a "
            "sub-module that is neither a lexer module nor a split cluster (repeatable; recorded as the "
            "sidecar's `scope_files`; default: the previous sidecar's, else the --sources)"
        ),
    )
    parser.add_argument(
        "--no-auto-prelude",
        dest="auto_prelude",
        action="store_false",
        help=(
            "Disable automatic prelude resolution (clang -fsyntax-only probe that #includes headers from the "
            "-I directories defining identifiers the module header uses but does not include)"
        ),
    )
    parser.add_argument(
        "--api",
        action="store_true",
        help=(
            "Generate a dispatch harness for the module's whole API from the Phase 0 model "
            "(scripts/api_harness.py): one case per API entry point, plus recorded call sequences; "
            "--sources and --entry-fn come from the DAG"
        ),
    )
    parser.add_argument(
        "--record-repair", type=Path, default=None, help="Path to harness_<mod>.json to record a repair"
    )
    parser.add_argument("--reason", default="", help="Reason for harness repair when using --record-repair")
    args = parser.parse_args(raw_argv)

    if args.record_repair is not None:
        if not args.reason.strip():
            print(json.dumps({"ok": False, "error": "--record-repair requires --reason"}, indent=2))
            return 1
        if not _has_generation_flags(raw_argv):
            try:
                res = record_harness_repair(args.record_repair, args.reason.strip())
            except (ArtifactError, OSError, ValueError) as exc:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
                return 1
            print(json.dumps(res, indent=2))
            return 0
        if not _flag_passed(raw_argv, "--out-dir"):
            args.out_dir = args.record_repair.parent
        try:
            existing_meta = load_json_strict(args.record_repair)
        except (ArtifactError, OSError, ValueError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 1
        sidecar_mod = existing_meta.get("module")
        if not args.module and isinstance(sidecar_mod, str) and sidecar_mod:
            args.module = sidecar_mod
        if args.module:
            expected_meta = args.out_dir / f"harness_{args.module}.json"
            if args.record_repair.resolve() != expected_meta.resolve() or (
                isinstance(sidecar_mod, str) and sidecar_mod and sidecar_mod != args.module
            ):
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "error": (
                                f"--record-repair path {args.record_repair} does not match target sidecar "
                                f"{expected_meta} for module {args.module!r}"
                            ),
                        },
                        indent=2,
                    )
                )
                return 1
        cur_attempts = int(existing_meta.get("repair_attempts", 0))
        max_attempts = int(existing_meta.get("max_repair_attempts", MAX_HARNESS_REPAIR_ATTEMPTS))
        if cur_attempts >= max_attempts:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": (
                            f"harness repair budget exhausted ({cur_attempts}/{max_attempts}) for {args.record_repair}"
                        ),
                        "module": args.module,
                        "repair_attempts": cur_attempts,
                        "max_repair_attempts": max_attempts,
                        "exhausted": True,
                    },
                    indent=2,
                )
            )
            return 1

    def _repair_paths() -> list[Path] | None:
        """The files a `--record-repair` regeneration may rewrite: they are rolled back on any failure."""
        if args.record_repair is None:
            return None
        return [
            args.record_repair,
            args.out_dir / f"harness_{args.module}.c",
            args.out_dir / f"harness_{args.module}.json",
        ]

    if args.api:
        if not args.module:
            parser.error("--api requires --module")
        from api_harness import MODEL_JSON as API_MODEL_JSON
        from api_harness import generate

        dag_meta = load_json_optional(args.out_dir.parent / "reports" / "callgraph_dag.json", {})
        model_candidate = args.out_dir.parent / "reports" / "phase0_model.json"
        if not model_candidate.is_file():
            model_candidate = API_MODEL_JSON
        model_meta = load_json_optional(model_candidate, {})
        api_globals: dict[str, dict[str, Any]] = {}
        for src_meta in (dag_meta, model_meta):
            if isinstance(src_meta, dict) and isinstance(src_meta.get("global_variables"), dict):
                for gid, g in src_meta["global_variables"].items():
                    if isinstance(g, dict):
                        api_globals[gid] = {**(api_globals.get(gid) or {}), **g}
        api_trust: dict[str, Any] | None = None
        for src_meta in (dag_meta, model_meta):
            if isinstance(src_meta, dict) and isinstance(src_meta.get("trust"), dict):
                api_trust = src_meta["trust"]
                break

        try:
            with _rolled_back_on_failure(_repair_paths()):
                repair_res = (
                    record_harness_repair(args.record_repair, args.reason.strip())
                    if args.record_repair is not None
                    else None
                )
                result = generate(
                    module=args.module,
                    header=args.header,
                    max_input_size=args.max_size if args.max_size is not None else DEFAULT_MAX_INPUT_SIZE,
                    cppflags=args.cppflags,
                    out_dir=args.out_dir,
                    unit=args.unit,
                    ldflags=args.ldflags,
                    extra_includes=args.extra_include,
                    reachability=args.reachability,
                    auto_prelude=args.auto_prelude,
                    scope_files=args.scope_file,
                    # Hand-written cases after the generated ones; without the flag, the previous sidecar's.
                    dispatch_cases=args.dispatch_case or None,
                    global_variables=api_globals or None,
                    trust=api_trust,
                )
                out = _with_repair_result(result, repair_res)
        except Exception as exc:  # a repair's files are already rolled back
            return _generation_failed(exc, repair=args.record_repair is not None)
        print(out)
        return 0

    if args.target_fuzzer is not None:
        if args.self_harnessed:
            parser.error("--target-fuzzer and --self-harnessed are mutually exclusive")
        if not args.unit:
            parser.error("--target-fuzzer requires --unit")
        if not args.module:
            parser.error("--target-fuzzer requires --module")
        try:
            tf_id = resolve_target_fuzzer_id(args.target_fuzzer, args.target_fuzzer_id)
        except ValueError as exc:
            parser.error(str(exc))
        # The fuzzer's own file is a source; the entry function is its renamed fuzz function.
        args.sources = list(args.sources or [])
        args.entry_fn = TARGET_EMBEDDED_ENTRY
        if args.max_size is None:
            args.max_size = target_fuzzer_max_input_size(args.out_dir, args.target_fuzzer, tf_id)
    elif args.target_fuzzer_id is not None:
        parser.error("--target-fuzzer-id requires --target-fuzzer")
    if args.max_size is None:
        args.max_size = DEFAULT_MAX_INPUT_SIZE

    if not (args.module and (args.sources or args.target_fuzzer) and args.entry_fn):
        parser.error("--module, --sources, and --entry-fn are required when generating a harness")

    effective_style = "auto_prototype" if args.auto_args else args.entry_style
    style_explicit = _flag_passed(raw_argv, "--entry-style")
    if not style_explicit and not args.auto_args and args.entry_fn == "main":
        # CLI-style target: drive main(argc, argv) instead of a (buf, len) entry.
        effective_style = "argv"
    # None: generate_module_harness takes it from the entry function's trust, else from the entry style.
    effective_reachability = args.reachability

    try:
        with _rolled_back_on_failure(_repair_paths()):
            repair_res = (
                record_harness_repair(args.record_repair, args.reason.strip())
                if args.record_repair is not None
                else None
            )
            result = generate_module_harness(
                module_name=args.module,
                sources=args.sources,
                header_include=args.header,
                entry_fn=args.entry_fn,
                max_input_size=args.max_size,
                cppflags=args.cppflags,
                out_dir=args.out_dir,
                reachability=effective_reachability,
                contract_notes=args.contract_note,
                entry_style=effective_style,
                global_buf=args.global_buf,
                global_len=args.global_len,
                struct_type=args.struct_type,
                include_source=args.include_source,
                stubbed_callees=args.stubbed_callee,
                extra_includes=args.extra_include,
                static_analysis_includes=args.static_analysis_include,
                compat_includes=args.compat_include,
                self_harnessed=args.self_harnessed,
                call_expr=args.call_expr,
                eva_expr=args.eva_expr,
                fuzz_expr=args.fuzz_expr,
                null_terminate=args.null_terminate,
                auto_args=args.auto_args,
                auto_prelude=args.auto_prelude,
                ldflags=args.ldflags,
                dispatch_cases=args.dispatch_case,
                unit=args.unit,
                scope_files=args.scope_file,
                target_fuzzer=args.target_fuzzer,
                target_fuzzer_id=args.target_fuzzer_id,
            )
            out = _with_repair_result(result, repair_res)
    except Exception as exc:  # a repair's files are already rolled back
        return _generation_failed(exc, repair=args.record_repair is not None)
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
