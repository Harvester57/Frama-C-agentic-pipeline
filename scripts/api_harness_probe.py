"""
Clang AST layout inspection, header discovery, compile probes, and prototype synthesis for api_harness.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable, Collection, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from api_harness_types import (
    _ALIAS_DEFINE_RE,
    _ANON_RECORD_RE,
    _ANON_TAG_RE,
    _ARRAY_RE,
    _BYTE_POINTEES,
    _CASE_LINE_RE,
    _DEFAULT_WORD_RE,
    _ERR_LINE_RE,
    _ERROR_OPTION_RE,
    _FN_POINTER_TYPE_RE,
    _FN_TYPE_RE,
    _IDENT_RE,
    _LIMIT_SETTER_RE,
    _NOT_NULL_RE,
    _NULL_WORD_RE,
    _PLAIN_TYPE_RE,
    _POINTER_RE,
    _PROMOTED_WARNING,
    _RECORD_TYPE_RE,
    _STUB_NAME_RE,
    _SYNTH_PROTO_LINE_RE,
    _TAG_USE_RE,
    _TRAILING_QUALIFIER_RE,
    _TRANSPARENT_EXPRS,
    _UNNAMED_RECORD_RE,
    _UNSUPPORTED_ATTRS,
    ALLOCATORS,
    CALLBACK_STUB_MARKER,
    CUSTOM_KIND,
    MAX_DIAGNOSTIC_CHARS,
    POINTER_BYTES,
    SCALAR_BYTES,
    SYNTH_PROTO_MARKER,
    ApiHarnessError,
    HeaderAttempt,
    _range_partner,
    _spelled,
    _words,
)
from framac_common import load_json_optional
from seed_harvest import _QUALIFIERS_RE, is_variadic, split_signature


def case_helpers(cases: Sequence[str], layouts: Sequence[dict], pool: set[str] | Sequence[str]) -> list[str]:
    """
    The functions of `pool` (initializers and destructors from outside the module's scope) the cases
    call to set up or release an object: the sidecar's `api_helpers`. They run with arguments no case
    reads from the input, so the reach gate counts none of them as a root of the module
    (`harness_reach.check_module`).
    """
    names = set(pool)
    used = {str(i.get("fn")) for lay in layouts for i in lay.get("inits") or [] if isinstance(i, dict)}
    used |= {n for n in names if any(re.search(rf"\b{re.escape(n)}\s*\(", c) for c in cases)}
    return sorted(used & names)


def stubs_used(cases: list[str], stubs: dict[str, str]) -> list[str]:
    """The definitions of the callback stubs `cases` call, in name order (an unused one is left out)."""
    used = {m.group(0) for c in cases for m in _STUB_NAME_RE.finditer(c)}
    return [stubs[s] for s in sorted(used) if s in stubs]


def schema_externs_used(cases: list[str], externs: dict[str, str]) -> list[str]:
    """The `extern` declarations of S3 const schema globals `cases` reference, in name order."""
    if not externs:
        return []
    return [externs[g] for g in sorted(externs) if any(re.search(rf"\b{re.escape(g)}\b", c) for c in cases)]


def _apply_const_pointee(ctype: str) -> str:
    """Restore `const` on the direct pointee of a CIL-canonical pointer type (`T *` -> `T const *`)."""
    s = _spelled(ctype)
    if "(" in s or "*" not in s:
        return s
    idx = s.rfind("*")
    head, tail = s[:idx].rstrip(), s[idx:]
    if re.search(r"\bconst\s*$", head):
        return s
    return f"{head} const {tail}"


def synthesize_extern_prototype(
    name: str,
    rec: Mapping[str, Any],
    anon_tags: Mapping[str, str] | None = None,
    known_structs: Collection[str] | None = None,
) -> tuple[str, str] | None:
    """
    Build a C `extern` prototype for an exported (non-`static`, non-variadic) function from its
    Phase 0 model signature when no included header declares it. Returns `(marked_line, clean_decl)`
    or `None` when the signature cannot be spelled safely in the harness's header scope (e.g.
    variadic, function-pointer return, or unresolved anonymous struct/union/enum tag).
    """
    if not _IDENT_RE.fullmatch(name) or rec.get("static"):
        return None
    sig = str(rec.get("signature") or "")
    formals = list(rec.get("formals") or [])
    if not sig or is_variadic(sig, formals):
        return None
    parts = split_signature(sig)
    if parts is None:
        return None
    ret_raw, param_raws, _ = parts
    if not ret_raw or "(" in ret_raw or "[" in ret_raw:
        return None
    tags = anon_tags or {}

    def _spell_type(t: str) -> str | None:
        def _rep(m: re.Match[str]) -> str:
            tag = " ".join(m.group(0).split())
            return tags.get(tag, m.group(0))

        spelled = _ANON_RECORD_RE.sub(_rep, _spelled(t))
        if _ANON_TAG_RE.search(spelled):
            return None
        return spelled

    ret = _spell_type(ret_raw)
    if ret is None:
        return None
    spelled_params: list[str] = []
    for k, raw_p in enumerate(param_raws):
        sp = _spell_type(raw_p)
        if sp is None:
            return None
        if k < len(formals) and isinstance(formals[k], Mapping) and formals[k].get("kind") == "const_pointer":
            sp = _apply_const_pointee(sp)
        spelled_params.append(sp)
    params_c = ", ".join(spelled_params) if spelled_params else "void"
    clean_decl = f"extern {ret} {name}({params_c});"
    known = set(known_structs or ())
    fwd_tags: set[tuple[str, str]] = set()
    for t in (ret, *spelled_params):
        if "*" not in t:
            continue
        for m in _TAG_USE_RE.finditer(t):
            kw, tag = m.group(1), m.group(2)
            if f"{kw} {tag}" not in known:
                fwd_tags.add((kw, tag))
    fwd_prefix = " ".join(f"{kw} {tag};" for kw, tag in sorted(fwd_tags))
    decl_line = f"{fwd_prefix} {clean_decl}" if fwd_prefix else clean_decl
    marked_line = f"{decl_line} /* {SYNTH_PROTO_MARKER} {name} */"
    return marked_line, clean_decl


def synth_protos_used(cases: Sequence[str], protos: Mapping[str, str]) -> list[str]:
    """The synthesized `extern` prototypes referenced by `cases`, in name order."""
    if not protos:
        return []
    return [protos[fn] for fn in sorted(protos) if any(re.search(rf"\b{re.escape(fn)}\s*\(", c) for c in cases)]


def _synth_proto_errors(harness_c: Path, errors: Sequence[str]) -> set[str] | None:
    """
    When every compile error outside the cases (`probe_cases`) lands on a synthesized `extern`
    prototype line, return the set of function names whose synthesized prototypes errored; else None.
    """
    try:
        lines = harness_c.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    bad_fns: set[str] = set()
    for err in errors:
        m = _ERR_LINE_RE.match(err)
        if not m or Path(m.group("file")).name != harness_c.name:
            return None
        no = int(m.group("line"))
        if not (0 < no <= len(lines)):
            return None
        pm = _SYNTH_PROTO_LINE_RE.search(lines[no - 1])
        if not pm:
            return None
        bad_fns.add(pm.group(1))
    return bad_fns or None


def _dropped_variadic(layout: dict, why: str) -> dict[str, Any]:
    """The `api_variadic_dropped` record of a variadic case that was planned and then left out."""
    return {
        "entry": str(layout.get("entry") or ""),
        "format": str(layout.get("format")),
        "varargs": list(layout.get("varargs") or []),
        "why": why,
    }


def _walk_records(tree: dict) -> tuple[dict[str, dict], set[str]]:
    """Complete named struct/union definitions (`struct tag` -> AST node) and the declared function names."""
    records: dict[str, dict] = {}
    functions: set[str] = set()
    stack = [tree]
    while stack:
        node = stack.pop()
        kind = node.get("kind")
        if kind == "FunctionDecl":
            if isinstance(node.get("name"), str):
                functions.add(node["name"])
            continue  # bodies hold no type definitions the API uses
        if kind == "RecordDecl" and node.get("completeDefinition") and node.get("name"):
            records.setdefault(f"{node.get('tagUsed', 'struct')} {node['name']}", node)
        stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))
    return records, functions


def _anon_record_nodes(tree: dict) -> dict[str, tuple[str, str, dict]]:
    """
    The typedef names of anonymous structs and unions (`typedef struct { size_t len; u_char *data; }
    ngx_str_t;`): name -> (struct or union, the record's AST id, its RecordDecl). A typedef names the
    record itself, never a pointer to it or an array of it (`typedef struct { ... } *p_t;` is left
    out); a typedef of such a typedef (`typedef str_t text_t;`) names the same record.
    """
    nameless: dict[str, tuple[str, dict]] = {}
    typedefs: list[dict] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        kind = node.get("kind")
        if kind == "FunctionDecl":
            continue
        if kind == "RecordDecl" and node.get("completeDefinition") and not node.get("name"):
            if isinstance(node.get("id"), str):
                nameless.setdefault(node["id"], (str(node.get("tagUsed") or "struct"), node))
        elif kind == "TypedefDecl" and isinstance(node.get("name"), str):
            typedefs.append(node)
        stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))
    out: dict[str, tuple[str, str, dict]] = {}
    for node in typedefs:
        qual = _UNNAMED_RECORD_RE.sub("X", str((node.get("type") or {}).get("qualType") or ""))
        if any(c in qual for c in "*[("):
            continue
        rid = _decl_ref(node, "RecordDecl")
        if rid in nameless:
            what, rec = nameless[rid]
            out.setdefault(node["name"], (what, rid, rec))
    grown = True
    while grown:
        grown = False
        for node in typedefs:
            target = _spelled(str((node.get("type") or {}).get("qualType") or ""))
            if node["name"] not in out and target in out:
                out[node["name"]] = out[target]
                grown = True
    return out


def anon_record_pointers(tree: dict, anon: Collection[str]) -> dict[str, dict[int, str]]:
    """
    Per declared function, the parameters (index) and the return (index -1) that point to an
    anonymous struct or union through one of its typedef names (`anon`), as the declaration writes
    them: `const ngx_str_t *s` gives "ngx_str_t". The model spells that pointer with Frama-C's tag
    (`struct __anonstruct_ngx_str_t_13 *`), which no header defines; `anon_record_tags` joins the two.
    """
    out: dict[str, dict[int, str]] = {}
    stack = [tree]
    while stack:
        node = stack.pop()
        if node.get("kind") != "FunctionDecl":
            stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))
            continue
        name = node.get("name")
        qual = str((node.get("type") or {}).get("qualType") or "")
        if not isinstance(name, str) or "(" not in qual:
            continue
        written = [(-1, qual[: qual.index("(")])]
        parms = [n for n in node.get("inner") or [] if isinstance(n, dict) and n.get("kind") == "ParmVarDecl"]
        written += [(i, str((p.get("type") or {}).get("qualType") or "")) for i, p in enumerate(parms)]
        for i, t in written:
            bare = _spelled(t)
            base = bare.rstrip("* ").strip()
            if bare.endswith("*") and base in anon:
                out.setdefault(name, {})[i] = base
    return out


class Declared(set):  # type: ignore[type-arg]
    """
    The function names a probe saw declared. `prototypes` gives, for each, the opaque handle types in
    its declaration as written: {name: {"ret": type or None, "params": [type or None, ...]}}.
    """

    prototypes: dict[str, dict[str, Any]]
    callbacks: dict[str, dict[int, dict[str, Any]]]
    enum_pointers: dict[str, dict[int, dict[str, str]]]
    qualified_pointers: dict[str, dict[int, dict[str, str]]]
    enum_params: dict[str, dict[int, list[str]]]
    const_returns: set[str]
    bound_forwards: dict[str, dict[int, tuple[str, str]]]
    anon_records: dict[str, dict[str, str]]
    anon_record_pointers: dict[str, dict[int, str]]
    null_defaults: set[str]
    pointer_free_records: set[str]

    def __init__(
        self,
        names: Any = (),
        prototypes: dict[str, dict[str, Any]] | None = None,
        callbacks: dict[str, dict[int, dict[str, Any]]] | None = None,
        enum_pointers: dict[str, dict[int, dict[str, str]]] | None = None,
        qualified_pointers: dict[str, dict[int, dict[str, str]]] | None = None,
        enum_params: dict[str, dict[int, list[str]]] | None = None,
        const_returns: set[str] | None = None,
        bound_forwards: dict[str, dict[int, tuple[str, str]]] | None = None,
        anon_records: dict[str, dict[str, str]] | None = None,
        anon_record_pointers: dict[str, dict[int, str]] | None = None,
        null_defaults: set[str] | None = None,
        pointer_free_records: set[str] | None = None,
    ) -> None:
        super().__init__(names)
        self.prototypes = prototypes or {}
        # `callback_prototypes`: per function, parameter index -> the callback's spelled prototype.
        self.callbacks = callbacks or {}
        # `enum_pointer_spellings`: per function, parameter index -> {type, pointee} of an enum pointer.
        self.enum_pointers = enum_pointers or {}
        # `qualified_pointer_spellings`: per function, parameter index -> {type, pointee} of a `T *const *`
        # or `const T **` parameter, as the header writes it.
        self.qualified_pointers = qualified_pointers or {}
        # `param_enums`: per function, parameter index -> the declared constants of an enum by value.
        self.enum_params = enum_params or {}
        # `const_returns`: the functions whose declaration returns a pointer to `const`.
        self.const_returns = set(const_returns or ())
        # `bound_forwards`: per function, parameter index -> (">=" or "<=", constant) of a lone range bound.
        self.bound_forwards = bound_forwards or {}
        # `_anon_record_nodes`: the typedef names of anonymous structs and unions -> {what, id}.
        self.anon_records = anon_records or {}
        # `anon_record_pointers`: per function, parameter index (-1: the return) -> the typedef name
        # through which it points to an anonymous struct or union.
        self.anon_record_pointers = anon_record_pointers or {}
        # `null_default_records`: the struct types a doc comment documents as NULL for a default.
        self.null_defaults = set(null_defaults or ())
        # Complete structs/unions (including packed or bit-field records) with no pointer fields.
        self.pointer_free_records = set(pointer_free_records or ())


def _split_top(text: str) -> list[str]:
    out: list[str] = []
    cur, depth = "", 0
    for ch in text:
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        depth += ch in "([{"
        depth -= ch in ")]}"
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _callback_prototype(written: str, typedefs: dict[str, str]) -> dict[str, Any] | None:
    """
    {"ret": type, "params": [type, ...]} of a function-pointer parameter whose declared type is
    `written` (clang's qualType), spelled with the names the headers use, or None when it is not a
    function pointer or a part cannot be spelled in C at file scope (an unnamed type, a nested function
    pointer, an array, a variadic list). Typedefs are followed one level at a time, never desugared, so
    `QCBORError` stays `QCBORError` where the model has `enum __anonenum_QCBORError_1`.
    """
    cur = " ".join(written.split())
    cur = re.sub(r"\s*\bconst\s*$", "", cur)
    fn: re.Match[str] | None = None
    for _ in range(8):
        fn = _FN_POINTER_TYPE_RE.match(cur)
        if fn:
            break
        if cur.endswith("*"):
            base = _spelled(cur[:-1])
            target = typedefs.get(base)
            fn = _FN_TYPE_RE.match(" ".join(target.split())) if target else None
            if fn:
                break
        nxt = typedefs.get(_spelled(cur))
        if nxt is None:
            return None
        cur = re.sub(r"\s*\bconst\s*$", "", " ".join(nxt.split()))
    if fn is None:
        return None
    ret = fn.group("ret").strip()
    params = _split_top(fn.group("params"))
    if params == ["void"]:
        params = []
    for t in [ret, *params]:
        if not t or any(bad in t for bad in ("(", "[", "...", "unnamed", "anonymous", "__anon")):
            return None
    return {"ret": ret, "params": params}


def callback_prototypes(tree: dict) -> dict[str, dict[int, dict[str, Any]]]:
    """Per declared function, its function-pointer parameters (index -> `_callback_prototype`)."""
    typedefs: dict[str, str] = {}
    decls: list[dict] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        kind = node.get("kind")
        if kind == "FunctionDecl":
            decls.append(node)
            continue
        if kind == "TypedefDecl" and isinstance(node.get("name"), str):
            typedefs.setdefault(node["name"], str((node.get("type") or {}).get("qualType") or ""))
        stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))
    out: dict[str, dict[int, dict[str, Any]]] = {}
    for node in decls:
        name = node.get("name")
        if not isinstance(name, str):
            continue
        parms = [n for n in node.get("inner") or [] if isinstance(n, dict) and n.get("kind") == "ParmVarDecl"]
        for i, parm in enumerate(parms):
            proto = _callback_prototype(str((parm.get("type") or {}).get("qualType") or ""), typedefs)
            if proto is not None:
                out.setdefault(name, {})[i] = proto
    return out


def enum_pointer_spellings(tree: dict) -> dict[str, dict[int, dict[str, str]]]:
    """
    Per declared function, its parameters that point to an enum through a typedef name, as the
    declaration writes them: index -> {"type": `cls_t *` (a `const` pointee kept, the parameter's own
    qualifier dropped), "pointee": `cls_t`}. c-ares's `typedef enum { ... } ares_dns_class_t;` is
    anonymous: the model names it `enum __anonenum_ares_dns_class_t_7`, which no header defines, so
    a case declares the object as `ares_dns_class_t`. Typedefs are followed only to learn that the
    name is an enum, never to spell it; a pointee that is not a plain typedef name is left out.
    """
    typedefs: dict[str, str] = {}
    decls: list[dict] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        kind = node.get("kind")
        if kind == "FunctionDecl":
            decls.append(node)
            continue
        if kind == "TypedefDecl" and isinstance(node.get("name"), str):
            typedefs.setdefault(node["name"], str((node.get("type") or {}).get("qualType") or ""))
        stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))

    def is_enum(name: str) -> bool:
        seen: set[str] = set()
        t = name
        while t in typedefs and t not in seen:
            seen.add(t)
            t = _spelled(typedefs[t])
        return t.startswith("enum ")

    out: dict[str, dict[int, dict[str, str]]] = {}
    for node in decls:
        name = node.get("name")
        if not isinstance(name, str):
            continue
        parms = [n for n in node.get("inner") or [] if isinstance(n, dict) and n.get("kind") == "ParmVarDecl"]
        for i, parm in enumerate(parms):
            qual = " ".join(str((parm.get("type") or {}).get("qualType") or "").split())
            written = _TRAILING_QUALIFIER_RE.sub("", qual)
            bare = _spelled(written)
            if not bare.endswith("*"):
                continue
            base = bare[:-1].strip()
            if not _IDENT_RE.fullmatch(base) or not is_enum(base):
                continue
            out.setdefault(name, {})[i] = {"type": written, "pointee": base}
    return out


def _drop_trailing_qualifiers(t: str) -> str:
    while True:
        s = _TRAILING_QUALIFIER_RE.sub("", t)
        if s == t:
            return t
        t = s


def qualified_pointer_spellings(tree: dict) -> dict[str, dict[int, dict[str, str]]]:
    """
    Per declared function, its parameters that point to a qualified pointer, as the declaration writes
    them: index -> {"type": `const char **` (the parameter's own qualifier dropped), "pointee": the
    object a case declares behind it, `const char *` (its own qualifier dropped too: `char *const *`
    gives `char *`, an object the case can zero and write)}. The model spells c-ares's
    `const char **name` as `char **`; a case that declares `char *` objects and casts to `char **`
    passes a pointer that discards the nested `const`, which gcc 14 refuses outright. Only plain
    spellings (identifiers, `*`, qualifiers) are kept: no function pointer, array, attribute, nor an
    anonymous type, whose tag no header defines.
    """
    out: dict[str, dict[int, dict[str, str]]] = {}
    stack = [tree]
    while stack:
        node = stack.pop()
        if node.get("kind") != "FunctionDecl":
            stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))
            continue
        name = node.get("name")
        if not isinstance(name, str):
            continue
        parms = [n for n in node.get("inner") or [] if isinstance(n, dict) and n.get("kind") == "ParmVarDecl"]
        for i, parm in enumerate(parms):
            written = _drop_trailing_qualifiers(" ".join(str((parm.get("type") or {}).get("qualType") or "").split()))
            if not _PLAIN_TYPE_RE.fullmatch(written) or "__anon" in written or not written.endswith("*"):
                continue
            pointee = written[:-1].strip()
            if not _spelled(pointee).endswith("*") or not _QUALIFIERS_RE.search(pointee):
                continue
            out.setdefault(name, {})[i] = {"type": written, "pointee": _drop_trailing_qualifiers(pointee)}
    return out


def _enum_ref(node: Any) -> str | None:
    """The id of the first EnumDecl a typedef's type nodes refer to (`ownedTagDecl`, `decl`), if any."""
    return _decl_ref(node, "EnumDecl")


def _decl_ref(node: Any, kind: str) -> str | None:
    """The id of the first declaration of `kind` (EnumDecl, RecordDecl) a typedef's type nodes refer to."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if cur.get("kind") == kind and isinstance(cur.get("id"), str):
                return cur["id"]
            stack.extend(reversed([v for k, v in cur.items() if k in ("inner", "ownedTagDecl", "decl")]))
        elif isinstance(cur, list):
            stack.extend(reversed(cur))
    return None


def _flag_enum(values: list[int | None]) -> bool:
    """Constants a caller combines with `|`: at least three, every nonzero one a distinct power of two."""
    known = [v for v in values if v is not None]
    if len(known) != len(values):
        return False
    nonzero = [v for v in known if v]
    return len(nonzero) >= 3 and len(set(nonzero)) == len(nonzero) and all(v > 0 and v & (v - 1) == 0 for v in nonzero)


def param_enums(tree: dict) -> dict[str, dict[int, list[str]]]:
    """
    Per declared function, its enum parameters by value (index -> the enum's constant names, in
    declaration order), as the headers define the enum: through `enum tag` or through a typedef,
    an anonymous enum's included (`typedef enum { ... } t;`, followed by the typedef's own tag
    reference). A case maps an input value that is none of them onto one (rule D). A flag enum
    (`_flag_enum`) is left out: its callers pass combinations, which a single constant would hide.
    """
    consts: dict[str, list[tuple[str, int | None]]] = {}
    by_name: dict[str, str] = {}
    typedefs: dict[str, str] = {}
    typedef_enum: dict[str, str] = {}
    decls: list[dict] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        kind = node.get("kind")
        if kind == "FunctionDecl":
            decls.append(node)
            continue
        if kind == "EnumDecl" and isinstance(node.get("id"), str):
            items: list[tuple[str, int | None]] = []
            nxt: int | None = 0
            for c in node.get("inner") or []:
                if not isinstance(c, dict) or c.get("kind") != "EnumConstantDecl" or not isinstance(c.get("name"), str):
                    continue
                init = [x for x in c.get("inner") or [] if isinstance(x, dict)]
                if init:
                    try:
                        nxt = int(str(init[0].get("value")), 0)
                    except ValueError:
                        nxt = None
                items.append((c["name"], nxt))
                nxt = None if nxt is None else nxt + 1
            if items:
                consts[node["id"]] = items
                if isinstance(node.get("name"), str) and node["name"]:
                    by_name[node["name"]] = node["id"]
        if kind == "TypedefDecl" and isinstance(node.get("name"), str):
            qual = str((node.get("type") or {}).get("qualType") or "")
            typedefs.setdefault(node["name"], qual)
            ref = _enum_ref(node.get("inner"))
            if ref is not None and "*" not in qual and "(" not in qual:
                typedef_enum.setdefault(node["name"], ref)
        stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))

    def resolve(t: str) -> str | None:
        t = _spelled(t)
        for _ in range(8):
            if t.startswith("enum "):
                return by_name.get(t[5:].strip())
            if typedef_enum.get(t) in consts:
                return typedef_enum[t]
            if t not in typedefs:
                return None
            t = _spelled(typedefs[t])
        return None

    out: dict[str, dict[int, list[str]]] = {}
    for node in decls:
        name = node.get("name")
        if not isinstance(name, str):
            continue
        parms = [n for n in node.get("inner") or [] if isinstance(n, dict) and n.get("kind") == "ParmVarDecl"]
        for i, parm in enumerate(parms):
            qual = " ".join(str((parm.get("type") or {}).get("qualType") or "").split())
            if "*" in qual or "[" in qual or "(" in qual:
                continue
            ref = resolve(qual)
            if ref is None or _flag_enum([v for _, v in consts[ref]]):
                continue
            out.setdefault(name, {})[i] = [n for n, _ in consts[ref]]
    return out


def const_returns(tree: dict) -> set[str]:
    """The declared functions whose return type is a pointer to `const` (`const char *`), as written."""
    out: set[str] = set()
    stack = [tree]
    while stack:
        node = stack.pop()
        if node.get("kind") != "FunctionDecl":
            stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))
            continue
        fn = _FN_TYPE_RE.match(" ".join(str((node.get("type") or {}).get("qualType") or "").split()))
        ret = fn.group("ret") if fn else ""
        if isinstance(node.get("name"), str) and "*" in ret and re.search(r"\bconst\b", ret[: ret.rfind("*")]):
            out.add(node["name"])
    return out


def _strip_expr(node: Any) -> Any:
    """`node` without implicit casts and parentheses (an explicit cast stays: it may change the value)."""
    while isinstance(node, dict) and node.get("kind") in _TRANSPARENT_EXPRS and node.get("inner"):
        node = node["inner"][0]
    return node


def _literal(node: Any) -> str | None:
    """The text of an integer or floating literal, a negated one included (`-5`), else None."""
    node = _strip_expr(node)
    if not isinstance(node, dict):
        return None
    if node.get("kind") in ("IntegerLiteral", "FloatingLiteral") and isinstance(node.get("value"), str):
        return node["value"]
    if node.get("kind") == "UnaryOperator" and node.get("opcode") in ("-", "+") and node.get("inner"):
        inner = _literal(node["inner"][0])
        if inner is not None and not inner.startswith("-"):
            return inner if node["opcode"] == "+" else f"-{inner}"
    return None


def _number(text: str) -> float | None:
    try:
        return float(int(text, 0))
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return None


def _param_ref(arg: Any, pids: list[str]) -> int | None:
    """The index of the parameter (by AST id) an argument passes unchanged but for implicit conversions."""
    a = _strip_expr(arg)
    decl = a.get("referencedDecl") if isinstance(a, dict) and a.get("kind") == "DeclRefExpr" else None
    if isinstance(decl, dict) and decl.get("kind") == "ParmVarDecl" and decl.get("id") in pids:
        return pids.index(decl["id"])
    return None


def bound_forwards(tree: dict) -> dict[str, dict[int, tuple[str, str]]]:
    """
    Per function with a body in the probe's AST (an inline function of a header), its lone range
    bounds (rule A'): parameter index -> (">=", constant) when it passes that parameter, unchanged
    but for implicit conversions, as the upper bound of a range-like callee (two parameters
    `_range_partner` pairs, `min_value`/`max_value`) and a literal constant as the lower bound
    (`mpack_expect_i8_max(reader, max_value)` returns `mpack_expect_i8_range(reader, 0, max_value)`),
    or ("<=", constant) for a lower bound under a constant upper one. The callee asserts
    `min <= max`, so a value past the constant is a precondition the wrapper passes on. With several
    such calls the strictest constant is kept. An explicit cast, an expression or a constant macro
    that is not a literal gives nothing.
    """
    names: dict[str, list[str]] = {}
    bodies: list[tuple[str, list[str], dict]] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        if node.get("kind") != "FunctionDecl":
            stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))
            continue
        name = node.get("name")
        if not isinstance(name, str):
            continue
        inner = [n for n in node.get("inner") or [] if isinstance(n, dict)]
        parms = [n for n in inner if n.get("kind") == "ParmVarDecl"]
        pnames = [str(p.get("name") or "") for p in parms]
        if all(pnames) and name not in names:
            names[name] = pnames
        body = next((n for n in inner if n.get("kind") == "CompoundStmt"), None)
        if body is not None:
            bodies.append((name, [str(p.get("id") or "") for p in parms], body))

    def ranges(callee: str) -> list[tuple[int, int]]:
        ps = names.get(callee) or []
        return [(i, j) for i in range(len(ps)) for j in range(i + 1, len(ps)) if _range_partner(ps[i], ps[j])]

    out: dict[str, dict[int, tuple[str, str]]] = {}
    for name, pids, body in bodies:
        calls: list[dict] = []
        walk: list[Any] = [body]
        while walk:
            cur = walk.pop()
            if isinstance(cur, dict):
                if cur.get("kind") == "CallExpr":
                    calls.append(cur)
                walk.extend(reversed(cur.get("inner") or []))
        for call in calls:
            parts = [n for n in call.get("inner") or [] if isinstance(n, dict)]
            if not parts:
                continue
            ref = _strip_expr(parts[0])
            callee = str(((ref or {}).get("referencedDecl") or {}).get("name") or "")
            args = parts[1:]
            for lo, hi in ranges(callee):
                if hi >= len(args):
                    continue
                for bound, const_at, op in ((hi, lo, ">="), (lo, hi, "<=")):
                    k, c = _param_ref(args[bound], pids), _literal(args[const_at])
                    if k is None or c is None or _number(c) is None:
                        continue
                    old = out.get(name, {}).get(k)
                    if old is not None:
                        if old[0] != op:
                            continue
                        prev, new = _number(old[1]), _number(c)
                        if prev is not None and new is not None and (new <= prev if op == ">=" else new >= prev):
                            continue
                    out.setdefault(name, {})[k] = (op, c)
    return out


def _callee_names(model_functions: dict) -> dict[str, set[str]]:
    """Per model function name, the names it calls directly (call sites and external calls)."""
    callees: dict[str, set[str]] = {}
    for key, rec in model_functions.items():
        if not isinstance(rec, dict):
            continue
        name = str(rec.get("name") or str(key).split("#")[-1])
        got = callees.setdefault(name, set())
        for c in [*(rec.get("call_sites") or []), *(rec.get("external_calls") or [])]:
            callee = c.get("callee") if isinstance(c, dict) else c
            if isinstance(callee, str):
                got.add(callee.split("#")[-1])
    return callees


def limit_parameters(model_functions: dict) -> dict[str, set[str]]:
    """
    Per function, the formal names of the limits rule B keeps at least 1: the `max_*` formals of a
    limit setter (`mpack_tree_set_limits(tree, max_message_size, max_message_nodes)`), and the formals
    of the same names of a function that calls one (`mpack_tree_init_stream`).
    """
    formals: dict[str, set[str]] = {}
    for key, rec in model_functions.items():
        if isinstance(rec, dict):
            name = str(rec.get("name") or str(key).split("#")[-1])
            formals[name] = {
                str(f.get("name")) for f in rec.get("formals") or [] if isinstance(f, dict) and f.get("name")
            }
    setters = {
        n: {f for f in fs if len(_words(f)) >= 2 and _words(f)[0] == "max"}
        for n, fs in formals.items()
        if _LIMIT_SETTER_RE.search(n)
    }
    out: dict[str, set[str]] = {n: fs for n, fs in setters.items() if fs}
    for name, cs in _callee_names(model_functions).items():
        got = set().union(*(setters[c] for c in cs if c in setters)) & formals.get(name, set())
        if got:
            out.setdefault(name, set()).update(got)
    return out


def allocating_functions(model_functions: dict) -> set[str]:
    """
    The functions of the model that reach an allocator (`ALLOCATORS`) through their call sites, by
    name: `mpack_expect_cstr_alloc` -> `mpack_expect_cstr_alloc_unchecked` ->
    `mpack_read_bytes_alloc_impl` -> `malloc`. Indirect calls are not followed.
    """
    return _reaching(model_functions, ALLOCATORS)


def _reaching(model_functions: dict, targets: frozenset[str]) -> set[str]:
    """The model's functions that reach one of `targets` through their direct call sites, by name."""
    callees = _callee_names(model_functions)
    out: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name, cs in callees.items():
            if name not in out and cs & (targets | out):
                out.add(name)
                changed = True
    return out


def callback_stub(stub: str, proto: dict[str, Any]) -> str:
    """
    A benign callback of prototype `proto`, defined at file scope on one line: it reads and writes
    nothing it is given, and returns the zero value of its type (`0`, a null pointer, a zeroed struct).
    """
    params = ", ".join(f"{t} fc_p{k}" for k, t in enumerate(proto["params"])) or "void"
    uses = " ".join(f"(void)fc_p{k};" for k in range(len(proto["params"])))
    ret = proto["ret"]
    local = _spelled(ret)  # no `const`: the zero value is written with memset
    body = uses if local == "void" else f"{uses} {local} fc_r; memset(&fc_r, 0, sizeof(fc_r)); return fc_r;"
    return f"static {ret} {stub}({params}) {{ {body.strip()} }} /* {CALLBACK_STUB_MARKER} */"


def handle_prototypes(tree: dict, complete: set[str], anon: Collection[str] = ()) -> dict[str, dict[str, Any]]:
    """
    Per declared function, where its declaration names an opaque handle type: a typedef that resolves
    to `void *`, or a pointer to a struct or union with no definition in the translation unit
    (`complete` holds the defined ones). A handle type is named as written when it is a typedef of
    `void *` (`scmp_filter_ctx`), else by the pointer type (`struct foo *`, also through a typedef).
    A plain `void *` is not a handle: nothing says what it points to. Nor is a pointer to an
    anonymous struct or union through its typedef name (`anon`, `_anon_record_nodes`): it is
    defined, though clang 19 writes the typedef's type as `struct ngx_str_t`, a tag no header defines.
    """
    typedefs: dict[str, str] = {}
    decls: list[dict] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        kind = node.get("kind")
        if kind == "FunctionDecl":
            decls.append(node)
            continue
        if kind == "TypedefDecl" and isinstance(node.get("name"), str):
            typedefs.setdefault(node["name"], str((node.get("type") or {}).get("qualType") or ""))
        stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))

    def resolve(t: str) -> str:
        seen: set[str] = set()
        t = _spelled(t)
        while t in typedefs and t not in seen and t not in anon:
            seen.add(t)
            t = _spelled(typedefs[t])
        return t

    def handle(t: str) -> str | None:
        written = _spelled(t)
        full = resolve(written)
        if not full.endswith("*"):
            return None
        base = resolve(full[:-1])
        if "*" in base or "(" in base:
            return None
        if base == "void":
            return written if written in typedefs else None
        m = _RECORD_TYPE_RE.match(base)
        if m and m.group(1) != "enum" and base not in complete:
            return f"{base} *"
        return None

    def out_handle(t: str) -> str | None:
        """The handle type an `H **` parameter points to (`rec_t **` -> `struct rec *`), else None."""
        full = resolve(_spelled(t))
        return handle(full[:-1]) if full.endswith("*") else None

    out: dict[str, dict[str, Any]] = {}
    for node in decls:
        name = node.get("name")
        qual = str((node.get("type") or {}).get("qualType") or "")
        if not isinstance(name, str) or "(" not in qual:
            continue
        written = [
            str((n.get("type") or {}).get("qualType") or "")
            for n in node.get("inner") or []
            if isinstance(n, dict) and n.get("kind") == "ParmVarDecl"
        ]
        params = [handle(t) for t in written]
        outs = {i: h for i, t in enumerate(written) if (h := out_handle(t)) is not None}
        ret = handle(qual[: qual.index("(")])
        if ret or any(params) or outs:
            out.setdefault(name, {"ret": ret, "params": params, **({"outs": outs} if outs else {})})
    return out


def record_layouts(tree: dict) -> tuple[dict[str, dict], Declared]:
    """
    The layouts of every complete named struct and union of a clang JSON AST (x86_64 sizes and
    alignments), and the functions it declares. A layout: {what, size, align, pointers, fields: [{name,
    kind (int, float, enum, ptr, fnptr, array, record), off, size, ctype?, const?, what?, pointers?, bools?}],
    bools?}; `bools` marks a record or member holding a `_Bool`.
    A record with a bit-field, a packed or aligned attribute, an anonymous member or a type the
    generator does not know has no layout. The functions are a `Declared`, which also carries the
    opaque handle types of their declarations (`handle_prototypes`).

    An anonymous struct or union a typedef names (`typedef struct { size_t len; u_char *data; }
    ngx_str_t;`, `_anon_record_nodes`) is laid out under the typedef's name (`ngx_str_t`, no
    `struct ` before it: no header defines a tag for it), and a member of that type is a record of
    that name, so a named struct holding an `ngx_str_t` has a layout too.
    """
    raw, functions = _walk_records(tree)
    typedefs = _typedef_spellings(tree)
    anon_nodes = _anon_record_nodes(tree)
    for tname, (_, _, node) in anon_nodes.items():
        raw.setdefault(tname, node)
    memo: dict[str, dict | None] = {}

    def anon_name(t: str) -> str | None:
        """The typedef name of an anonymous record `t` spells (`const str_t`, `str_t [2]`), if any."""
        base = _spelled(re.sub(r"\s*\[\d*\]", "", t))
        return base if base in anon_nodes else None

    def type_info(t: str) -> dict | None:
        t = " ".join(t.split())
        if "unnamed" in t or "anonymous" in t:
            return {"kind": "enum", "size": 4, "align": 4, "pointers": False} if t.startswith("enum ") else None
        m = _ARRAY_RE.match(t)
        if m:
            elem = type_info(m.group("elem"))
            if elem is None:
                return None
            return {
                "kind": "array",
                "size": elem["size"] * int(m.group("n")),
                "align": elem["align"],
                "pointers": elem["pointers"],
                **({"bools": True} if elem.get("bools") else {}),
            }
        if "(" in t:
            if "(*)" not in t.replace(" ", ""):
                return None
            return {"kind": "fnptr", "size": POINTER_BYTES, "align": POINTER_BYTES, "pointers": True}
        if _POINTER_RE.search(t):
            base = t[: t.rfind("*")]
            return {
                "kind": "ptr",
                "size": POINTER_BYTES,
                "align": POINTER_BYTES,
                "pointers": True,
                "const": bool(re.search(r"\bconst\b", base)),
                # A byte pointer: a length beside it counts what it points to in bytes (`_len_ptr_pair`).
                **({"bytes": True} if _spelled(base) in _BYTE_POINTEES else {}),
            }
        n = " ".join(_QUALIFIERS_RE.sub(" ", t).split())
        if n in SCALAR_BYTES:
            size = SCALAR_BYTES[n]
            kind = "float" if n in ("float", "double", "long double") else "int"
            info = {"kind": kind, "size": size, "align": size, "pointers": False, "ctype": n}
            return {**info, "bools": True} if n == "_Bool" else info
        m = _RECORD_TYPE_RE.match(n)
        if n not in anon_nodes and not m:
            return None
        if m and m.group(1) == "enum":
            return {"kind": "enum", "size": 4, "align": 4, "pointers": False}
        sub = layout(n)
        if sub is None:
            return None
        return {
            "kind": "record",
            "size": sub["size"],
            "align": sub["align"],
            "pointers": sub["pointers"],
            "what": sub["what"],
            "ctype": n,
            **({"bools": True} if sub.get("bools") else {}),
        }

    def layout(key: str) -> dict | None:
        if key in memo:
            return memo[key]
        memo[key] = None  # a record that contains itself by value is not C; no layout
        node = raw.get(key)
        if node is None:
            return None
        inner = [n for n in node.get("inner") or [] if isinstance(n, dict)]
        if any(n.get("kind") in _UNSUPPORTED_ATTRS for n in inner):
            return None
        what = str(node.get("tagUsed") or "struct")
        fields: list[dict] = []
        off = size = 0
        align = 1
        for f in inner:
            if f.get("kind") != "FieldDecl":
                continue
            ftype = f.get("type") or {}
            name = f.get("name")
            if f.get("isBitfield") or not name:
                return None
            # A member written through the typedef of an anonymous record keeps that name: desugared,
            # an older clang spells it `struct (unnamed struct at ...)`, which has no layout.
            qual = str(ftype.get("qualType") or "")
            info = type_info(qual if anon_name(qual) else str(ftype.get("desugaredQualType") or qual))
            if info is None:
                return None
            if info["kind"] == "fnptr":
                # Rule G: a table's function pointers get harness functions of this prototype, spelled
                # as the header writes it (`_callback_prototype`); without it the field cannot be filled.
                proto = _callback_prototype(qual, typedefs)
                if proto is not None:
                    info["proto"] = proto
            a = int(info.pop("align"))
            align = max(align, a)
            here = 0 if what == "union" else (off + a - 1) // a * a
            fields.append({"name": name, "off": here, **info})
            off = here + info["size"]
            size = max(size, off)
        out = {
            "what": what,
            "size": (size + align - 1) // align * align,
            "align": align,
            "pointers": any(f["pointers"] for f in fields),
            "fields": fields,
        }
        if any(f.get("bools") for f in fields):
            out["bools"] = True  # a _Bool takes only 0 and 1: such a record is filled field by field
        memo[key] = out
        return out

    pf_memo: dict[str, bool] = {}

    def is_pf_type(t: str) -> bool:
        t = " ".join(t.split())
        if not t or _POINTER_RE.search(t):
            return False
        m = _ARRAY_RE.match(t)
        if m:
            return is_pf_type(m.group("elem"))
        if "unnamed" in t or "anonymous" in t:
            return t.startswith("enum ") and "(*" not in t
        if "(" in t:
            return False
        n = " ".join(_QUALIFIERS_RE.sub(" ", t).split())
        seen_td: set[str] = set()
        while n in typedefs and n not in seen_td:
            seen_td.add(n)
            n = _spelled(typedefs[n])
            if not n or _POINTER_RE.search(n):
                return False
            m = _ARRAY_RE.match(n)
            if m:
                return is_pf_type(m.group("elem"))
            if "unnamed" in n or "anonymous" in n:
                return n.startswith("enum ") and "(*" not in n
            if "(" in n:
                return False
        if n in SCALAR_BYTES:
            return True
        rm = _RECORD_TYPE_RE.match(n)
        if rm and rm.group(1) == "enum":
            return True
        if n in raw:
            return is_pf_record(n)
        return False

    def is_pf_record(key: str) -> bool:
        if key in pf_memo:
            return pf_memo[key]
        pf_memo[key] = False
        node = raw.get(key)
        if node is None:
            return False
        fields = [n for n in (node.get("inner") or []) if isinstance(n, dict) and n.get("kind") == "FieldDecl"]
        if not fields:
            return False
        for f in fields:
            ftype = f.get("type") or {}
            qual = str(ftype.get("qualType") or "")
            t = qual if anon_name(qual) else str(ftype.get("desugaredQualType") or qual)
            if not is_pf_type(t):
                return False
        pf_memo[key] = True
        return True

    layouts = {k: lay for k in raw if (lay := layout(k)) is not None}
    pf_records = {k for k in raw if is_pf_record(k)}
    return layouts, Declared(
        functions,
        handle_prototypes(tree, set(raw), set(anon_nodes)),
        callback_prototypes(tree),
        enum_pointer_spellings(tree),
        qualified_pointer_spellings(tree),
        param_enums(tree),
        const_returns(tree),
        bound_forwards(tree),
        {name: {"what": what, "id": rid} for name, (what, rid, _) in anon_nodes.items()},
        anon_record_pointers(tree, set(anon_nodes)),
        null_default_records(tree),
        pf_records,
    )


def _typedef_spellings(tree: dict) -> dict[str, str]:
    """Every typedef name of a clang JSON AST -> its type as written (function bodies left out)."""
    typedefs: dict[str, str] = {}
    stack = [tree]
    while stack:
        node = stack.pop()
        kind = node.get("kind")
        if kind == "FunctionDecl":
            continue
        if kind == "TypedefDecl" and isinstance(node.get("name"), str):
            typedefs.setdefault(node["name"], str((node.get("type") or {}).get("qualType") or ""))
        stack.extend(n for n in reversed(node.get("inner") or []) if isinstance(n, dict))
    return typedefs


def _comment_text(node: dict) -> str:
    """The text of a doc-comment node (clang's `FullComment` and its parts), joined."""
    parts: list[str] = []
    stack = [node]
    while stack:
        n = stack.pop()
        if n.get("kind") == "TextComment" and isinstance(n.get("text"), str):
            parts.append(n["text"])
        stack.extend(c for c in reversed(n.get("inner") or []) if isinstance(c, dict))
    return " ".join(" ".join(parts).split())


def _says_null_default(text: str) -> bool:
    """
    Whether a doc comment says NULL selects a default (`May be NULL to specify the default allocator`).
    One that forbids NULL anywhere (`Must not be NULL; use the default ops`) never does.
    """
    if _NOT_NULL_RE.search(text):
        return False
    return bool(_NULL_WORD_RE.search(text) and _DEFAULT_WORD_RE.search(text))


def _pointed_record(decl: dict, typedefs: dict[str, str]) -> str | None:
    """
    The struct or union a declaration of type `T *` points to (`struct ProtobufCAllocator`), or None.
    clang writes `ProtobufCAllocator *` without a desugared form: the typedef name is followed.
    """
    t = str((decl.get("type") or {}).get("desugaredQualType") or (decl.get("type") or {}).get("qualType") or "")
    t = _TRAILING_QUALIFIER_RE.sub("", " ".join(t.split()))
    if not t.endswith("*") or t.count("*") != 1 or "(" in t:
        return None
    base = _spelled(t[:-1])
    seen: set[str] = set()
    while base in typedefs and base not in seen:
        seen.add(base)
        base = _spelled(typedefs[base])
    return base if _RECORD_TYPE_RE.match(base) and not base.startswith("enum ") else None


def null_default_records(tree: dict) -> set[str]:
    """
    Rule G: the struct types a doc comment of the headers documents as NULL for a default, from clang's
    JSON AST (doc comments, `/** ... */`, come as `FullComment` nodes): a function's `\\param` text,
    or a field's comment, that says NULL and a default (`_says_null_default`) on a declaration of type
    `T *`. protobuf-c.h: "`ProtobufCAllocator` to use for memory allocation. May be NULL to specify
    the default allocator." on `protobuf_c_message_unpack`'s `allocator`, and "Allocator to use. May
    be NULL to indicate the system allocator." on `ProtobufCBufferSimple`'s. The type is what the
    rule applies to, for every function that takes it: the generated `X__unpack` wrappers have no
    comment of their own.
    """
    out: set[str] = set()
    typedefs = _typedef_spellings(tree)
    stack = [tree]
    while stack:
        node = stack.pop()
        kind = node.get("kind")
        inner = [n for n in node.get("inner") or [] if isinstance(n, dict)]
        comments = [n for n in inner if n.get("kind") == "FullComment"]
        if kind == "FunctionDecl":
            parms = {n.get("name"): n for n in inner if n.get("kind") == "ParmVarDecl"}
            for full in comments:
                for pc in full.get("inner") or []:
                    if not isinstance(pc, dict) or pc.get("kind") != "ParamCommandComment":
                        continue
                    parm = parms.get(pc.get("param"))
                    t = _pointed_record(parm, typedefs) if parm is not None else None
                    if t is not None and _says_null_default(_comment_text(pc)):
                        out.add(t)
            continue  # a body holds no declaration the API documents
        if kind == "FieldDecl" and comments:
            t = _pointed_record(node, typedefs)
            if t is not None and any(_says_null_default(_comment_text(c)) for c in comments):
                out.add(t)
        stack.extend(reversed(inner))
    return out


def probe_layouts(
    harness_c: Path, cppflags: str, clang: str | None = None, runner: Callable[..., Any] = subprocess.run
) -> tuple[dict[str, dict], set[str]] | None:
    """
    The struct layouts and the functions declared where the harness is compiled: clang's JSON AST of a
    copy of the harness without its cases (they hold no definitions), with the harness's flags. None
    when clang is missing or its AST cannot be read.
    """
    import shlex

    from target_env import with_include_flags

    exe = clang or shutil.which("clang")
    if not exe:
        return None
    lines = harness_c.read_text(encoding="utf-8", errors="replace").splitlines()
    probe = harness_c.with_name(f".{harness_c.stem}.layout_probe.c")
    probe.write_text("\n".join("" if _CASE_LINE_RE.match(t) else t for t in lines) + "\n", encoding="utf-8")
    argv = [
        exe,
        "-fsyntax-only",
        "-w",
        "-x",
        "c",
        *shlex.split(with_include_flags(cppflags)),
        "-Xclang",
        "-ast-dump=json",
        str(probe),
    ]
    try:
        proc = runner(argv, capture_output=True, text=True, timeout=300, check=False)
        tree = json.loads(proc.stdout or "")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    finally:
        probe.unlink(missing_ok=True)
    return record_layouts(tree) if isinstance(tree, dict) else None


def _no_error_limit(exe: str) -> str:
    """The option that lifts the compiler's error cap (clang stops at 20 errors, gcc has no cap by default)."""
    return "-ferror-limit=0" if "clang" in Path(exe).name else "-fmax-errors=0"


def _strict_case_flags(exe: str) -> list[str]:
    """
    The warning options of the compile probe, after the target's flags. Warnings are not errors (a
    `-Werror`, `-Werror=` or `-pedantic-errors` in the target's flags is dropped, `-w` used to hide
    them), except a pointer passed where its nested qualifiers
    are dropped (`char **` for `const char **`): gcc 14 refuses that call even under `-w`
    (`-Wincompatible-pointer-types` is an error there), while clang only warns, so a case the clang
    probe accepted broke a gcc build of the harness. clang's `-w` would silence the `-Werror=`
    option, and `-Wno-everything` the errors clang raises by default (`-Wint-conversion`): warnings
    stay on and only `error:` lines are read. gcc refuses it on its own.
    """
    if "clang" not in Path(exe).name:
        return ["-w"]
    return ["-Wno-error", "-Werror=incompatible-pointer-types-discards-qualifiers"]


def probe_cases(harness_c: Path, cppflags: str, clang: str | None = None) -> tuple[dict[int, str], list[str]] | None:
    """
    Compile the harness once: (the dispatch cases the compiler refuses, each with the compiler's first
    error on its line (`file:line: error: message`, trimmed); the errors on no case line), or None when
    no compiler ran. Each case is one line of the harness, so an error maps to its case by line. A case
    the target's headers cannot spell (an incomplete struct, a function the headers do not declare) is
    dropped instead of failing the whole harness. The error cap is lifted: every failing case is found
    in one compile. The compiler gets the run snapshot's include options (scripts/target_env.py), so
    the headers the build generated are found as in every other compile.
    """
    import shlex

    from target_env import with_include_flags

    exe = clang or shutil.which("clang") or shutil.which("gcc")
    if not exe:
        return None
    argv = [
        exe,
        "-fsyntax-only",
        _no_error_limit(exe),
        "-x",
        "c",
        *(t for t in shlex.split(with_include_flags(cppflags)) if not _ERROR_OPTION_RE.match(t)),
        *_strict_case_flags(exe),
        str(harness_c),
    ]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=300, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode == 0:
        return {}, []
    lines = harness_c.read_text(encoding="utf-8", errors="replace").splitlines()
    case_of_line = {}
    for no, text in enumerate(lines, start=1):
        m = _CASE_LINE_RE.match(text)
        if m:
            case_of_line[no] = int(m.group(1))
    output = (proc.stdout or "") + (proc.stderr or "")
    bad: dict[int, str] = {}
    other: list[str] = []
    promoted = False
    for m in _ERR_LINE_RE.finditer(output):
        line = int(m.group("line"))
        if Path(m.group("file")).name == harness_c.name and line in case_of_line:
            diag = f"{harness_c.name}:{line}: error: {m.group('msg').strip()}"
            if len(diag) > MAX_DIAGNOSTIC_CHARS:
                diag = diag[: MAX_DIAGNOSTIC_CHARS - 3] + "..."
            bad.setdefault(case_of_line[line], diag)
        elif _PROMOTED_WARNING in m.group("msg"):
            # Only the cases are held to it: the target's own code (an inline function of its
            # headers, an included source) compiled under `-w` before and is not the harness's.
            promoted = True
        else:
            other.append(m.group(0).strip())
    if not bad and not other and promoted:
        unlocated = [t for t in output.splitlines() if "error:" in t and not _ERR_LINE_RE.match(t)]
        if not unlocated:
            return {}, []
        other.append(unlocated[0].strip())
    if not bad and not other:
        # A failed compile with no located error (a fatal one, a driver error): not a case's fault.
        other.append(output.strip().splitlines()[0] if output.strip() else f"exit code {proc.returncode}")
    return bad, other


def _stub_errors_only(harness_c: Path, errors: list[str]) -> bool:
    """Whether every compile error outside the cases (`probe_cases`) is on a callback stub's line."""
    try:
        lines = harness_c.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    found = False
    for err in errors:
        m = _ERR_LINE_RE.match(err)
        if not m or Path(m.group("file")).name != harness_c.name:
            return False
        no = int(m.group("line"))
        if not (0 < no <= len(lines) and CALLBACK_STUB_MARKER in lines[no - 1]):
            return False
        found = True
    return found


def previous_custom_cases(sidecar: dict[str, Any]) -> list[str]:
    """The hand-written cases of an API harness's sidecar: the `dispatch_cases` its `custom` layouts select."""
    cases = sidecar.get("dispatch_cases")
    layouts = sidecar.get("api_cases")
    if not isinstance(cases, list) or not isinstance(layouts, list):
        return []
    out: list[str] = []
    for lay in layouts:
        sel = lay.get("selector") if isinstance(lay, dict) and lay.get("kind") == CUSTOM_KIND else None
        if isinstance(sel, int) and 0 <= sel < len(cases) and isinstance(cases[sel], str) and cases[sel].strip():
            out.append(cases[sel].strip())
    return out


def header_declares(path: Path, names: set[str]) -> set[str]:
    """
    The names of `names` the header at `path` declares, read from its text (no preprocessor). A name
    reached through a renaming macro counts: nettle's `aes-internal.h` writes `#define _aes_set_key
    _nettle_aes_set_key` and declares `void _aes_set_key(...)`, the model's `_nettle_aes_set_key`.
    An unreadable header declares nothing.
    """
    from build_capture import declared_names

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    alias = {a: n for a, n in _ALIAS_DEFINE_RE.findall(text) if n in names}
    found = declared_names(text, names | set(alias))
    return {alias.get(n, n) for n in found}


def capture_headers(
    dag: dict,
    module: str,
    unit: str | None,
    capture_path: Path,
    scope_files: list[str] | None = None,
    public_only: bool = False,
) -> dict[str, Any]:
    """
    The headers an `--api` harness without `--header` includes, from the build capture (step O4 of
    docs/plans/open-topics-remediation-plan.md): {source, why, unit, public, internal, dropped,
    header, extra_includes}, the sidecar's `api_headers` plus the two include slots.

    - `public`: the capture's public headers (`public_headers.files`, an installed one mapped back
      to its tree header, `phase0_model.public_header_files`) that the unit's own compiles include
      (`compiles[].headers`);
    - `internal`: each other header those compiles include that declares an entry point of the
      module's scope no public header declares, with the names it declares;
    - `dropped`: a header whose file name another chosen header already has (the harness includes
      by file name, with `-I` on its directory, so the second would be the first again).

    `header` is the chosen header that declares the module's first entry point, else the first
    public one; the others are `extra_includes`, public before internal. The paths are rooted at
    the DAG's `target_dir` as its `cppflags` are (`workspace/work/<tree path>`). `source` is
    `capture` when a header was chosen, else `not_found`, with `why`: no capture, no record of the
    module's link unit in it, or none of its headers is public or declares an entry point.
    `scope_files` give a freely named sub-module its entry points, as in `plan`. `public_only`
    leaves the internal headers out (`generate`'s second attempt, when one of them breaks the harness).
    """
    from module_map import ModuleMap
    from phase0_model import public_header_files

    def not_found(why: str, **extra: Any) -> dict[str, Any]:
        return {"source": "not_found", "why": why, **extra, "header": None, "extra_includes": []}

    cap = load_json_optional(capture_path, None)
    if not isinstance(cap, dict):
        return not_found(f"no build capture ({capture_path.as_posix()})")
    sidecar = {**({"unit": unit} if unit else {}), **({"scope_files": scope_files} if scope_files else {})}
    mm = ModuleMap(dag, {module: sidecar} if sidecar else {})
    rec = mm.unit_record(module)
    cap_unit = rec.get("unit")
    cap_rec = (cap.get("units") or {}).get(cap_unit) if isinstance(cap_unit, str) else None
    compiles = [c for c in cap.get("compiles") or [] if isinstance(c, dict)]
    if not isinstance(cap_rec, dict) or not compiles:
        return not_found(f"the build capture has no compiles of the module's link unit ({cap_unit or 'unknown'})")
    objects = {str(o) for o in cap_rec.get("objects") or []}
    files = {str(f) for f in rec.get("files") or []}
    own = [c for c in compiles if str(c.get("object")) in objects] or [
        c for c in compiles if str(c.get("source")) in files
    ]
    unit_headers = sorted(
        {str(h) for c in own for h in c.get("headers") or [] if str(h).endswith(".h") and not str(h).startswith("/")}
    )
    if not unit_headers:
        return not_found(f"the compiles of link unit {cap_unit} include no project header", unit=cap_unit)
    every_header = {str(h) for c in compiles for h in c.get("headers") or [] if str(h).endswith(".h")}
    public = sorted(public_header_files(cap.get("public_headers"), every_header) & set(unit_headers))

    target = str(dag.get("target_dir") or "").replace("\\", "/")
    root = target[len("/framac-run/") :] if target.startswith("/framac-run/") else target

    def rooted(rel: str) -> str:
        return f"{root.rstrip('/')}/{rel}" if root else rel

    functions = dag.get("functions") or {}
    entries = mm.scope_entry_points(module) or list(
        ((dag.get("modules") or {}).get(module) or {}).get("candidate_entry_points") or []
    )
    names = [str((functions.get(k) or {}).get("name") or str(k).split("#")[-1]) for k in entries]
    wanted = {n for n in names if n != "main"}
    declares = {h: header_declares(Path(rooted(h)), wanted) for h in unit_headers}
    by_public = {n for h in public for n in declares[h]}
    internal = {h: sorted(declares[h] - by_public) for h in unit_headers if h not in public and declares[h] - by_public}
    if public_only:
        internal = {}
    chosen: list[str] = []
    dropped: list[dict[str, str]] = []
    for h in [*public, *internal]:
        same = next((c for c in chosen if PurePosixPath(c).name == PurePosixPath(h).name), None)
        if same is not None:
            dropped.append({"header": h, "why": f"same file name as {same}, which the harness includes"})
        else:
            chosen.append(h)
    kept = [{"header": h, "declares": d} for h, d in internal.items() if h in chosen]
    picked: dict[str, Any] = {
        "unit": cap_unit,
        "public": public,
        "internal": kept,
        **({"dropped": dropped} if dropped else {}),
    }
    if not chosen:
        return not_found(
            f"none of the {len(unit_headers)} headers link unit {cap_unit} includes is a public header "
            "or declares an entry point of the module",
            **picked,
        )
    first = next((n for n in names if n != "main"), None)
    main = next((h for h in chosen if first is not None and first in declares[h]), chosen[0])
    why = (
        f"--header not given: {len(public)} public header(s) of the build capture that link unit {cap_unit} "
        f"includes, and {len(kept)} internal header(s) declaring entry points the public ones "
        "do not declare"
    )
    if public_only:
        why = (
            f"--header not given: the {len(public)} public header(s) only of the build capture that link unit "
            f"{cap_unit} includes; the internal headers did not compile in the harness (`fallbacks`)"
        )
    return {
        "source": "capture",
        "why": why,
        **picked,
        "header": rooted(main),
        "extra_includes": [rooted(h) for h in chosen if h != main],
    }


class _HeadersBroken(ApiHarnessError):
    """An automatic header choice does not compile in the harness: `generate` tries the next one."""

    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = list(errors)


def header_attempts(
    dag: dict,
    module: str,
    unit: str | None,
    capture_path: Path,
    scope_files: list[str] | None,
    header: str | None,
    extra_includes: list[str] | None,
) -> list[HeaderAttempt]:
    """
    The header sets `generate` tries in turn, each (header, extra includes, the sidecar's
    `api_headers`, the tree headers it includes). A given `--header` (or `none`) is the only one.
    Without it, from the build capture (`capture_headers`):

    1. every chosen header;
    2. only when internal headers were chosen: the public ones alone;
    3. no capture header (`source: capture_failed`): the harness as without a capture, with the
       caller's `--extra-include` and `no_header_warning`.

    `generate` moves on while a set does not compile outside the cases (or none of its cases
    compiles) and records each abandoned set in `api_headers.fallbacks`. Without a capture choice
    (`not_found`) there is one attempt, without a header. `public` and `internal` list what that
    attempt's harness includes.
    """
    given = list(extra_includes or [])
    if header is not None:
        none = header.strip().lower() == "none"
        return [(header, given, {"source": "none" if none else "given", "why": f"--header {header}"}, [])]

    def take(chosen: dict[str, Any]) -> HeaderAttempt:
        hdr = chosen.pop("header")
        extra = [*chosen.pop("extra_includes"), *given]
        included = [*chosen.get("public", []), *(i["header"] for i in chosen.get("internal", []))]
        return hdr, extra, chosen, included

    chosen = capture_headers(dag, module, unit, capture_path, scope_files)
    if chosen["source"] != "capture":
        return [take(chosen)]
    out = [take(chosen)]
    if chosen["internal"]:
        pub = capture_headers(dag, module, unit, capture_path, scope_files, public_only=True)
        if pub["source"] == "capture":
            out.append(take(pub))
    failed: dict[str, Any] = {
        "source": "capture_failed",
        "why": (
            "--header not given: none of the build capture's headers compiles in the harness (`fallbacks`), "
            "so it includes none of them, as without a capture"
        ),
        "unit": chosen.get("unit"),
        "public": [],
        "internal": [],
    }
    out.append((None, given, failed, []))
    return out


def no_header_warning(capture_path: Path) -> str:
    """
    Why an `--api` harness without `--header` loses its cases: the harness declares only the first
    entry point, so every other case calls an undeclared function and the compile probe drops it.
    Names the build capture's public headers (`public_headers.files`) when it has them. Given only when
    the capture gives the module no header (`capture_headers`).
    """
    cap = load_json_optional(capture_path, None)
    pub = cap.get("public_headers") if isinstance(cap, dict) else None
    files = pub.get("files") if isinstance(pub, dict) else None
    names = sorted({Path(str(f)).name for f in files or [] if f})
    hint = f" (the build capture's public headers: {', '.join(names)})" if names else ""
    return (
        "--api without --header: the harness includes no header of the target and declares only its first "
        "entry point, so the compile probe drops every other case as `call to undeclared function`; pass "
        f"--header <public header>{hint}"
    )
