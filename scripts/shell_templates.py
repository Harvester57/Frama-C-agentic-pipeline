#!/usr/bin/env python3
"""
PEP 750 (Python 3.14+) typed template processors for POSIX/Bash scripts (`render_sh`)
and single-line GNU Make variable assignments (`make_var_assign`).

Each processor enforces grammar-specific quoting, context checks on literal segments,
and explicit opt-in markers (`RawSh`, `RawMake`) so untrusted values cannot break out
of shell words or Make variable assignments.
"""

from __future__ import annotations

import re
import shlex
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum, auto
from string.templatelib import Interpolation, Template
from typing import Any

__all__ = [
    "RawMake",
    "RawSh",
    "make_var_assign",
    "mk_quote",
    "render_sh",
]

_MAKE_IDENT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}\Z", re.ASCII)
_MAKE_ASSIGN_LINE_RE = re.compile(r"^[A-Z0-9_][A-Za-z0-9_.+-]*\s*(:=|=|\?=|\+=)( .*)?\Z", re.ASCII)
_MAKE_OP_RE = re.compile(r":=|\?=|\+=|=")
_HEREDOC_DELIM_STOP = frozenset(" \t\n;|&<>()#")
_SH_WORD_DELIMS = frozenset(" \t\n;|&()")


@dataclass(frozen=True, slots=True)
class RawSh:
    """Trusted, pre-formatted shell code fragment for `render_sh`."""

    code: str

    def __post_init__(self) -> None:
        if not isinstance(self.code, str):
            raise TypeError(f"RawSh expects str, got {type(self.code).__name__}")
        if "\0" in self.code or "\r" in self.code:
            raise ValueError("RawSh code must not contain NUL or CR characters")


@dataclass(frozen=True, slots=True)
class RawMake:
    """Trusted, pre-formatted single-line Make RHS expression for `make_var_assign`."""

    expr: str

    def __post_init__(self) -> None:
        if not isinstance(self.expr, str):
            raise TypeError(f"RawMake expects str, got {type(self.expr).__name__}")
        if any(c in self.expr for c in "\n\r\0"):
            raise ValueError("RawMake expr must not contain LF, CR, or NUL characters")


def mk_quote(value: str) -> str:
    """
    One shell word, written so that make passes it through unchanged: shlex.quote, then `$` as
    `$$` and `#` (a make comment) behind an odd number of backslashes. Line breaks and NUL cannot
    be written into a makefile at all.
    """
    if not isinstance(value, str):
        raise TypeError(f"mk_quote expects str, got {type(value).__name__}")
    if any(c in value for c in "\n\r\0"):
        raise ValueError(f"{value!r} contains a line break or NUL and cannot be written to a makefile")
    quoted = shlex.quote(value).replace("$", "$$")
    # make halves a run of backslashes before `#`; an odd count leaves a literal `#`.
    return re.sub(r"(\\*)#", lambda m: "\\" * (2 * len(m.group(1)) + 1) + "#", quoted)


def _check_str_sequence(value: Any, *, spec: str) -> Sequence[str]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise TypeError(f":{spec} expects a Sequence[str], got {type(value).__name__}")
    for item in value:
        if not isinstance(item, str):
            raise TypeError(f":{spec} elements must be str, got {type(item).__name__}")
    return value


def _validate_make_ident(value: str) -> str:
    if _MAKE_IDENT_RE.fullmatch(value) is None:
        raise ValueError(f"{value!r} is not a valid Make identifier")
    return value


class _ShState(Enum):
    NORMAL = auto()
    SINGLE = auto()
    DOUBLE = auto()
    COMMENT = auto()
    HEREDOC = auto()


class _ShScanner:
    """Tracks POSIX/Bash quoting, comments, escapes, and heredocs across template literals."""

    def __init__(self) -> None:
        self.state: _ShState = _ShState.NORMAL
        self.word_start: bool = True
        self.pending_escape: bool = False
        self.pending_heredocs: deque[tuple[str, bool]] = deque()
        self.pending_heredoc_delim: bool = False
        self.active_heredoc: tuple[str, bool] | None = None
        self.heredoc_line: list[str] = []

    def feed(self, segment: str) -> None:
        i = 0
        n = len(segment)
        while i < n:
            ch = segment[i]
            if self.state is _ShState.HEREDOC:
                if ch == "\n":
                    line = "".join(self.heredoc_line)
                    self.heredoc_line.clear()
                    assert self.active_heredoc is not None
                    delim, strip_tabs = self.active_heredoc
                    candidate = line.lstrip("\t") if strip_tabs else line
                    if candidate == delim:
                        if self.pending_heredocs:
                            self.active_heredoc = self.pending_heredocs.popleft()
                        else:
                            self.active_heredoc = None
                            self.state = _ShState.NORMAL
                            self.word_start = True
                else:
                    self.heredoc_line.append(ch)
                i += 1
                continue

            if self.state is _ShState.SINGLE:
                if ch == "'":
                    self.state = _ShState.NORMAL
                    self.word_start = False
                i += 1
                continue

            if self.state is _ShState.DOUBLE:
                if ch == "\\":
                    if i + 1 < n:
                        i += 2
                    else:
                        self.pending_escape = True
                        i += 1
                elif ch == '"':
                    self.state = _ShState.NORMAL
                    self.word_start = False
                    i += 1
                else:
                    i += 1
                continue

            if self.state is _ShState.COMMENT:
                if ch == "\n":
                    self.word_start = True
                    if self.pending_heredocs:
                        self.active_heredoc = self.pending_heredocs.popleft()
                        self.state = _ShState.HEREDOC
                    else:
                        self.state = _ShState.NORMAL
                i += 1
                continue

            # _ShState.NORMAL
            if ch == "\\":
                if i + 1 < n:
                    self.word_start = False
                    i += 2
                else:
                    self.pending_escape = True
                    i += 1
                continue

            if ch == "'":
                self.state = _ShState.SINGLE
                self.word_start = False
                i += 1
                continue

            if ch == '"':
                self.state = _ShState.DOUBLE
                self.word_start = False
                i += 1
                continue

            if ch == "#" and self.word_start:
                self.state = _ShState.COMMENT
                i += 1
                continue

            if ch == "<" and i + 1 < n and segment[i + 1] == "<":
                if i + 2 < n and segment[i + 2] == "<":
                    # Bash here-string `<<<`: not a heredoc.
                    self.word_start = True
                    i += 3
                    continue
                i = self._parse_heredoc_op(segment, i + 2)
                self.word_start = True
                continue

            if ch == "\n":
                self.word_start = True
                if self.pending_heredocs:
                    self.active_heredoc = self.pending_heredocs.popleft()
                    self.state = _ShState.HEREDOC
                i += 1
                continue

            self.word_start = ch in _SH_WORD_DELIMS
            i += 1

    def _parse_heredoc_op(self, segment: str, idx: int) -> int:
        n = len(segment)
        strip_tabs = False
        if idx < n and segment[idx] == "-":
            strip_tabs = True
            idx += 1
        while idx < n and segment[idx] in " \t":
            idx += 1

        delim_chars: list[str] = []
        while idx < n and segment[idx] not in _HEREDOC_DELIM_STOP:
            c = segment[idx]
            if c == "'":
                idx += 1
                while idx < n and segment[idx] != "'":
                    delim_chars.append(segment[idx])
                    idx += 1
                if idx < n and segment[idx] == "'":
                    idx += 1
            elif c == '"':
                idx += 1
                while idx < n and segment[idx] != '"':
                    if segment[idx] == "\\" and idx + 1 < n:
                        delim_chars.append(segment[idx + 1])
                        idx += 2
                    else:
                        delim_chars.append(segment[idx])
                        idx += 1
                if idx < n and segment[idx] == '"':
                    idx += 1
            elif c == "\\" and idx + 1 < n:
                delim_chars.append(segment[idx + 1])
                idx += 2
            else:
                delim_chars.append(c)
                idx += 1

        if delim_chars:
            self.pending_heredocs.append(("".join(delim_chars), strip_tabs))
        else:
            self.pending_heredoc_delim = True
        return idx

    def check_interpolation_allowed(self) -> None:
        if self.state is _ShState.SINGLE:
            raise ValueError("interpolation inside single quotes is forbidden in render_sh")
        if self.state is _ShState.DOUBLE:
            raise ValueError("interpolation inside double quotes is forbidden in render_sh")
        if self.state is _ShState.COMMENT:
            raise ValueError("interpolation inside a shell comment is forbidden in render_sh")
        if self.state is _ShState.HEREDOC or self.pending_heredocs or self.pending_heredoc_delim:
            raise ValueError("interpolation inside or following an unclosed heredoc is forbidden in render_sh")
        if self.pending_escape:
            raise ValueError("interpolation immediately after a trailing backslash is forbidden in render_sh")


class _MakeQuoteScanner:
    """Tracks unescaped single/double quotes and trailing backslash in a Make assignment line."""

    def __init__(self) -> None:
        self.quote: str | None = None
        self.pending_escape: bool = False

    def feed(self, segment: str) -> None:
        i = 0
        n = len(segment)
        while i < n:
            ch = segment[i]
            if self.quote == "'":
                if ch == "'":
                    self.quote = None
                i += 1
                continue
            if self.quote == '"':
                if ch == "\\":
                    if i + 1 < n:
                        i += 2
                    else:
                        self.pending_escape = True
                        i += 1
                elif ch == '"':
                    self.quote = None
                    i += 1
                else:
                    i += 1
                continue
            # Unquoted
            if ch == "\\":
                if i + 1 < n:
                    i += 2
                else:
                    self.pending_escape = True
                    i += 1
            elif ch in ("'", '"'):
                self.quote = ch
                i += 1
            else:
                i += 1

    def check_interpolation_allowed(self) -> None:
        if self.quote is not None:
            raise ValueError(f"interpolation inside {self.quote}...{self.quote} is forbidden in make_var_assign")
        if self.pending_escape:
            raise ValueError("interpolation immediately after a trailing backslash is forbidden in make_var_assign")


def _format_sh_interpolation(interp: Interpolation) -> str:
    if interp.conversion is not None:
        raise ValueError(f"conversions (!{interp.conversion}) are not allowed in render_sh")

    val = interp.value
    spec = interp.format_spec

    if isinstance(val, RawMake):
        raise TypeError("RawMake cannot be interpolated into render_sh")

    if isinstance(val, RawSh):
        if spec != "":
            raise ValueError(f"RawSh does not allow format spec {spec!r}")
        return val.code

    if spec == "":
        text = str(val)
        if "\0" in text:
            raise ValueError("interpolated shell value must not contain NUL")
        return shlex.quote(text)

    if spec == "argv":
        seq = _check_str_sequence(val, spec="argv")
        for item in seq:
            if "\0" in item:
                raise ValueError(":argv element must not contain NUL")
        return shlex.join(seq)

    if spec == "int":
        if isinstance(val, bool) or not isinstance(val, int):
            raise TypeError(f":int expects int (not bool), got {type(val).__name__}")
        return str(val)

    raise ValueError(f"unsupported format spec {spec!r} in render_sh")


def render_sh(tpl: Template) -> str:
    """
    Render a PEP 750 `Template` into a POSIX/Bash shell script fragment.

    Supported interpolation specs:
    - `` (default): `shlex.quote(str(val))` (rejects NUL)
    - `argv`: `Sequence[str]` -> `shlex.join(val)` (rejects bare `str`/`bytes` and NUL)
    - `int`: `int` (rejects `bool`) -> `str(val)`
    - `RawSh` (only with empty spec): inserted verbatim (rejects NUL and CR)
    """
    if not isinstance(tpl, Template):
        raise TypeError(f"render_sh expects a string.templatelib.Template, got {type(tpl).__name__}")

    scanner = _ShScanner()
    parts: list[str] = []
    strings = tpl.strings
    interps = tpl.interpolations

    for idx, interp in enumerate(interps):
        lit = strings[idx]
        if "\r" in lit or "\0" in lit:
            raise ValueError("shell template literal must not contain CR or NUL")
        scanner.feed(lit)
        scanner.check_interpolation_allowed()
        parts.append(lit)
        parts.append(_format_sh_interpolation(interp))

    tail = strings[-1]
    if "\r" in tail or "\0" in tail:
        raise ValueError("shell template literal must not contain CR or NUL")
    scanner.feed(tail)
    parts.append(tail)
    return "".join(parts)


def _format_make_interpolation(interp: Interpolation, *, on_rhs: bool) -> str:
    if interp.conversion is not None:
        raise ValueError(f"conversions (!{interp.conversion}) are not allowed in make_var_assign")

    val = interp.value
    spec = interp.format_spec

    if isinstance(val, RawSh):
        raise TypeError("RawSh cannot be interpolated into make_var_assign")

    if isinstance(val, RawMake):
        if not on_rhs:
            raise ValueError("RawMake is not allowed on the LHS of a Make assignment")
        if spec != "":
            raise ValueError(f"RawMake does not allow format spec {spec!r}")
        return val.expr

    if not on_rhs:
        if spec != "ident":
            raise ValueError(f"LHS interpolation must use :ident, got {spec!r}")
        if not isinstance(val, str):
            raise TypeError(f"LHS :ident expects a single str, got {type(val).__name__}")
        return _validate_make_ident(val)

    if spec == "word":
        return mk_quote(val)

    if spec == "words":
        seq = _check_str_sequence(val, spec="words")
        return " ".join(mk_quote(item) for item in seq)

    if spec == "shjoin":
        seq = _check_str_sequence(val, spec="shjoin")
        return mk_quote(shlex.join(seq))

    if spec == "ident":
        if isinstance(val, (bytes, bytearray)):
            raise TypeError(f":ident expects str or Sequence[str], got {type(val).__name__}")
        if isinstance(val, str):
            return _validate_make_ident(val)
        if isinstance(val, Sequence):
            out: list[str] = []
            for item in val:
                if not isinstance(item, str):
                    raise TypeError(f":ident sequence elements must be str, got {type(item).__name__}")
                out.append(_validate_make_ident(item))
            return " ".join(out)
        raise TypeError(f":ident expects str or Sequence[str], got {type(val).__name__}")

    raise ValueError(f"unsupported or missing format spec {spec!r} in make_var_assign")


def make_var_assign(tpl: Template) -> str:
    """
    Render a PEP 750 `Template` into a validated single-line GNU Make variable assignment.

    Supported interpolation specs:
    - `word`: single `mk_quote(val)`
    - `words`: space-joined `mk_quote` over `Sequence[str]`
    - `shjoin`: `mk_quote(shlex.join(val))` over `Sequence[str]`
    - `ident`: `str | Sequence[str]` validated against Make identifier allowlist (required on LHS)
    - `RawMake` (RHS only, empty spec): inserted verbatim (rejects LF/CR/NUL)
    """
    if not isinstance(tpl, Template):
        raise TypeError(f"make_var_assign expects a string.templatelib.Template, got {type(tpl).__name__}")

    scanner = _MakeQuoteScanner()
    parts: list[str] = []
    on_rhs = False
    strings = tpl.strings
    interps = tpl.interpolations

    for idx, interp in enumerate(interps):
        lit = strings[idx]
        if any(c in lit for c in "\n\r\0"):
            raise ValueError("Make assignment literal must not contain LF, CR, or NUL")
        if not on_rhs and _MAKE_OP_RE.search(lit) is not None:
            on_rhs = True
        scanner.feed(lit)
        scanner.check_interpolation_allowed()
        parts.append(lit)
        parts.append(_format_make_interpolation(interp, on_rhs=on_rhs))

    tail = strings[-1]
    if any(c in tail for c in "\n\r\0"):
        raise ValueError("Make assignment literal must not contain LF, CR, or NUL")
    scanner.feed(tail)
    parts.append(tail)

    rendered = "".join(parts)
    if any(c in rendered for c in "\n\r\0") or _MAKE_ASSIGN_LINE_RE.fullmatch(rendered) is None:
        raise ValueError(f"rendered line is not a valid Make variable assignment: {rendered!r}")
    return rendered
