"""Validation and single-pass shell serialization for compiler, linker, and Frama-C tokens."""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence

__all__ = [
    "serialize_shell_flags",
    "validate_c_ident",
    "validate_machdep",
    "validate_path_arg",
    "validate_wl_value",
]

_C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z", re.ASCII)
_MACHDEP_RE = re.compile(r"^[A-Za-z0-9_.-]+\Z", re.ASCII)


def _has_forbidden_ctrl(value: str) -> bool:
    return "\n" in value or "\r" in value or "\x00" in value


def validate_path_arg(path: str, *, allow_leading_dash: bool = False) -> str:
    """Validate a filesystem path argument passed to a compiler or analysis tool.

    Rejects empty strings, CR/LF/NUL characters, leading ``@`` (GCC/Clang
    response-file injection), and by default leading ``-`` (option injection).
    """
    if not isinstance(path, str):
        raise TypeError(f"path must be a str, got {type(path).__name__}")
    if not path:
        raise ValueError("path argument must not be empty")
    if _has_forbidden_ctrl(path):
        raise ValueError(f"path argument contains forbidden control character: {path!r}")
    if path.startswith("@"):
        raise ValueError(f"path argument must not start with '@' (response-file injection): {path!r}")
    if not allow_leading_dash and path.startswith("-"):
        raise ValueError(f"path argument must not start with '-' (option injection): {path!r}")
    return path


def validate_wl_value(value: str) -> str:
    """Validate a single value embedded inside a ``-Wl,...`` linker flag.

    Rejects empty strings, commas (which split ``-Wl,`` into additional linker
    options), any whitespace, and NUL bytes.
    """
    if not isinstance(value, str):
        raise TypeError(f"-Wl value must be a str, got {type(value).__name__}")
    if not value:
        raise ValueError("-Wl value must not be empty")
    if "\x00" in value:
        raise ValueError(f"-Wl value contains NUL byte: {value!r}")
    if "," in value:
        raise ValueError(f"-Wl value must not contain ',' (option splitting): {value!r}")
    if any(ch.isspace() for ch in value):
        raise ValueError(f"-Wl value must not contain whitespace: {value!r}")
    return value


def validate_c_ident(name: str) -> str:
    """Validate a strict ASCII C identifier (``^[A-Za-z_][A-Za-z0-9_]*\\Z``)."""
    if not isinstance(name, str):
        raise TypeError(f"C identifier must be a str, got {type(name).__name__}")
    if _C_IDENT_RE.fullmatch(name) is None:
        raise ValueError(f"invalid C identifier: {name!r}")
    return name


def validate_machdep(name: str) -> str:
    """Validate a Frama-C ``-machdep`` name (strict ASCII, no leading ``-``)."""
    if not isinstance(name, str):
        raise TypeError(f"machdep name must be a str, got {type(name).__name__}")
    if not name:
        raise ValueError("machdep name must not be empty")
    if name.startswith("-"):
        raise ValueError(f"machdep name must not start with '-': {name!r}")
    if _MACHDEP_RE.fullmatch(name) is None:
        raise ValueError(f"invalid Frama-C machdep name: {name!r}")
    return name


def serialize_shell_flags(tokens: Sequence[str]) -> str:
    """Validate flag tokens against CR/LF/NUL and serialize once with ``shlex.join``.

    Rejects bare ``str``, ``bytes``, or ``bytearray`` passed as ``tokens`` to
    prevent accidental character-by-character splitting.
    """
    if isinstance(tokens, (str, bytes, bytearray)):
        raise TypeError(f"tokens must be a sequence of str, not {type(tokens).__name__}")
    if not isinstance(tokens, Sequence):
        raise TypeError(f"tokens must be a Sequence[str], got {type(tokens).__name__}")

    validated: list[str] = []
    for idx, token in enumerate(tokens):
        if not isinstance(token, str):
            raise TypeError(f"flag token at index {idx} must be a str, got {type(token).__name__}")
        if _has_forbidden_ctrl(token):
            raise ValueError(f"flag token at index {idx} contains forbidden control character: {token!r}")
        validated.append(token)
    return shlex.join(validated)
