#!/usr/bin/env python3
"""
Build capture (Phase 0, docs/plans/archive/phase0-implementation-plan.md step I2): run the target's own build under
`bear intercept` in a scratch copy and record what it compiles, links, archives and exports. Stdlib only.

    build_capture.py run [--recipe-file run-metadata.json] [--command CMD] [--workdir DIR]
                         [--env KEY=VALUE]... [--package PKG]... [--test-command CMD]
                         [--target /target] [--scratch /framac-scratch]
                         [--out workspace/reports/build_capture.json] [--state state] [--timeout 1800]
    build_capture.py propose [--target /target]

`run` runs in the build image (framac-build, or framac-build:<repo key> when the recipe names packages),
started by the wrapper with -BuildImage -Scratch (sh: --build-image --scratch), so the scratch tree is on
the run's named Docker volume at /framac-scratch:

  1. copy the read-only target to <scratch>/tree (without .git and pipeline output) and run the recipe's
     command there, under `bear intercept`, through sandbox_exec.py (rlimits, env allowlist, timeout);
  2. read compile, link and archive steps from the intercepted executions, drop build-system probes
     (CMake try-compiles and compiler identification, autoconf conftest, meson-private, and compiles
     outside the tree in a temp dir such as config.guess's `$TMPDIR/cgXXXXXX/dummy.c`), and any compile
     or link whose sources and outputs are all gone after the build (a hand-written configure's probe,
     nginx's `objs/autotest`: build.vanished_probes);
  3. link units: every executable, shared and static library; its files are the sources of its own
     objects, `links` the project libraries it links (`.a` members followed through `ar`, `-l` resolved
     against the produced artifacts). Objects linked into nothing form one `unlinked:<dir>` unit per dir.
     Test units are marked (rule in TEST_RULE below);
  4. per-file preprocessing flags (-I -D -U -include -imacros -iquote -isystem -idirafter -std), project
     paths relative to the target root; include paths outside the tree are kept apart (`system_flags`);
  5. entry points: `main` (executables); `nm -D` exports, which already reflect version scripts and
     visibility (shared libraries); global functions declared in the public headers (static libraries).
     Public headers come from `make install DESTDIR=` (or `cmake --install`) when that works, else the
     headers outside the source directories, else the project headers the library's consumers include
     (also when the first two declare none of the library's functions: PUBLIC_FALLBACK_RULE);
  6. a snapshot for the analysis image under <run>/workspace/snapshot/root/ (absolute paths kept), with a
     digest, read by scripts/target_env.py:
     the headers the compiler's dependency lists (`cc -M` per TU) name outside the project and outside libc
     and the toolchain (told apart with `dpkg -S`: libc6-dev, linux-libc-dev, gcc's own headers), the
     libraries the link steps name (`-l` through `cc -print-file-name`, absolute inputs) and their shared
     dependencies (DT_NEEDED read with readelf and resolved through `ldconfig -p`, recursively: what ldd
     reports, without running the dynamic loader on target binaries). The headers the build generated in
     the tree (`config.h`: named in a dependency list, absent from the target) are copied to
     <run>/workspace/snapshot/generated/<tree-relative path>, with the include directories that find them.
     The C sources the build generated and compiled (nginx's `objs/ngx_modules.c`: a compile's source,
     absent from the target) go there too (manifest `generated_sources`, in the digest), and are installed
     in the run's overlay, <run>/workspace/baseline/ and work/, at their tree path
     (target_env.install_generated_sources): the analyses after Phase 0 compile them from workspace/work
     like the target's own files, once the scratch tree is gone. A generated source the build deleted
     (a yacc or lex intermediate) cannot be kept: `snapshot.generated.sources_deleted` and a warning.
     The libc headers in the dependency lists that Frama-C's libc lacks (`linux-libc-dev`'s, glibc's
     `elf.h`) are copied to <run>/workspace/snapshot/libc/<absolute path>, so Frama-C parses read the
     build image's versions (FRAMAC_LIBC_GAP_PACKAGES, FRAMAC_LIBC_GAP_FILES).

The report is workspace/reports/build_capture.json (schemas/build_capture.schema.json). A build that fails
(or compiles no C file, or has no recipe) stops Phase 0: status `needs_build_recipe` with the first error,
the missing headers and candidate -dev packages (CANDIDATE_RULE), the checkpoint records the status, and
the exit code is 3. After the recipe is fixed (`run_metadata.py set-build ...`), running the capture again
clears the status and Phase 0 resumes.

Architecture guard (ARCH_RULE): x86_64 Linux is the only supported platform. The capture stops Phase 0
with status `unsupported_architecture` and exit code 5, and the checkpoint records it, in two cases:

  - before the build, when the build container itself is not x86_64 (an arm64 host);
  - after the build and before any analysis of it, when an object, executable or shared library the build
    produced is not ELF64, little-endian, x86-64: `-m32`, `-mx32`, a cross compiler, `--target=`. The
    file header decides; the command line decides only for a file that cannot be read (removed by the
    build, LLVM bitcode of an LTO build).

`diagnostics.instructions` says what to do in each case and `architecture.unsupported` lists the files.
A capture whose outputs are all x86_64 clears the status.

`propose` prints a recipe guessed from the build files, for the agent to confirm with the user.
"""

import argparse
import hashlib
import itertools
import json
import os
import platform
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import line_endings  # noqa: E402
import target_env  # noqa: E402
from framac_common import atomic_write_json, is_pipeline_output_dir, load_json_optional, utc_now  # noqa: E402
from patterns import parse_make_deps  # noqa: E402

SCHEMA_VERSION = 1
STATUS_OK = "ok"
STATUS_NEEDS_RECIPE = "needs_build_recipe"
STATUS_UNSUPPORTED_ARCH = "unsupported_architecture"
BLOCKING_STATUSES = (STATUS_NEEDS_RECIPE, STATUS_UNSUPPORTED_ARCH)
EXIT_NEEDS_RECIPE = 3
EXIT_UNSUPPORTED_ARCH = 5  # 4 is phase0_model.py's no_unit_parsed
DEFAULT_TIMEOUT_S = 1800
INSTALL_TIMEOUT_S = 300
TOOL_TIMEOUT_S = 120
LOG_TAIL_CHARS = 4000

TEST_RULE = (
    "a unit is `test` when its artifact name, split on _ - . into words, has a word test/tests/unittest/"
    "unittests/testsuite; or a directory of its path is test/tests/testing/check/checks/unittest(s); or all "
    "its own sources are test sources (in such a directory, or named with such a word); or its name ends in "
    "`test`/`tests` and one of its own sources is a test source; or it is an executable whose `main` is "
    "defined in a test source and whose other own sources are all sources of other non-test units of the "
    "build (a library, an executable or an unlinked unit) that are not themselves such test drivers (a "
    "test driver compiling the product sources again, mpack's `runner`): its product code is analysed in "
    "those units. The test command is not run here (step I6)."
)
PUBLIC_FALLBACK_RULE = (
    "the public headers chosen for a static library (installed, or outside the source directories) that "
    "declare none of its global functions are not its headers (a stray example or test header): its entry "
    "points then come from the project headers its consumers include, or every project header when no unit "
    "links it, as when no public header is found"
)
CANDIDATE_RULE = (
    "best effort, no apt-file: a table of common headers, pkg-config modules, CMake packages and commands; "
    "otherwise lib<name>-dev from the header's first path component, the pkg-config module, the CMake "
    "package or the missing -l library. Candidates are proposals to confirm with the user."
)

SUPPORTED_ARCH = "x86_64"
ARCH_RULE = (
    "x86_64 Linux is the only supported platform: the build container runs on x86_64, and every object, "
    "executable and shared library the build produces is ELF64, little-endian, x86-64 (LP64). Frama-C's "
    "machdep (gcc_x86_64), the harness layouts and the E-ACSL and sanitizer builds assume it. A file's header "
    "decides; its command line (-m32, -mx32, -m16, --target=, a cross compiler's name) decides only when the "
    "file cannot be read (removed by the build, LLVM bitcode of an LTO build)."
)
ARCH_LIST_CAP = 50
HOST_INSTRUCTIONS = (
    "Run the pipeline on an x86_64 Linux container host. Nothing in the recipe changes this.",
    "On an arm64 machine (Apple Silicon, Graviton) the two images can be built and run as linux/amd64 under "
    "emulation (DOCKER_DEFAULT_PLATFORM=linux/amd64). This is not tested and not supported: it is slow, and "
    "the sanitizer and LibFuzzer builds of Phase 1 may misbehave under emulation.",
)
TARGET_INSTRUCTIONS = (
    "-m32, -mx32 or -m16 in the flags: remove it from the recipe (CFLAGS, a configure or CMake option), "
    "record the recipe with `run_metadata.py set-build`, and run the capture again. The run then covers the "
    "x86_64 build only: behaviour that exists only with 32-bit long, size_t and pointers is not analysed.",
    "A cross compiler (CC=<triple>-gcc, ./configure --host=, CMAKE_TOOLCHAIN_FILE, clang --target=): record "
    "a native recipe without it, so the build image's own compiler builds the target for x86_64.",
    "Only some outputs are foreign (a 32-bit test, a BPF or WebAssembly object, firmware next to host "
    "tools): name the native make targets in the recipe so that the others are not built.",
    "A target that builds for another architecture only (firmware, a Windows or macOS build) is out of "
    "scope for now: there is no recipe that makes it pass.",
)

_COMPILER_NAME = r"(?:cc|gcc|clang(?:-fast)?|c89|c99|tcc|icx)"
_COMPILER_SUFFIX = r"(?:-\d+(?:\.\d+)*)?(?:-posix)?"
_COMPILER_RE = re.compile(rf"^(?:[\w.+-]+-)?{_COMPILER_NAME}{_COMPILER_SUFFIX}$")
# A compiler named after its target: <arch>-<os...>-gcc. One-word prefixes (afl-gcc, musl-gcc) are wrappers.
_TRIPLE_COMPILER_RE = re.compile(rf"^(?P<triple>[\w.+]+(?:-[\w.+]+)+)-{_COMPILER_NAME}{_COMPILER_SUFFIX}$")
_COMPILER_LIKE_RE = re.compile(r"(?i)\b(?:gcc|clang|tcc|icx|ccache|distcc)\b")
_ARCH_WORD_RE = re.compile(
    r"^(?:x86_64|amd64|x86|i[3-6]86|arm\w*|thumb\w*|aarch64\w*|riscv\w*|mips\w*|powerpc\w*|ppc\w*|s390x?|"
    r"sparc\w*|avr\w*|msp430|m68k|sh[0-9]\w*|xtensa\w*|loongarch\w*|alpha\w*|hppa\w*|ia64|microblaze\w*|nios2|"
    r"or1k|wasm\w*|bpf\w*)$"
)
# An x86_64 triple that is still not x86_64 Linux LP64: another object format, or the x32 ABI.
_FOREIGN_X86_64_WORDS = ("mingw", "w64", "windows", "msvc", "cygwin", "darwin", "apple", "macos", "gnux32")
_ELF_MACHINES = {
    2: "sparc",
    3: "i386",
    4: "m68k",
    8: "mips",
    15: "parisc",
    20: "ppc",
    21: "ppc64",
    22: "s390",
    40: "arm",
    42: "sh",
    43: "sparcv9",
    50: "ia64",
    62: "x86-64",
    83: "avr",
    94: "xtensa",
    105: "msp430",
    183: "aarch64",
    243: "riscv",
    247: "bpf",
    258: "loongarch",
}
_COFF_MACHINES = {b"\x64\x86": "x86-64", b"\x4c\x01": "i386", b"\x64\xaa": "arm64", b"\xc4\x01": "arm"}
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
OBJECT_HEAD_BYTES = 20  # up to e_machine of an ELF header
_AR_RE = re.compile(r"^(?:[\w.+-]+-)?(?:gcc-|llvm-)?ar(?:-\d+(?:\.\d+)*)?$")
_FILE_CMD_NAMES = frozenset({"cp", "mv", "install", "ginstall", "rm", "unlink", "mkdir", "cmake"})
# Options whose value is the next argument.
_ARG_OPTS = {
    "-o",
    "-I",
    "-D",
    "-U",
    "-include",
    "-imacros",
    "-iquote",
    "-isystem",
    "-idirafter",
    "-iprefix",
    "-iwithprefix",
    "-iwithprefixbefore",
    "-MF",
    "-MT",
    "-MQ",
    "-x",
    "-L",
    "-l",
    "-Xlinker",
    "-Xpreprocessor",
    "-Xassembler",
    "-T",
    "-arch",
    "-target",
    "-isysroot",
    "--sysroot",
    "-aux-info",
    "-dumpbase",
    "-dumpbase-ext",
    "-dumpdir",
    "-z",
    "-u",
    "-e",
}
_PATH_OPTS = ("-I", "-iquote", "-isystem", "-idirafter", "-include", "-imacros")
_PP_VALUE_OPTS = ("-include", "-imacros", "-iquote", "-isystem", "-idirafter", "-I", "-D", "-U")
_SOURCE_SUFFIXES = (".c",)
_OBJECT_SUFFIXES = (".o", ".lo", ".obj")
# A shared library by name: `.so`, then any version suffix, numeric or not (`libpng18.so.18.0.git`).
_SHARED_RE = re.compile(r"\.so(?:\.[0-9A-Za-z_+-]+)*$")
_DEP_FLAGS_NOARG = {"-MD", "-MMD", "-MP", "-M", "-MM", "-MG"}
_DEP_FLAGS_ARG = {"-MF", "-MT", "-MQ"}
_LINK_ONLY_NOARG = {"-shared", "-static", "-rdynamic", "-pie", "-no-pie", "-static-pie", "-s", "-nostartfiles"}

# `check` is not a test word in a file or unit name: `check_http`, `health-check`, `libspell-check.so` and
# `bounds_check.c` are product code, and a unit marked as a test is left out of the analysis. A `check/`
# directory (TEST_DIRS) still marks a test.
TEST_WORDS = frozenset({"test", "tests", "unittest", "unittests", "testsuite"})
TEST_DIRS = frozenset({"test", "tests", "testing", "check", "checks", "unittest", "unittests"})

LIBC_PACKAGES = frozenset({"libc6", "libc6-dev", "linux-libc-dev", "libc-dev-bin", "libc6-dbg", "libc-bin"})
TOOLCHAIN_PREFIXES = (
    "gcc",
    "cpp",
    "g++",
    "libgcc",
    "libstdc++",
    "libasan",
    "libubsan",
    "libtsan",
    "liblsan",
    "libhwasan",
    "libatomic",
    "libgomp",
    "libitm",
    "libquadmath",
    "libcc1",
    "libobjc",
    "clang",
    "libclang",
    "llvm",
)

# Header (or header directory) -> Debian package, for the stop-and-ask diagnostic.
HEADER_PACKAGES = {
    "openssl": "libssl-dev",
    "zlib.h": "zlib1g-dev",
    "gcrypt.h": "libgcrypt20-dev",
    "gpg-error.h": "libgpg-error-dev",
    "curl": "libcurl4-openssl-dev",
    "mysql.h": "libmariadb-dev",
    "mysql": "libmariadb-dev",
    "mariadb": "libmariadb-dev",
    "check.h": "check",
    "json-c": "libjson-c-dev",
    "libxml": "libxml2-dev",
    "libxml2": "libxml2-dev",
    "sqlite3.h": "libsqlite3-dev",
    "pcap.h": "libpcap-dev",
    "pcap": "libpcap-dev",
    "event2": "libevent-dev",
    "event.h": "libevent-dev",
    "bsd": "libbsd-dev",
    "net-snmp": "libsnmp-dev",
    "yaml.h": "libyaml-dev",
    "uuid": "uuid-dev",
    "ffi.h": "libffi-dev",
    "ncurses.h": "libncurses-dev",
    "curses.h": "libncurses-dev",
    "readline": "libreadline-dev",
    "png.h": "libpng-dev",
    "jpeglib.h": "libjpeg-dev",
    "gmp.h": "libgmp-dev",
    "mbedtls": "libmbedtls-dev",
    "psa": "libmbedtls-dev",
    "sodium.h": "libsodium-dev",
    "systemd": "libsystemd-dev",
    "libmnl": "libmnl-dev",
    "netlink": "libnl-3-dev",
    "lzma.h": "liblzma-dev",
    "bzlib.h": "libbz2-dev",
    "zstd.h": "libzstd-dev",
    "lz4.h": "liblz4-dev",
    "expat.h": "libexpat1-dev",
    "pcre.h": "libpcre3-dev",
    "pcre2.h": "libpcre2-dev",
    "cmocka.h": "libcmocka-dev",
    "CUnit": "libcunit1-dev",
    "glib.h": "libglib2.0-dev",
    "dbus": "libdbus-1-dev",
    "libusb-1.0": "libusb-1.0-0-dev",
    "sys/capability.h": "libcap-dev",
    "seccomp.h": "libseccomp-dev",
    "selinux": "libselinux1-dev",
    "attr": "libattr1-dev",
    "acl": "libacl1-dev",
    "krb5.h": "libkrb5-dev",
    "ldap.h": "libldap-dev",
    "security": "libpam0g-dev",
    "magic.h": "libmagic-dev",
    "archive.h": "libarchive-dev",
    "gnutls": "libgnutls28-dev",
    "nettle": "nettle-dev",
    "gpgme.h": "libgpgme-dev",
    "idn2.h": "libidn2-dev",
    "maxminddb.h": "libmaxminddb-dev",
    "microhttpd.h": "libmicrohttpd-dev",
    "jansson.h": "libjansson-dev",
    "cjson": "libcjson-dev",
    "mosquitto.h": "libmosquitto-dev",
    "protobuf-c": "libprotobuf-c-dev",
    "hiredis": "libhiredis-dev",
    "sasl": "libsasl2-dev",
    "wolfssl": "libwolfssl-dev",
    "editline": "libedit-dev",
    "numa.h": "libnuma-dev",
    "rpc": "libtirpc-dev",
    "tirpc": "libtirpc-dev",
    "crypt.h": "libcrypt-dev",
    "linux": "linux-libc-dev",
    "asm": "linux-libc-dev",
}
PKGCONFIG_PACKAGES = {
    "check": "check",
    "openssl": "libssl-dev",
    "libssl": "libssl-dev",
    "libcrypto": "libssl-dev",
    "zlib": "zlib1g-dev",
    "libcurl": "libcurl4-openssl-dev",
    "libxml-2.0": "libxml2-dev",
    "sqlite3": "libsqlite3-dev",
    "libgcrypt": "libgcrypt20-dev",
    "glib-2.0": "libglib2.0-dev",
    "json-c": "libjson-c-dev",
    "libsystemd": "libsystemd-dev",
    "libmariadb": "libmariadb-dev",
    "mariadb": "libmariadb-dev",
    "libpcap": "libpcap-dev",
    "libevent": "libevent-dev",
    "libbsd": "libbsd-dev",
    "cmocka": "libcmocka-dev",
    "libsodium": "libsodium-dev",
    "libmnl": "libmnl-dev",
    "uuid": "uuid-dev",
    "yaml-0.1": "libyaml-dev",
}
CMAKE_PACKAGES = {
    "openssl": "libssl-dev",
    "zlib": "zlib1g-dev",
    "curl": "libcurl4-openssl-dev",
    "libxml2": "libxml2-dev",
    "sqlite3": "libsqlite3-dev",
    "threads": "libc6-dev",
    "pkgconfig": "pkg-config",
    "check": "check",
    "gcrypt": "libgcrypt20-dev",
    "libgcrypt": "libgcrypt20-dev",
    "mysql": "libmariadb-dev",
    "mariadb": "libmariadb-dev",
    "cmocka": "libcmocka-dev",
    "gtest": "libgtest-dev",
    "pcap": "libpcap-dev",
    "bzip2": "libbz2-dev",
    "liblzma": "liblzma-dev",
    "expat": "libexpat1-dev",
    "png": "libpng-dev",
    "jpeg": "libjpeg-dev",
    "doxygen": "doxygen",
    "python3": "python3",
    "pythoninterp": "python3",
    "perl": "perl",
    "bison": "bison",
    "flex": "flex",
}
LIB_PACKAGES = {
    "ssl": "libssl-dev",
    "crypto": "libssl-dev",
    "z": "zlib1g-dev",
    "curl": "libcurl4-openssl-dev",
    "gcrypt": "libgcrypt20-dev",
    "mariadb": "libmariadb-dev",
    "mysqlclient": "libmariadb-dev-compat",
    "check": "check",
    "subunit": "libsubunit-dev",
    "xml2": "libxml2-dev",
    "sqlite3": "libsqlite3-dev",
    "pcap": "libpcap-dev",
    "event": "libevent-dev",
    "bsd": "libbsd-dev",
    "ncurses": "libncurses-dev",
    "readline": "libreadline-dev",
    "uuid": "uuid-dev",
    "cap": "libcap-dev",
}
COMMAND_PACKAGES = {
    "autoreconf": "autoconf",
    "autoconf": "autoconf",
    "aclocal": "automake",
    "automake": "automake",
    "libtoolize": "libtool",
    "pkg-config": "pkg-config",
    "yacc": "bison",
    "bison": "bison",
    "lex": "flex",
    "flex": "flex",
    "python": "python3",
    "perl": "perl",
    "gperf": "gperf",
    "xxd": "xxd",
    "doxygen": "doxygen",
    "scons": "scons",
    "gettext": "gettext",
    "msgfmt": "gettext",
    "makeinfo": "texinfo",
}

_FIRST_ERROR_RES = [
    re.compile(p)
    for p in (
        r"fatal error:",
        r"\berror:",
        r"undefined reference to",
        r"cannot find -l",
        r"CMake Error",
        r"Could NOT find",
        r"No package '[^']+' found",
        r"Package '[^']+'.*not found",
        r"No rule to make target",
        r"command not found",
        r": not found$",
        r"No such file or directory",
        r"^ERROR:",
        r"\*\*\* .*Error \d+",
    )
]
_MISSING_HEADER_RE = re.compile(r"fatal error: ([^\s:]+): No such file or directory")
_PKGCONFIG_RE = re.compile(r"(?:No package '([^']+)' found|Package '([^']+)',? (?:required by '[^']*', )?not found)")
_CMAKE_MISSING_RE = re.compile(r"Could NOT find (\w+)")
_CMAKE_CONFIG_RE = re.compile(r'By not providing "Find(\w+)\.cmake"')
_LIB_MISSING_RE = re.compile(r"cannot find -l([\w.+-]+)")
_COMMAND_MISSING_RE = re.compile(
    r"(?:(?:sh|bash|/bin/sh)(?:: line \d+|: \d+)?: ([\w.+-]+): (?:command )?not found|([\w.+-]+): command not found)"
)


class CaptureError(RuntimeError):
    pass


# ---------------------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------------------


def run_tool(cmd: list[str], cwd: Path | str | None = None, timeout: int = TOOL_TIMEOUT_S) -> tuple[int, str, str]:
    """A trusted tool (compiler driver in -M/-E/-c mode, nm, readelf, dpkg): rc, stdout, stderr. Never raises."""
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout} s: {shlex.join(cmd)[:300]}"
    except OSError as exc:
        return 127, "", f"cannot run {cmd[0]}: {exc}"
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def tree_rel(path: str, tree: str) -> str | None:
    """`path` (absolute, normalised) relative to the tree, '.' for the root, None when outside."""
    p = posixpath.normpath(path)
    t = posixpath.normpath(tree)
    if p == t:
        return "."
    if p.startswith(t.rstrip("/") + "/"):
        return p[len(t.rstrip("/")) + 1 :]
    return None


def absolute(path: str, cwd: str) -> str:
    return posixpath.normpath(path if posixpath.isabs(path) or os.path.isabs(path) else posixpath.join(cwd, path))


def norm_in_tree(path: str, cwd: str, tree: str) -> str:
    """Tree-relative path when inside the tree, else the normalised absolute path."""
    a = absolute(path, cwd)
    r = tree_rel(a, tree)
    return r if r is not None else a


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def job_count() -> int:
    raw = (os.environ.get("FRAMAC_JOB_CPUS") or "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    try:
        return max(1, len(os.sched_getaffinity(0)))  # type: ignore[attr-defined]
    except AttributeError, OSError:
        return max(1, os.cpu_count() or 1)


def expand_response_files(args: list[str], cwd: str) -> list[str]:
    """Inline `@file` arguments (CMake and Meson use response files for long command lines)."""
    out: list[str] = []
    for a in args:
        if a.startswith("@") and len(a) > 1:
            p = Path(absolute(a[1:], cwd))
            try:
                out += shlex.split(p.read_text(encoding="utf-8", errors="replace"))
                continue
            except OSError, ValueError:
                pass
        out.append(a)
    return out


# ---------------------------------------------------------------------------------------------------
# 1. Intercepted executions
# ---------------------------------------------------------------------------------------------------


def read_executions(events: Path) -> list[dict]:
    """The `started` executions of a `bear intercept` event file (JSON lines), deduplicated."""
    execs: list[dict] = []
    seen: set = set()
    if not events.is_file():
        return execs
    for line in events.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        ex = (ev.get("started") or {}).get("execution") if isinstance(ev, dict) else None
        if not ex:
            continue
        key = (ex.get("working_dir"), tuple(ex.get("arguments") or []))
        if key in seen:
            continue
        seen.add(key)
        execs.append(
            {"exe": ex.get("executable") or "", "args": list(ex.get("arguments") or []), "cwd": ex.get("working_dir")}
        )
    return execs


def is_probe_path(path: str) -> bool:
    """A build-system probe: CMake try-compile / compiler identification, autoconf conftest, meson-private."""
    parts = [p for p in path.replace("\\", "/").split("/") if p]
    for i, part in enumerate(parts):
        # A target's own objects live in CMakeFiles/<target>.dir/...; anything else under CMakeFiles is CMake's.
        if part == "CMakeFiles" and (i + 2 >= len(parts) or not parts[i + 1].endswith(".dir")):
            return True
        if part == "meson-private":
            return True
    return bool(parts) and parts[-1].startswith("conftest")


def is_temp_probe(path: str) -> bool:
    """A compile outside the tree in a temp dir (GNU config.guess's `$TMPDIR/cgXXXXXX/dummy.c` libc probe).

    `path` comes from norm_in_tree: in-tree paths are relative, so only an absolute one can match; an
    out-of-tree source elsewhere (a sibling checkout, a shared dir) is kept.
    """
    if not posixpath.isabs(path):
        return False
    p = posixpath.normpath(path)
    temps = {"/tmp", "/var/tmp", posixpath.normpath(os.environ.get("TMPDIR") or "/tmp")}
    return any(p.startswith(t.rstrip("/") + "/") for t in temps if posixpath.isabs(t) and t != "/")


def parse_driver(args: list[str]) -> dict:
    """Split a compiler driver command line into its parts."""
    res: dict[str, Any] = {
        "mode": "link",
        "output": None,
        "sources": [],
        "inputs": [],
        "libs": [],
        "libdirs": [],
        "pp": [],
        "shared": False,
    }
    i = 1
    preprocess_only = False
    while i < len(args):
        a = args[i]
        val = None
        if a in _ARG_OPTS and i + 1 < len(args):
            val = args[i + 1]
            i += 1
        if a == "-c":
            res["mode"] = "compile"
        elif a in ("-E", "-S", "-fsyntax-only", "-cc1", "-cc1as") or a.startswith("-print-") or a.startswith("-dump"):
            preprocess_only = True
        elif a in ("-M", "-MM"):
            preprocess_only = True
        elif a in ("--version", "-v", "-###", "--help"):
            preprocess_only = True
        elif a == "-shared":
            res["shared"] = True
        elif a == "-o":
            res["output"] = val
        elif a.startswith("-o") and len(a) > 2:
            res["output"] = a[2:]
        elif a == "-L" or (a.startswith("-L") and len(a) > 2):
            res["libdirs"].append(val if val is not None else a[2:])
        elif a == "-l" or (a.startswith("-l") and len(a) > 2):
            res["libs"].append(val if val is not None else a[2:])
        elif a.startswith("-std="):
            res["pp"].append([a])
        elif a in _PP_VALUE_OPTS and val is not None:
            res["pp"].append([a, val])
        elif a.startswith(_PP_VALUE_OPTS) and val is None:
            opt = next(o for o in _PP_VALUE_OPTS if a.startswith(o))
            if len(a) > len(opt):
                res["pp"].append([opt, a[len(opt) :]])
        elif val is None and not a.startswith("-"):
            if a.endswith(_SOURCE_SUFFIXES):
                res["sources"].append(a)
            elif a.endswith(_OBJECT_SUFFIXES) or a.endswith(".a") or _SHARED_RE.search(a):
                res["inputs"].append(a)
        i += 1
    if preprocess_only:
        res["mode"] = "other"
    return res


def parse_ar(args: list[str]) -> tuple[str, list[str]] | None:
    """(archive, members) of an `ar` call that adds members (r or q), else None."""
    i = 1
    while i < len(args) and args[i].startswith("--"):
        i += 2 if args[i] in ("--plugin", "--target", "--output") else 1
    if i + 1 >= len(args):
        return None
    ops = args[i].lstrip("-")
    if not any(c in ops for c in "rq"):
        return None
    rest = args[i + 1 :]
    # Positional modifiers (a, b, i) and count (N) take an extra operand before the archive.
    skip = sum(1 for c in ops if c in "abiN")
    rest = rest[skip:]
    if not rest:
        return None
    return rest[0], [m for m in rest[1:] if not m.startswith("-")]


def split_flags(pp: list[list[str]], cwd: str, tree: str) -> tuple[list[str], list[str]]:
    """
    Preprocessing flags of one compile: (project flags, system flags). Project path options are made
    relative to the target root; include paths outside the tree go to the system flags (absolute); a
    bare `-include name` that is not a file next to the working directory is kept as written.
    """
    flags: list[str] = []
    system: list[str] = []
    for item in pp:
        if len(item) == 1:
            flags.append(item[0])
            continue
        opt, val = item
        if opt not in _PATH_OPTS:
            flags.append(opt + val)
            continue
        a = absolute(val, cwd)
        r = tree_rel(a, tree)
        if r is not None:
            if opt in ("-include", "-imacros") and not posixpath.isabs(val) and not os.path.exists(a):
                flags += [opt, val]  # found through the include path at compile time
            else:
                flags += [opt, r]
        elif opt in ("-include", "-imacros") and not posixpath.isabs(val) and not os.path.exists(a):
            flags += [opt, val]
        else:
            system += [opt, a]
    return flags, system


def _without_link_and_output(args: list[str], keep_source: str) -> list[str]:
    """The driver arguments minus outputs, dependency-file options, link-only options and other inputs."""
    out = [args[0]]
    i = 1
    while i < len(args):
        a = args[i]
        if a in ("-o", "-L", "-l", "-Xlinker", "-T", "-z", "-u", "-e") or a in _DEP_FLAGS_ARG:
            i += 2
            continue
        if (
            a == "-c"
            or a in _DEP_FLAGS_NOARG
            or a in _LINK_ONLY_NOARG
            or a.startswith(("-Wl,", "-L", "-o"))
            or (a.startswith("-l") and len(a) > 2)
            or a.startswith(("-MF", "-MT", "-MQ"))
        ):
            i += 1
            continue
        if a in _ARG_OPTS and i + 1 < len(args):
            out += [a, args[i + 1]]
            i += 2
            continue
        if not a.startswith("-") and (
            a.endswith(_SOURCE_SUFFIXES) or a.endswith(_OBJECT_SUFFIXES) or a.endswith(".a") or _SHARED_RE.search(a)
        ):
            i += 1
            continue
        out.append(a)
        i += 1
    return out + [keep_source]


def deps_argv(args: list[str], source: str) -> list[str]:
    """`cc ... -M source`: the compiler's dependency list for one translation unit, with its own flags."""
    base = _without_link_and_output(args, source)
    return base[:-1] + ["-M", base[-1]]


def compile_argv(args: list[str], source: str, output: str) -> list[str]:
    """Compile one source of a compile-and-link command to an object (for its symbols)."""
    base = _without_link_and_output(args, source)
    return base[:-1] + ["-c", base[-1], "-o", output]


def _parse_posix_opts(
    args: list[str],
    *,
    short_val: str = "",
    long_val: frozenset[str] = frozenset(),
) -> tuple[list[str], dict[str, str], set[str]]:
    """Parse GNU/POSIX short and long options of `args[1:]`; returns (operands, option values, flags)."""
    operands: list[str] = []
    values: dict[str, str] = {}
    flags: set[str] = set()
    i = 1
    while i < len(args):
        a = args[i]
        if a == "--":
            operands.extend(args[i + 1 :])
            break
        if a.startswith("--") and len(a) > 2:
            if "=" in a:
                opt, val = a.split("=", 1)
                values[opt] = val
                flags.add(opt)
            elif a in long_val and i + 1 < len(args):
                values[a] = args[i + 1]
                flags.add(a)
                i += 1
            else:
                flags.add(a)
            i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            j = 1
            while j < len(a):
                ch = a[j]
                if ch in short_val:
                    rest = a[j + 1 :]
                    if rest:
                        values[f"-{ch}"] = rest
                    elif i + 1 < len(args):
                        i += 1
                        values[f"-{ch}"] = args[i]
                    flags.add(f"-{ch}")
                    break
                flags.add(f"-{ch}")
                j += 1
            i += 1
            continue
        operands.append(a)
        i += 1
    return operands, values, flags


def _transfer_spec(
    operands: list[str],
    *,
    move: bool,
    target_dir: str | None = None,
    no_target_dir: bool = False,
) -> dict[str, Any] | None:
    if target_dir is not None:
        if not operands:
            return None
        return {"kind": "transfer", "move": move, "srcs": operands, "dst": target_dir, "dst_is_dir": True}
    if len(operands) < 2:
        return None
    srcs, dst = operands[:-1], operands[-1]
    if no_target_dir:
        if len(srcs) != 1:
            return None
        dst_is_dir: bool | None = False
    elif len(srcs) > 1 or dst in (".", "..") or dst.endswith(("/", "/.", "/..")):
        dst_is_dir = True
    else:
        dst_is_dir = None
    return {"kind": "transfer", "move": move, "srcs": srcs, "dst": dst, "dst_is_dir": dst_is_dir}


def parse_file_action(cmd_name: str, args: list[str]) -> dict[str, Any] | None:
    """
    Parse a post-build file copy/move/install/remove/mkdir command (`cp`, `mv`, `install`/`ginstall`,
    `rm`/`unlink`, `mkdir`, and `cmake -E copy|copy_if_different|rename|remove|rm|make_directory`).
    Returns None when `args` is not a supported file action (for example `cp -s` or `cmake -E echo`).
    """
    if not args:
        return None
    if cmd_name == "cmake":
        if len(args) < 4 or args[1] != "-E":
            return None
        sub = args[2]
        sub_args = [sub, *args[3:]]
        if sub in ("copy", "copy_if_different"):
            operands, values, _ = _parse_posix_opts(sub_args, short_val="t")
            return _transfer_spec(operands, move=False, target_dir=values.get("-t"))
        if sub == "rename":
            operands, _, _ = _parse_posix_opts(sub_args)
            return _transfer_spec(operands, move=True, no_target_dir=True)
        if sub in ("remove", "rm"):
            operands, _, _ = _parse_posix_opts(sub_args)
            return {"kind": "remove", "paths": operands} if operands else None
        if sub == "make_directory":
            operands, _, _ = _parse_posix_opts(sub_args)
            return {"kind": "mkdir", "dirs": operands} if operands else None
        return None
    if cmd_name == "cp":
        operands, values, flags = _parse_posix_opts(
            args, short_val="tS", long_val=frozenset({"--target-directory", "--suffix"})
        )
        if {"-s", "--symbolic-link", "--parents"} & flags:
            return None
        return _transfer_spec(
            operands,
            move=False,
            target_dir=values.get("-t") or values.get("--target-directory"),
            no_target_dir=bool({"-T", "--no-target-directory"} & flags),
        )
    if cmd_name == "mv":
        operands, values, flags = _parse_posix_opts(
            args, short_val="tS", long_val=frozenset({"--target-directory", "--suffix"})
        )
        if "--exchange" in flags:
            return None
        return _transfer_spec(
            operands,
            move=True,
            target_dir=values.get("-t") or values.get("--target-directory"),
            no_target_dir=bool({"-T", "--no-target-directory"} & flags),
        )
    if cmd_name in ("install", "ginstall"):
        operands, values, flags = _parse_posix_opts(
            args,
            short_val="gmoSt",
            long_val=frozenset({"--group", "--mode", "--owner", "--suffix", "--target-directory", "--strip-program"}),
        )
        if {"-d", "--directory"} & flags:
            return {"kind": "mkdir", "dirs": operands} if operands else None
        tdir = values.get("-t") or values.get("--target-directory")
        return _transfer_spec(
            operands,
            move=False,
            target_dir=tdir,
            no_target_dir=bool({"-T", "--no-target-directory"} & flags) or ("-D" in flags and tdir is None),
        )
    if cmd_name == "rm":
        operands, _, _ = _parse_posix_opts(args)
        return {"kind": "remove", "paths": operands} if operands else None
    if cmd_name == "unlink":
        operands, _, _ = _parse_posix_opts(args)
        return {"kind": "remove", "paths": operands[:1]} if operands else None
    if cmd_name == "mkdir":
        operands, _, _ = _parse_posix_opts(args, short_val="m", long_val=frozenset({"--mode"}))
        return {"kind": "mkdir", "dirs": operands} if operands else None
    return None


def classify_executions(execs: list[dict], tree: str) -> dict:
    """Compile entries and raw artifacts (outputs of link and archive steps, plus post-build copies/moves)."""
    compiles: dict[str, dict] = {}  # object -> entry (the last compile of an object wins)
    artifacts: dict[str, dict] = {}
    archives: dict[str, list[str]] = defaultdict(list)
    known_dirs: set[str] = set()
    origin_of: dict[str, str] = {}  # in-tree path -> original linked/archived artifact key
    installed: dict[str, list[str]] = defaultdict(list)  # origin artifact -> in-tree copied/moved destinations
    probes = 0
    skipped_compiler_like: list[str] = []

    def _drop_copy(rel: str) -> None:
        prev = origin_of.get(rel)
        if prev is not None and prev != rel:
            origin_of.pop(rel, None)
            if rel in installed[prev]:
                installed[prev].remove(rel)

    for ex in execs:
        args_raw = ex.get("args") or []
        name = posixpath.basename(ex["exe"] or (args_raw[0] if args_raw else ""))
        arg0 = posixpath.basename(args_raw[0]) if args_raw else ""
        cwd = ex["cwd"] or tree
        if _AR_RE.match(name):
            parsed = parse_ar(args_raw)
            if parsed is None:
                continue
            archive = norm_in_tree(parsed[0], cwd, tree)
            if is_probe_path(archive) or is_probe_path(norm_in_tree(".", cwd, tree)):
                probes += 1
                continue
            for m in parsed[1]:
                if m.endswith(_OBJECT_SUFFIXES):
                    member = norm_in_tree(m, cwd, tree)
                    if member not in archives[archive]:
                        archives[archive].append(member)
            origin_of[archive] = archive
            continue
        cmd_name = arg0 if arg0 in _FILE_CMD_NAMES else (name if name in _FILE_CMD_NAMES else "")
        if cmd_name:
            action = parse_file_action(cmd_name, args_raw)
            if action is None:
                continue
            kind = action["kind"]
            if kind == "mkdir":
                for d_raw in action["dirs"]:
                    d_rel = tree_rel(absolute(d_raw, cwd), tree)
                    if d_rel:
                        known_dirs.add(d_rel)
            elif kind == "remove":
                for p_raw in action["paths"]:
                    p_rel = tree_rel(absolute(p_raw, cwd), tree)
                    if p_rel:
                        _drop_copy(p_rel)
            elif kind == "transfer":
                abs_dst = absolute(action["dst"], cwd)
                dst_rel = tree_rel(abs_dst, tree)
                dst_is_dir = action["dst_is_dir"]
                if dst_is_dir is None:
                    dst_is_dir = (dst_rel in known_dirs if dst_rel is not None else False) or os.path.isdir(abs_dst)
                for src_raw in action["srcs"]:
                    src_rel = norm_in_tree(src_raw, cwd, tree)
                    final_abs = posixpath.join(abs_dst, posixpath.basename(src_rel)) if dst_is_dir else abs_dst
                    final_rel = tree_rel(final_abs, tree)
                    origin = origin_of.get(src_rel)
                    if origin is None:
                        if final_rel:
                            _drop_copy(final_rel)
                        continue
                    if (
                        final_rel is not None
                        and final_rel != "."
                        and final_rel != origin
                        and final_rel not in artifacts
                        and final_rel not in archives
                    ):
                        _drop_copy(final_rel)
                        if final_rel not in installed[origin]:
                            installed[origin].append(final_rel)
                        origin_of[final_rel] = origin
                    if action["move"] and src_rel != origin:
                        _drop_copy(src_rel)
            continue
        is_compiler = bool(_COMPILER_RE.match(name) or (arg0 and _COMPILER_RE.match(arg0)))
        if not is_compiler:
            if _COMPILER_LIKE_RE.search(name) or (
                "-c" in args_raw and any(a.endswith((".c", ".cc", ".cpp", ".cxx")) for a in args_raw)
            ):
                skipped_compiler_like.append(f"{name} (args: {args_raw[:5]})")
            continue
        args = expand_response_files(args_raw, cwd)
        d = parse_driver(args)
        if d["mode"] == "other":
            continue
        rel_cwd = norm_in_tree(".", cwd, tree)
        srcs = [norm_in_tree(s, cwd, tree) for s in d["sources"]]
        out_rel = norm_in_tree(d["output"], cwd, tree) if d["output"] else None
        if (
            is_probe_path(rel_cwd)
            or any(is_probe_path(s) or is_temp_probe(s) for s in srcs)
            or (out_rel and (is_probe_path(out_rel) or is_temp_probe(out_rel)))
        ):
            probes += 1
            continue
        flags, system = split_flags(d["pp"], cwd, tree)
        sem_flags = extract_semantic_flags(args)
        base = {
            "cwd": rel_cwd,
            "compiler": args[0],
            "arguments": args,
            "flags": flags,
            "system_flags": system,
            "semantic_flags": sem_flags,
        }
        if d["mode"] == "compile":
            for src, raw in zip(srcs, d["sources"], strict=True):
                obj = d["output"] if d["output"] and len(d["sources"]) == 1 else Path(raw).with_suffix(".o").name
                key = norm_in_tree(obj, cwd, tree)
                compiles[key] = {"source": src, "object": key, "implicit": False, **base}
            continue
        if not srcs and not d["inputs"] and not d["libs"]:
            continue  # a driver call that links nothing (version or search-path query)
        output = out_rel or norm_in_tree("a.out", cwd, tree)
        implicit = []
        for src in srcs:
            key = f"{output}::{src}"
            compiles[key] = {"source": src, "object": key, "implicit": True, **base}
            implicit.append(key)
        external_dirs = [absolute(x, cwd) for x in d["libdirs"] if tree_rel(absolute(x, cwd), tree) is None]
        artifacts[output] = {
            "kind": "shared_lib" if d["shared"] else "executable",
            "objects": implicit + [norm_in_tree(x, cwd, tree) for x in d["inputs"]],
            "lib_refs": list(dict.fromkeys(d["libs"])),
            "libdirs": [norm_in_tree(x, cwd, tree) for x in d["libdirs"]],
            "external_libdirs": external_dirs,
            "compiler": args[0],
        }
        origin_of[output] = output
    for archive, members in archives.items():
        artifacts[archive] = {
            "kind": "static_lib",
            "objects": members,
            "lib_refs": [],
            "libdirs": [],
            "external_libdirs": [],
            "compiler": None,
        }
    for key, art in artifacts.items():
        if installed.get(key):
            art["installed_as"] = list(installed[key])
    return {
        "compiles": compiles,
        "artifacts": artifacts,
        "probes_dropped": probes,
        "skipped_compiler_like": skipped_compiler_like,
    }


def drop_vanished_probes(cap: dict, tree: str) -> list[dict]:
    """
    Drop, in place, the compiles and links whose sources and outputs are all gone after the build: a
    build-system probe the path rules do not know (nginx's hand-written configure compiles and links
    `objs/autotest.c` to `objs/autotest`, then deletes both). Returns what was dropped, also in
    `cap["vanished_probes"]`, and adds it to `cap["probes_dropped"]`.

    A compile is vanished when its source is gone and so is its output (the object; for a
    compile-and-link, the executable or library). A link or archive is dropped when its output is gone
    and every object in it is a vanished compile. A vanished compile that a kept artifact still names
    stays: the source was an intermediate file make deleted (a yacc or lex output), not a probe. A
    generated source still in the tree (nginx's objs/ngx_modules.c) is never vanished.
    """

    def gone(path: str) -> bool:
        absolute_ = posixpath.isabs(path) or os.path.isabs(path)
        return not os.path.lexists(path if absolute_ else posixpath.join(tree, path))

    compiles: dict[str, dict] = cap["compiles"]
    artifacts: dict[str, dict] = cap["artifacts"]

    def artifact_gone(name: str) -> bool:
        art = artifacts.get(name) or {}
        return all(gone(p) for p in (name, *(art.get("installed_as") or [])))

    vanished = {
        key
        for key, c in compiles.items()
        if gone(c["source"]) and (artifact_gone(key.split("::", 1)[0]) if c.get("implicit") else gone(key))
    }
    removed = {
        name: artifacts.pop(name)
        for name in [
            n
            for n, a in artifacts.items()
            if a["objects"] and artifact_gone(n) and all(o in vanished for o in a["objects"])
        ]
    }
    named = {o for a in artifacts.values() for o in a["objects"]}
    dropped = vanished - named
    sources: dict[str, set[str]] = defaultdict(set)  # output -> its dropped sources
    covered: set[str] = set()
    for name, a in removed.items():
        own = [o for o in a["objects"] if o in dropped]
        covered.update(own)
        sources[name].update(compiles[o]["source"] for o in own)
    for o in dropped - covered:
        sources[o.split("::", 1)[0]].add(compiles[o]["source"])
    for o in dropped:
        del compiles[o]
    records = [{"output": out, "sources": sorted(srcs)} for out, srcs in sorted(sources.items())]
    cap["vanished_probes"] = records
    cap["probes_dropped"] = cap.get("probes_dropped", 0) + len(records)
    return records


# ---------------------------------------------------------------------------------------------------
# 2. Link units
# ---------------------------------------------------------------------------------------------------


def resolve_project_lib(
    ref: str, libdirs: list[str], artifacts: dict[str, dict], real_of: Callable[[str], str | None]
) -> str | None:
    """The produced artifact a `-l<ref>` names: -L directories first (.so before .a, as ld does), then by name."""
    names = [ref[1:]] if ref.startswith(":") else [f"lib{ref}.so", f"lib{ref}.a"]
    for d in libdirs:
        for n in names:
            cand = posixpath.normpath(posixpath.join(d, n)) if d != "." else n
            if cand in artifacts:
                return cand
            real = real_of(cand)
            if real in artifacts:
                return real
    for n in names:
        hits = sorted(p for p in artifacts if p == n or p.endswith("/" + n))
        if hits:
            return hits[0]
    return None


def _words(name: str) -> list[str]:
    return [w for w in re.split(r"[_.\-]+", name.lower()) if w]


def is_test_source(path: str) -> bool:
    parts = path.lower().split("/")
    if any(p in TEST_DIRS for p in parts[:-1]):
        return True
    stem = parts[-1].rsplit(".", 1)[0]
    return bool(set(_words(stem)) & TEST_WORDS)


def test_reason(name: str, files: list[str]) -> str | None:
    """Why a unit is a test unit (TEST_RULE), or None."""
    base = name.rsplit("/", 1)[-1]
    stem = re.sub(r"\.(a|so(\.\d+)*|exe)$", "", base)
    if set(_words(stem)) & TEST_WORDS:
        return "name"
    if any(p.lower() in TEST_DIRS for p in name.split("/")[:-1]):
        return "directory"
    if files and all(is_test_source(f) for f in files):
        return "test_sources"
    if re.search(r"tests?$", stem.lower()) and any(is_test_source(f) for f in files):
        return "name_and_sources"
    return None


def mark_test_drivers(units: dict[str, dict], main_file: dict[str, str]) -> list[str]:
    """
    Mark the test drivers the name rules miss (TEST_RULE, last case), in place; returns their names.

    `main_file` maps an executable unit to the source defining its global `main`. A driver is an
    executable whose `main` is in a test source and whose other own sources are all sources of another
    non-test unit (library, executable or `unlinked:<dir>`) that is not itself such a driver: dropping
    it loses no product code. A program whose `main` is in product code, or a test driver compiling
    product sources no other product unit holds, stays a product unit.
    """
    candidates = {
        name
        for name, u in units.items()
        if u["kind"] == "executable"
        and not u["test"]
        and (main := main_file.get(name)) is not None
        and is_test_source(main)
    }
    # Every non-test unit is analysed as product code (an `unlinked:<dir>` one too), so its sources are
    # kept when a driver is dropped. Candidates do not hold for each other: two drivers over product
    # code no other unit compiles would otherwise drop it both times.
    held = {f for name, u in units.items() if not u["test"] and name not in candidates for f in u["files"]}
    marked: list[str] = []
    for name in sorted(candidates):
        u = units[name]
        if all(is_test_source(f) or f in held for f in u["files"]):
            u["test"] = True
            u["test_reason"] = "main_in_test_source"
            marked.append(name)
    return marked


def unit_binary_path(tree: Path, name: str, unit: dict[str, Any]) -> Path | None:
    """Where a unit's built binary lives in `tree`: its link output, else its first existing `installed_as` path."""
    primary = tree / name
    if primary.is_file():
        return primary
    for alt in unit.get("installed_as") or []:
        if isinstance(alt, str) and alt and not posixpath.isabs(alt) and ".." not in Path(alt).parts:
            cand = tree / alt
            if cand.is_file():
                return cand
    return None


def derive_units(capture: dict, tree: str) -> dict[str, dict]:
    """Link units from compile entries and artifacts; `unlinked:<dir>` for objects linked into nothing."""
    compiles: dict[str, dict] = capture["compiles"]
    artifacts: dict[str, dict] = capture["artifacts"]
    # Symlinked artifacts (libfoo.so -> libfoo.so.1.2) and post-build copies/moves resolve back to their unit.
    posix = os.name == "posix"
    real_index: dict[str, str] = {}
    alias_index: dict[str, str] = {}
    for key, art in artifacts.items():
        for alt in art.get("installed_as") or []:
            alias_index.setdefault(alt, key)
        if posix and not posixpath.isabs(key):
            real = tree_rel(os.path.realpath(posixpath.join(tree, key)), os.path.realpath(tree))
            if real:
                real_index[real] = key

    def real_of(rel: str) -> str | None:
        if rel in alias_index:
            return alias_index[rel]
        if not posix or posixpath.isabs(rel):
            return None
        real = tree_rel(os.path.realpath(posixpath.join(tree, rel)), os.path.realpath(tree))
        return real_index.get(real or "", alias_index.get(real or "", real))

    units: dict[str, dict] = {}
    for path, art in sorted(artifacts.items()):
        own: list[dict] = []
        links: list[str] = []
        external: list[dict] = []
        for o in art["objects"]:
            if o in compiles:
                own.append(compiles[o])
            elif o in artifacts and o != path:
                links.append(o)
            elif (r := real_of(o)) in artifacts and r != path:
                links.append(str(r))
            elif posixpath.isabs(o) and (o.endswith(".a") or _SHARED_RE.search(o)):
                external.append({"ref": o, "libdirs": []})
        for ref in art["lib_refs"]:
            hit = resolve_project_lib(ref, art["libdirs"], artifacts, real_of)
            if hit and hit != path:
                links.append(hit)
            else:
                external.append({"ref": f"-l{ref}", "libdirs": art["external_libdirs"]})
        if not own and not links:
            continue  # nothing of the project in it (a probe the filter missed, or a copy)
        files = sorted({c["source"] for c in own})
        unit: dict[str, Any] = {
            "kind": art["kind"],
            "files": files,
            "objects": sorted({c["object"] for c in own}),
            "links": sorted(set(links)),
            "external_libs": external,
            "compiler": art.get("compiler"),
        }
        if art.get("installed_as"):
            unit["installed_as"] = list(art["installed_as"])
        units[path] = unit
    linked = {o for a in artifacts.values() for o in a["objects"]}
    by_dir: dict[str, list[dict]] = defaultdict(list)
    for c in compiles.values():
        if c["object"] not in linked:
            by_dir[str(Path(c["source"]).parent.as_posix())].append(c)
    for dirname, cs in sorted(by_dir.items()):
        units[f"unlinked:{dirname}"] = {
            "kind": "unlinked",
            "files": sorted({c["source"] for c in cs}),
            "objects": sorted({c["object"] for c in cs}),
            "links": [],
            "external_libs": [],
            "compiler": None,
        }
    for name, u in units.items():
        reason = test_reason(name, u["files"]) if u["kind"] != "unlinked" else None
        u["test"] = reason is not None
        u["test_reason"] = reason
    return units


def unit_cppflags(compiles: Iterable[dict]) -> list[str]:
    """The unit's preprocessing flags merged over its files, first occurrence first."""
    seen: list[tuple[str, ...]] = []
    for c in compiles:
        toks = c["flags"]
        i = 0
        while i < len(toks):
            tok = toks[i]
            if tok in _PATH_OPTS and i + 1 < len(toks):
                item: tuple[str, ...] = (tok, toks[i + 1])
                i += 1
            else:
                item = (tok,)
            if item not in seen:
                seen.append(item)
            i += 1
    return [t for item in seen for t in item]


# ---------------------------------------------------------------------------------------------------
# 3. Symbols, dependency lists, public headers and entry points
# ---------------------------------------------------------------------------------------------------


FUNCTION_TYPES = {"T", "W", "i"}
DATA_TYPES = frozenset({"D", "R", "B", "G", "S", "V", "W"})
# Linker-synthesized ELF section boundary / dynamic symbols that `nm -D --defined-only` emits
# on shared libraries even when no project global data symbol is exported.
_LINKER_DATA_SYMBOLS = frozenset(
    {
        "__bss_start",
        "_edata",
        "_end",
        "__TMC_END__",
        "__dso_handle",
        "_DYNAMIC",
        "_GLOBAL_OFFSET_TABLE_",
        "_IO_stdin_used",
        "__data_start",
        "data_start",
    }
)


def parse_nm(text: str) -> dict[str, tuple[str, str | None]]:
    """`nm --defined-only [-l]` output: symbol -> (type letter, defining file from debug info or None)."""
    syms: dict[str, tuple[str, str | None]] = {}
    for line in text.splitlines():
        head, _, loc = line.partition("\t")
        parts = head.split()
        if len(parts) >= 3:
            name = parts[2].split("@", 1)[0]
            file = re.sub(r":\d+$", "", loc.strip()) or None
            syms.setdefault(name, (parts[1], file))
        elif len(parts) == 2 and (parts[0] in ("T", "t", "W", "w", "i") or parts[0] in DATA_TYPES):
            syms.setdefault(parts[1].split("@", 1)[0], (parts[0], None))
    return syms


def _install_header_fallback_warning(name: str, warnings: Sequence[str]) -> bool:
    """True when `static_lib_entries` recorded that installed headers declared none of `name`'s globals."""
    prefix = f"{name}: the install public headers declare none of its "
    return any(isinstance(w, str) and w.startswith(prefix) for w in warnings)


def _is_abs_header_path(path: str) -> bool:
    """True for an absolute path in either POSIX (`/framac-scratch/...`) or host OS form."""
    return posixpath.isabs(path) or os.path.isabs(path)


def classify_unit_visibility(
    name: str,
    unit: dict[str, Any],
    units: dict[str, dict[str, Any]],
    public: dict[str, Any],
    *,
    declared_in_installed: bool | None = None,
    installed_archive: bool = False,
    warnings: Sequence[str] | None = None,
) -> str:
    """
    External visibility class of a non-test link unit for harness scoping:
      - `executable`: executables
      - `plugin_so`: shared_lib with 0 exported function entry_points and >=1 exported_data_symbols
      - `public_lib`: shared_lib with entry_points (or fallback when neither functions nor data are exported),
        standalone static_lib not linked by any non-test in-tree executable/shared_lib, or a static_lib
        linked by in-tree consumers whose archive is itself installed (`installed_archive`) or whose own
        functions are declared in installed public headers (`public["method"] == "install"` without falling
        back to consumer/project headers)
      - `internal_convenience`: static_lib linked by at least one non-test in-tree executable/shared_lib
        that is neither installed nor declared in installed headers (or unlinked object groups)
    """
    kind = unit.get("kind")
    if kind == "executable":
        return "executable"
    if kind == "shared_lib":
        if not unit.get("entry_points") and unit.get("exported_data_symbols"):
            return "plugin_so"
        return "public_lib"
    if kind == "static_lib":
        linked_by_nontest = any(
            name in (v.get("links") or []) and not v.get("test") and v.get("kind") in ("executable", "shared_lib")
            for v in units.values()
        )
        if not linked_by_nontest:
            return "public_lib"
        if installed_archive:
            return "public_lib"
        if public.get("method") == "install":
            if declared_in_installed is not None:
                return "public_lib" if declared_in_installed else "internal_convenience"
            has_api = bool(unit.get("entry_points") or unit.get("header_api"))
            if warnings is not None:
                if _install_header_fallback_warning(name, warnings):
                    return "internal_convenience"
                return "public_lib" if has_api else "internal_convenience"
            files = [str(f) for f in (public.get("files") or []) if isinstance(f, str)]
            if has_api and files and all(_is_abs_header_path(f) for f in files):
                return "public_lib"
            return "internal_convenience"
        return "internal_convenience"
    return "internal_convenience"


def _linkage_brace_indices(tokens: list[Any], ignored: frozenset[int], close_alias: Any) -> set[int]:
    """Token indices of the `{` and `}` of every `extern "C" { ... }` / `extern "C++" { ... }` block."""
    skip: set[int] = set()
    for i, tok in enumerate(tokens):
        if tok.kind != "c_token" or tok.text != "{" or i in ignored:
            continue
        j = i - 1
        while j >= 0 and tokens[j].kind in ("whitespace", "c_comment"):
            j -= 1
        if j < 0 or tokens[j].kind != "string" or tokens[j].text not in ('"C"', '"C++"'):
            continue
        j -= 1
        while j >= 0 and tokens[j].kind in ("whitespace", "c_comment"):
            j -= 1
        if j < 0 or tokens[j].kind != "c_token" or tokens[j].text != "extern":
            continue
        skip.add(i)
        depth = 0
        for k in range(i, len(tokens)):
            t = tokens[k]
            if t.kind == "c_token" and (k == i or k not in ignored):
                if t.text == "{":
                    depth += 1
                elif t.text == "}":
                    depth -= 1
                    if depth == 0:
                        skip.add(k)
                        skip.add(close_alias.get(k, k))
                        break
    return skip


def declared_names(text: str, names: set[str]) -> set[str]:
    """Return function names declared in text, ignoring comments, strings, and call expressions."""
    if not names:
        return set()
    candidates = {n for n in names if n in text}
    if not candidates:
        return set()

    try:
        from acsl_ast import _conditional_delims, tokenize_c_acsl

        tokens = tokenize_c_acsl(text)
    except Exception:
        return {n for n in candidates if re.search(rf"(?m)^\s*(?:[A-Za-z0-9_*]+\s+)+[*]*\b{re.escape(n)}\b\s*\(", text)}

    delims = _conditional_delims(tokens)
    skip_delims = set(delims.ignored) | _linkage_brace_indices(tokens, delims.ignored, delims.close_alias)
    indexed = [(raw_idx, tok) for raw_idx, tok in enumerate(tokens) if tok.kind in ("c_token", "char")]
    found: set[str] = set()
    n = len(indexed)
    paren_depth = 0
    brace_depth = 0
    for i, (raw_idx, tok) in enumerate(indexed):
        if raw_idx in skip_delims:
            continue
        if tok.text == "(":
            paren_depth += 1
        elif tok.text == ")":
            paren_depth = max(0, paren_depth - 1)
        elif tok.text == "{":
            brace_depth += 1
        elif tok.text == "}":
            brace_depth = max(0, brace_depth - 1)
        elif brace_depth == 0 and paren_depth == 0 and tok.text in candidates:
            if i + 1 < n and indexed[i + 1][1].text == "(":
                found.add(tok.text)
    return found


def declared_in(headers: list[Path], names: set[str], flags: list[str]) -> set[str]:
    """Names declared in the headers, read after preprocessing (macro-generated prototypes count)."""
    found: set[str] = set()
    for h in headers:
        if not names - found:
            break
        rc, text, _ = run_tool(["cc", "-E", "-P", *flags, "-x", "c", str(h)], cwd=h.parent, timeout=60)
        if rc != 0:
            try:
                text = h.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        found |= declared_names(text, names - found)
    return found


def absolute_flags(flags: list[str], tree: str) -> list[str]:
    """Project flags with paths made absolute again (for running the preprocessor in the tree)."""
    out: list[str] = []
    i = 0
    while i < len(flags):
        tok = flags[i]
        if tok in _PATH_OPTS and i + 1 < len(flags):
            val = flags[i + 1]
            path = posixpath.normpath(posixpath.join(tree, val))
            out += [tok, path if (tok not in ("-include", "-imacros") or os.path.exists(path)) else val]
            i += 2
            continue
        out.append(tok)
        i += 1
    return out


def source_dirs(compiles: Iterable[dict]) -> set[str]:
    return {str(Path(c["source"]).parent.as_posix()) for c in compiles if not posixpath.isabs(c["source"])}


def outside_source_dirs(headers: list[str], src_dirs: set[str]) -> list[str]:
    """Project headers in no source directory and in no subdirectory of one."""

    def under(path: str) -> bool:
        parent = str(Path(path).parent.as_posix())
        return any(parent == d or (d == "." or parent.startswith(d + "/")) for d in src_dirs)

    return sorted(h for h in headers if not under(h))


def static_lib_entries(
    name: str,
    globals_: dict[str, str],
    units: dict[str, dict],
    compiles: dict[str, dict],
    public: dict[str, Any],
    public_paths: list[Path],
    project_headers: list[str],
    tree: Path,
    flags: list[str],
) -> tuple[set[str], str | None]:
    """
    A static library's entry points: its global functions declared in the public headers, and a warning
    when the public headers declared none of them (PUBLIC_FALLBACK_RULE). `public["files"]` grows with
    the headers chosen from the consumers.
    """

    def from_consumers() -> list[Path]:
        consumers = [compiles[o] for v in units.values() if name in v["links"] for o in v["objects"] if o in compiles]
        used = sorted({h for c in consumers for h in c["headers"] if h.endswith(".h")})
        # No consumer in the build: every project header is a candidate.
        chosen = used or [h for h in project_headers if not posixpath.isabs(h)]
        public["files"] = sorted(set(public["files"]) | set(chosen))
        return [tree / h for h in chosen]

    headers = from_consumers() if public["method"] == "consumers" else list(public_paths)
    if not headers or not globals_:
        return set(globals_.values()), None
    found = declared_in(headers, set(globals_), flags)
    if found or public["method"] == "consumers":
        return {globals_[n] for n in found}, None
    found = declared_in(from_consumers(), set(globals_), flags)
    warning = (
        f"{name}: the {public['method']} public headers declare none of its {len(globals_)} global "
        f"function(s); {len(found)} entry point(s) from its consumers' or the project's headers instead"
    )
    return {globals_[n] for n in found}, warning


# ---------------------------------------------------------------------------------------------------
# 4. System files: dpkg ownership and the snapshot
# ---------------------------------------------------------------------------------------------------


def parse_dpkg_s(text: str) -> dict[str, str]:
    """`dpkg -S path...` output: path -> first owning package (architecture qualifier dropped)."""
    owners: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith(("diversion by", "local diversion")) or ": " not in line:
            continue
        pkgs, _, path = line.partition(": ")
        pkg = pkgs.split(",")[0].strip().split(":")[0]
        owners.setdefault(path.strip(), pkg)
    return owners


def owner_class(package: str | None) -> str:
    """libc | toolchain | package | unowned (only the last two are exported to the snapshot)."""
    if package is None:
        return "unowned"
    if package in LIBC_PACKAGES:
        return "libc"
    if package.startswith(TOOLCHAIN_PREFIXES):
        return "toolchain"
    return "package"


def _path_variants(path: str) -> list[str]:
    variants = [path]
    real = os.path.realpath(path)
    if real != path:
        variants.append(real)
    for p in list(variants):
        if p.startswith(("/lib/", "/lib64/", "/bin/", "/sbin/")):
            variants.append("/usr" + p)
    return list(dict.fromkeys(variants))


def dpkg_owners(paths: Iterable[str]) -> dict[str, str]:
    """Owning package of each path (merged-/usr and symlink variants tried), batched `dpkg -S` calls."""
    wanted = {p: _path_variants(p) for p in paths}
    queries = sorted({v for vs in wanted.values() for v in vs})
    found: dict[str, str] = {}
    for batch in itertools.batched(queries, 200, strict=False):
        _, out, _ = run_tool(["dpkg", "-S", "--", *batch], timeout=TOOL_TIMEOUT_S)
        found.update(parse_dpkg_s(out))
    result: dict[str, str] = {}
    for p, vs in wanted.items():
        for v in vs:
            if v in found:
                result[p] = found[v]
                break
    return result


def classify_system_paths(
    paths: Iterable[str], lookup: Callable[[Iterable[str]], dict[str, str]] = dpkg_owners
) -> dict[str, dict]:
    """path -> {"package", "class"}; `lookup` is dpkg_owners (replaced in tests)."""
    paths = sorted(set(paths))
    owners = lookup(paths)
    return {p: {"package": owners.get(p), "class": owner_class(owners.get(p))} for p in paths}


def parse_ldconfig(text: str) -> dict[str, str]:
    """`ldconfig -p`: soname -> path (x86-64 entries first)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"\s*(\S+) \(([^)]*)\) => (\S+)", line)
        if m and ("x86-64" in m.group(2) or m.group(1) not in out):
            out.setdefault(m.group(1), m.group(3))
    return out


def parse_needed(text: str) -> list[str]:
    return re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", text)


def resolve_link_lib(ref: str, libdirs: list[str], compiler: str | None) -> str | None:
    """The file a link step's external `-lfoo` (or absolute input) resolved to."""
    if not ref.startswith("-l"):
        return ref if os.path.exists(ref) else None
    name = ref[2:]
    names = [name[1:]] if name.startswith(":") else [f"lib{name}.so", f"lib{name}.a"]
    for d in libdirs:
        for n in names:
            p = posixpath.join(d, n)
            if os.path.exists(p):
                return posixpath.normpath(p)
    cc = compiler or "cc"
    for n in names:
        rc, out, _ = run_tool([cc, f"-print-file-name={n}"])
        p = out.strip()
        if rc == 0 and posixpath.isabs(p) and os.path.exists(p):
            return posixpath.normpath(p)
    return None


def shared_closure(start: Iterable[Path], ldconfig: dict[str, str]) -> dict[str, list[str]]:
    """soname -> path for every DT_NEEDED library reachable from the start files (recursively)."""
    resolved: dict[str, str] = {}
    pending = list(start)
    seen: set[str] = set()
    while pending:
        f = pending.pop()
        key = str(f)
        if key in seen:
            continue
        seen.add(key)
        rc, out, _ = run_tool(["readelf", "-d", "--", key])
        if rc != 0:
            continue
        for soname in parse_needed(out):
            path = ldconfig.get(soname)
            if path and soname not in resolved:
                resolved[soname] = path
                pending.append(Path(path))
    return {k: [v] for k, v in sorted(resolved.items())}


def generated_headers(compiles: Iterable[dict], target: Path) -> list[str]:
    """
    Project headers the build generated (`config.h` from configure or CMake): named in a compile's
    dependency list, inside the tree, and absent from the read-only target.
    """
    named = {h for c in compiles for h in c.get("headers") or [] if h.endswith(".h") and not posixpath.isabs(h)}
    return sorted(h for h in named if not (target / h).is_file())


def generated_sources(compiles: Iterable[dict], target: Path, tree: Path) -> tuple[list[str], list[str]]:
    """
    C sources the build generated, as (kept, deleted): a compile's source inside the tree that the
    read-only target does not have (nginx's configure writes objs/ngx_modules.c). `kept` are still in the
    build tree after the build, so the snapshot can keep them; `deleted` are gone (a yacc or lex output
    make removed), and no later step will find them.
    """
    kept: list[str] = []
    deleted: list[str] = []
    named = {c.get("source") for c in compiles}
    for src in sorted(s for s in named if isinstance(s, str) and s):
        if posixpath.isabs(src) or os.path.isabs(src) or ".." in src.split("/") or not src.lower().endswith(".c"):
            continue
        if (target / src).is_file():
            continue
        (kept if (tree / src).is_file() else deleted).append(src)
    return kept, deleted


def generated_include_dirs(headers: list[str], compiles: Iterable[dict]) -> list[str]:
    """
    Tree-relative directories the analyses search for the generated headers: each header's own directory
    (`#include "config.h"`), then the compiles' project include directories that hold one below them
    (`-Ibuild` for `#include <gen/version.h>`). '.' is the tree root.
    """
    out: list[str] = []
    for h in headers:
        d = posixpath.dirname(h) or "."
        if d not in out:
            out.append(d)
    for c in compiles:
        toks = c.get("flags") or []
        for i, tok in enumerate(toks):
            if tok not in ("-I", "-iquote", "-isystem", "-idirafter") or i + 1 >= len(toks):
                continue
            d = posixpath.normpath(toks[i + 1])
            if posixpath.isabs(d) or d.startswith(".."):
                continue
            if d not in out and any(d == "." or h.startswith(d + "/") for h in headers):
                out.append(d)
    return out


# The libc headers Frama-C's libc lacks, which a Frama-C parse (`-nostdinc`) reads from the build image's
# copies (target_env.libc_include_flags): every header of these packages, and these files.
FRAMAC_LIBC_GAP_PACKAGES = frozenset({"linux-libc-dev"})
FRAMAC_LIBC_GAP_FILES = frozenset({"/usr/include/elf.h"})


def under_system_dir(path: str, dirs: Iterable[str] = target_env.DEFAULT_SYSTEM_DIRS) -> bool:
    return any(path.startswith(d.rstrip("/") + "/") for d in dirs)


def system_dir_links(dirs: Iterable[str] = target_env.DEFAULT_SYSTEM_DIRS) -> dict[str, str]:
    """
    Real path -> include path of the symlinks (files or directories) under gcc's system directories that
    point outside them: Debian trixie's linux-libc-dev ships `/usr/include/x86_64-linux-gnu/asm/types.h`
    as a link to `/usr/lib/linux/uapi/x86/asm/types.h`, and `cc -M` names the real path (gcc canonicalizes
    system header paths by default, `-fcanonical-system-headers`).
    """
    dirs = list(dirs)
    out: dict[str, str] = {}
    for top in dirs:
        for d, subdirs, files in os.walk(top):
            subdirs.sort()
            for name in [*subdirs, *sorted(files)]:
                p = posixpath.join(d, name)
                if os.path.islink(p):
                    real = posixpath.normpath(os.path.realpath(p))
                    if not under_system_dir(real, dirs):
                        out.setdefault(real, p)
    return out


def include_path(path: str, links: dict[str, str]) -> str:
    """`path` as the preprocessor finds it through a system directory (`links`: system_dir_links)."""
    if path in links:
        return links[path]
    for real in sorted(links, key=len, reverse=True):
        if path.startswith(real + "/"):
            return links[real] + path[len(real) :]
    return path


def framac_libc_gaps(headers: Iterable[dict], links: dict[str, str] | None = None) -> dict[str, dict]:
    """
    Include path -> {"path", "package", "source"} for the libc headers (`class` libc) the dependency lists
    name that Frama-C's libc lacks: `linux-libc-dev`'s (`linux/*`, `asm/*`, `asm-generic/*`) and glibc's
    `elf.h`. `path` is where an `#include` finds the header (`links`: system_dir_links), `source` the file
    the dependency list named.
    """
    out: dict[str, dict] = {}
    for h in headers:
        source = posixpath.normpath(h["path"])
        path = include_path(source, links or {})
        if h["class"] == "libc" and (h["package"] in FRAMAC_LIBC_GAP_PACKAGES or path in FRAMAC_LIBC_GAP_FILES):
            out.setdefault(path, {"path": path, "package": h["package"], "source": source})
    return out


def export_snapshot(
    snapshot: Path,
    files: dict[str, dict],
    generated: dict[str, Path] | None = None,
    generated_dirs: list[str] | None = None,
    libc: dict[str, Path] | None = None,
    sources: dict[str, Path] | None = None,
) -> dict:
    """
    Copy the exported files under <snapshot>/root/<absolute path>, the build's generated headers and C
    sources (`sources`: tree-relative path -> file to copy) under <snapshot>/generated/<tree-relative
    path> and the libc headers Frama-C's libc lacks (`libc`: absolute path -> file to copy) under
    <snapshot>/libc/<absolute path>; digest over (path, sha256), the generated files keyed
    `generated/<path>` and the libc ones `libc/<path>` (a snapshot without any keeps the digest it always
    had). The manifest lists the sources apart (`generated_sources`): they are no include directory.
    """
    root = snapshot / "root"
    if snapshot.exists():
        shutil.rmtree(snapshot)
    root.mkdir(parents=True)
    manifest: dict[str, str] = {}
    for path in sorted(files):
        src = Path(path)
        if not src.is_file():
            continue
        dest = root / src.relative_to(src.anchor)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        manifest[path] = sha256_file(dest)
    gen: dict[str, str] = {}
    for rel in sorted(generated or {}):
        src = (generated or {})[rel]
        if not src.is_file():
            continue
        dest = snapshot / target_env.GENERATED_REL / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        gen[rel] = sha256_file(dest)
    gen_sources: dict[str, str] = {}
    for rel in sorted(sources or {}):
        src = (sources or {})[rel]
        if rel in gen or posixpath.isabs(rel) or ".." in rel.split("/") or not src.is_file():
            continue
        dest = snapshot / target_env.GENERATED_REL / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        gen_sources[rel] = sha256_file(dest)
    gaps: dict[str, str] = {}
    for path in sorted(libc or {}):
        src = (libc or {})[path]
        rel = posixpath.normpath(path).lstrip("/")
        if not posixpath.isabs(path) or rel.startswith("..") or not src.is_file():
            continue
        dest = snapshot / target_env.LIBC_REL / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        gaps[f"/{rel}"] = sha256_file(dest)
    material = sorted(
        [
            *manifest.items(),
            *((f"{target_env.GENERATED_REL}/{r}", h) for r, h in gen.items()),
            *((f"{target_env.GENERATED_REL}/{r}", h) for r, h in gen_sources.items()),
            *((f"{target_env.LIBC_REL}{p}", h) for p, h in gaps.items()),
        ]
    )
    digest = hashlib.sha256("".join(f"{p}\0{h}\n" for p, h in material).encode()).hexdigest()
    data: dict[str, Any] = {"digest": digest, "files": manifest}
    if gen:
        data["generated"] = gen
        data["generated_dirs"] = list(generated_dirs or [])
    if gen_sources:
        data[target_env.GENERATED_SOURCES_KEY] = gen_sources
    if gaps:
        data["libc"] = gaps
    atomic_write_json(snapshot / "manifest.json", data)
    total = len(manifest) + len(gen) + len(gen_sources) + len(gaps)
    summary: dict[str, Any] = {"digest": digest, "files": total, "generated": len(gen)}
    if gen_sources:
        summary["generated_sources"] = len(gen_sources)
    if gaps:
        summary["libc"] = len(gaps)
    return summary


# ---------------------------------------------------------------------------------------------------
# 5. Stop and ask: diagnostics of a failed build
# ---------------------------------------------------------------------------------------------------


def first_error(log: str) -> tuple[str, list[str]]:
    lines = log.splitlines()
    for i, line in enumerate(lines):
        if "warning" in line.lower() and "error" not in line.lower():
            continue
        if any(r.search(line) for r in _FIRST_ERROR_RES):
            return line.strip()[:500], [x.rstrip()[:300] for x in lines[i + 1 : i + 6]]
    tail = [x for x in lines if x.strip()]
    return (tail[-1].strip()[:500] if tail else ""), []


def _header_package(header: str) -> str:
    h = header.strip("<>\"'")
    if h in HEADER_PACKAGES:
        return HEADER_PACKAGES[h]
    first = h.split("/", 1)[0]
    if "/" in h and first in HEADER_PACKAGES:
        return HEADER_PACKAGES[first]
    stem = first.removesuffix(".h").removeprefix("lib")
    return f"lib{stem.lower()}-dev"


def diagnose(log: str, packages_not_installed: list[str] | None = None) -> dict:
    """The stop-and-ask diagnostic of a failed build (CANDIDATE_RULE)."""
    err, context = first_error(log)
    headers = list(dict.fromkeys(_MISSING_HEADER_RE.findall(log)))
    candidates: list[str] = [_header_package(h) for h in headers]
    for a, b in _PKGCONFIG_RE.findall(log):
        mod = (a or b).strip()
        candidates.append(PKGCONFIG_PACKAGES.get(mod, f"lib{mod.removeprefix('lib')}-dev"))
    for name in _CMAKE_MISSING_RE.findall(log) + _CMAKE_CONFIG_RE.findall(log):
        low = name.lower()
        candidates.append(CMAKE_PACKAGES.get(low, f"lib{low.removeprefix('lib')}-dev"))
    for lib in _LIB_MISSING_RE.findall(log):
        candidates.append(LIB_PACKAGES.get(lib, f"lib{lib}-dev"))
    commands: list[str] = list(dict.fromkeys(a or b for a, b in _COMMAND_MISSING_RE.findall(log)))
    for cmd in commands:
        candidates.append(COMMAND_PACKAGES.get(cmd, cmd))
    return {
        "first_error": err,
        "context": context,
        "missing_headers": headers,
        "missing_commands": commands,
        "candidate_packages": [c for c in dict.fromkeys(candidates) if c != "libc6-dev"],
        "packages_not_installed": list(packages_not_installed or []),
        "heuristic": CANDIDATE_RULE,
        "log_tail": log[-LOG_TAIL_CHARS:],
    }


# ---------------------------------------------------------------------------------------------------
# 5b. Architecture guard (ARCH_RULE)
# ---------------------------------------------------------------------------------------------------


def host_machine() -> str:
    """The machine the capture runs on, as `uname -m` names it (the amd64 spellings folded to x86_64)."""
    machine = platform.machine().lower()
    return SUPPORTED_ARCH if machine in ("x86_64", "amd64", "x64") else (machine or "unknown")


def object_format(head: bytes) -> tuple[bool | None, str]:
    """
    Whether a build output is x86_64 Linux code, from its first OBJECT_HEAD_BYTES bytes: (verdict, what
    the file is). True for ELF64 little-endian x86-64; False for any other ELF, for COFF/PE, Mach-O and
    WebAssembly; None when the header does not say (LLVM bitcode, an archive, a truncated or unknown file).
    """
    if head[:4] == b"\x7fELF":
        if len(head) < OBJECT_HEAD_BYTES or head[4] not in (1, 2) or head[5] not in (1, 2):
            return None, "truncated or malformed ELF header"
        bits = 32 if head[4] == 1 else 64
        big = head[5] == 2
        machine = int.from_bytes(head[18:20], "big" if big else "little")
        what = f"ELF{bits} {'big-endian ' if big else ''}{_ELF_MACHINES.get(machine, f'machine {machine}')}"
        if machine == 62 and bits == 32:
            what += " (x32 ABI)"
        return (bits == 64 and not big and machine == 62), what
    if head[:4] in _MACHO_MAGICS:
        return False, "Mach-O (macOS)"
    if head[:4] == b"\0asm":
        return False, "WebAssembly"
    if head[:4] in (b"BC\xc0\xde", b"\xde\xc0\x17\x0b"):
        return None, "LLVM bitcode (LTO)"
    if head[:8] == b"!<arch>\n":
        return None, "archive"
    if head[:2] == b"MZ":
        return False, "PE (Windows)"
    if head[:2] in _COFF_MACHINES:
        return False, f"COFF {_COFF_MACHINES[head[:2]]} (Windows)"
    return None, "unrecognised file format" if head else "empty file"


def foreign_triple(triple: str) -> bool | None:
    """
    Whether a target triple (or a bare architecture: `bpf`, `wasm32`) names something else than x86_64
    Linux LP64. None when its first word is no architecture name: a wrapper's prefix, not a triple.
    """
    words = triple.lower().split("-")
    if not _ARCH_WORD_RE.match(words[0]):
        return None
    if words[0] not in ("x86_64", "amd64"):
        return True
    rest = "-".join(words[1:])
    return any(w in rest for w in _FOREIGN_X86_64_WORDS)


def arch_hint(arguments: list[str]) -> str | None:
    """
    What in a compiler command line selects another target than x86_64 Linux, or None: the last of
    -m32/-mx32/-m16/-m64, the last `--target=` (`-target X`), else a compiler named after a foreign triple.
    """
    if not arguments:
        return None
    name = posixpath.basename(arguments[0])
    abi = target = None
    i = 1
    while i < len(arguments):
        a = arguments[i]
        if a in ("-m32", "-mx32", "-m16", "-m64"):
            abi = a
        elif a.startswith("--target="):
            target = a.split("=", 1)[1]
        elif a in ("-target", "--target") and i + 1 < len(arguments):
            target = arguments[i + 1]
            i += 1
        i += 1
    reasons: list[str] = []
    named = _TRIPLE_COMPILER_RE.match(name)
    if target is not None:
        if foreign_triple(target):
            reasons.append(f"--target={target}")
    elif named and foreign_triple(named["triple"]):
        reasons.append(f"cross compiler {name}")
    if abi and abi != "-m64":
        reasons.append(abi)
    return ", ".join(reasons) or None


def read_head(path: str) -> bytes | None:
    """The first OBJECT_HEAD_BYTES bytes of a file, or None when it cannot be read."""
    try:
        with open(path, "rb") as f:
            return f.read(OBJECT_HEAD_BYTES)
    except OSError:
        return None


def check_architecture(
    compiles: dict[str, dict],
    artifacts: dict[str, dict],
    tree: str,
    read: Callable[[str], bytes | None] = read_head,
) -> dict:
    """
    The architecture guard on a finished build (ARCH_RULE): every object a compile wrote and every
    executable and shared library a link step wrote, each read once. A compile-and-link command has no
    object of its own, so its sources are judged by the file it linked. Static libraries are judged by
    their members. `read` gives a file's first bytes, or None when it cannot be read (replaced in tests).
    """
    files: dict[str, dict] = {}
    for key, c in sorted(compiles.items()):
        path = key.split("::", 1)[0] if c.get("implicit") else c["object"]
        entry = files.setdefault(path, {"sources": [], "hint": None, "fallbacks": []})
        if c["source"] not in entry["sources"]:
            entry["sources"].append(c["source"])
        entry["hint"] = entry["hint"] or arch_hint(c.get("arguments") or [])
    for path, art in sorted(artifacts.items()):
        if art["kind"] in ("executable", "shared_lib"):
            entry = files.setdefault(path, {"sources": [], "hint": None, "fallbacks": []})
            entry["hint"] = entry["hint"] or arch_hint([art["compiler"]] if art.get("compiler") else [])
            for alt in art.get("installed_as") or []:
                if alt not in entry["fallbacks"]:
                    entry["fallbacks"].append(alt)
    unsupported: list[dict] = []
    unknown = 0
    for path in sorted(files):
        entry = files[path]
        head = read(absolute(path, tree))
        if head is None:
            for alt in entry["fallbacks"]:
                head = read(absolute(alt, tree))
                if head is not None:
                    break
        verdict, found = (None, "not found after the build") if head is None else object_format(head)
        decided_by = "header"
        if verdict is None and entry["hint"]:
            verdict, decided_by = False, "command_line"
        if verdict is None:
            unknown += 1
        elif not verdict:
            unsupported.append(
                {
                    "file": path,
                    "sources": entry["sources"],
                    "found": found,
                    "why": entry["hint"],
                    "decided_by": decided_by,
                }
            )
    return {
        "files": len(files),
        "unknown": unknown,
        "unsupported_total": len(unsupported),
        "unsupported": unsupported[:ARCH_LIST_CAP],
    }


def describe_unsupported(entry: dict) -> str:
    """One unsupported build output as a sentence part: what it is and what in the build made it so."""
    if entry["decided_by"] == "command_line":
        return f"{entry['file']} is built with {entry['why']} ({entry['found']})"
    return f"{entry['file']} is {entry['found']}" + (f" (built with {entry['why']})" if entry.get("why") else "")


def host_diagnostics(host: str) -> dict:
    """The stop-and-ask diagnostic of a capture started on another machine than x86_64."""
    return {
        **diagnose(""),
        "first_error": f"unsupported host architecture {host}: the pipeline runs on x86_64 Linux only",
        "instructions": list(HOST_INSTRUCTIONS),
    }


def target_diagnostics(arch: dict) -> dict:
    """The stop-and-ask diagnostic of a build that produced other code than x86_64 Linux."""
    return {
        **diagnose(""),
        "first_error": (
            f"{arch['unsupported_total']} of {arch['files']} build output(s) are not x86_64 Linux code "
            f"(ELF64, little-endian): {describe_unsupported(arch['unsupported'][0])}"
        ),
        "instructions": list(TARGET_INSTRUCTIONS),
    }


# ---------------------------------------------------------------------------------------------------
# 5c. Semantic compiler flags (report-only; Part A of Tier 2)
# ---------------------------------------------------------------------------------------------------

# Order used for per-compile `semantic_flags` (canonical deterministic ordering across the 7 families).
SEMANTIC_FLAG_ORDER: tuple[str, ...] = (
    "wrapv",
    "no_strict_overflow",
    "unsigned_char",
    "short_enums",
    "pack_struct",
    "short_wchar",
    "unsigned_bitfields",
)
SEMANTIC_CATEGORY_ORDER: dict[str, int] = {"overflow": 0, "signedness": 1, "layout": 2}
# family -> (category, enable_tokens, disable_tokens, canonical_flag, value_prefix)
# All defaults assume -machdep gcc_x86_64 (signed char, signed bitfields, strict signed overflow,
# unpacked structs, 4-byte wchar_t, standard enum width).
SEMANTIC_FLAG_SPECS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...], str, str | None]] = {
    "wrapv": ("overflow", ("-fwrapv",), ("-fno-wrapv",), "-fwrapv", None),
    "no_strict_overflow": ("overflow", ("-fno-strict-overflow",), ("-fstrict-overflow",), "-fno-strict-overflow", None),
    "unsigned_char": (
        "signedness",
        ("-funsigned-char", "-fno-signed-char"),
        ("-fsigned-char", "-fno-unsigned-char"),
        "-funsigned-char",
        None,
    ),
    "short_enums": ("layout", ("-fshort-enums",), ("-fno-short-enums",), "-fshort-enums", None),
    "pack_struct": ("layout", ("-fpack-struct",), ("-fno-pack-struct",), "-fpack-struct", "-fpack-struct="),
    "short_wchar": ("layout", ("-fshort-wchar",), ("-fno-short-wchar",), "-fshort-wchar", None),
    "unsigned_bitfields": (
        "signedness",
        ("-funsigned-bitfields", "-fno-signed-bitfields"),
        ("-fsigned-bitfields", "-fno-unsigned-bitfields"),
        "-funsigned-bitfields",
        None,
    ),
}
_PACK_STRUCT_VAL_RE = re.compile(r"^-fpack-struct=([0-9]+)$")
_PACK_STRUCT_CANON_RE = re.compile(r"^-fpack-struct=[1-9][0-9]*$")
_SEMANTIC_ENABLE_TO_FAMILY: dict[str, tuple[str, str]] = {
    tok: (fam, canon) for fam, (_, enables, _, canon, _) in SEMANTIC_FLAG_SPECS.items() for tok in enables
}
_SEMANTIC_DISABLE_TO_FAMILY: dict[str, str] = {
    tok: fam for fam, (_, _, disables, _, _) in SEMANTIC_FLAG_SPECS.items() for tok in disables
}
_SEMANTIC_CANON_META: dict[str, tuple[str, str]] = {
    canon: (fam, cat) for fam, (cat, _, _, canon, _) in SEMANTIC_FLAG_SPECS.items()
}
_SEMANTIC_FAMILY_RANK: dict[str, int] = {fam: idx for idx, fam in enumerate(SEMANTIC_FLAG_ORDER)}


def extract_semantic_flags(arguments: list[str]) -> list[str]:
    """
    Effective x86_64 semantic compiler flags after left-to-right, last-flag-wins evaluation over a
    compile's expanded argument list (`arguments[1:]`), skipping option operands in `_ARG_OPTS`.
    """
    state: dict[str, str | None] = {}
    i = 1
    while i < len(arguments):
        a = arguments[i]
        if a in _ARG_OPTS and i + 1 < len(arguments):
            i += 2
            continue
        if a in _SEMANTIC_ENABLE_TO_FAMILY:
            fam, canon = _SEMANTIC_ENABLE_TO_FAMILY[a]
            state[fam] = canon
        elif a in _SEMANTIC_DISABLE_TO_FAMILY:
            state[_SEMANTIC_DISABLE_TO_FAMILY[a]] = None
        elif (m := _PACK_STRUCT_VAL_RE.match(a)) is not None:
            align = int(m.group(1))
            state["pack_struct"] = None if align == 0 else f"-fpack-struct={align}"
        i += 1
    return [tok for fam in SEMANTIC_FLAG_ORDER if (tok := state.get(fam)) is not None]


def semantic_flag_meta(flag: str) -> tuple[str, str]:
    """Return `(family, category)` for a canonical semantic flag token, or raise `ValueError`."""
    if flag in _SEMANTIC_CANON_META:
        return _SEMANTIC_CANON_META[flag]
    if _PACK_STRUCT_CANON_RE.match(flag):
        return ("pack_struct", "layout")
    raise ValueError(f"unknown semantic compiler flag: {flag!r}")


def unit_semantic_flags(compiles: Iterable[dict]) -> list[dict[str, Any]]:
    """
    Aggregate effective semantic compiler flags across a link unit's own compiles. Each distinct
    canonical flag becomes one entry with `scope` (`all` when every compile carries it, else
    `partial`) and its sorted unique affected `files`.
    """
    own = list(compiles)
    if not own:
        return []
    by_flag: dict[str, set[str]] = defaultdict(set)
    counts: dict[str, int] = defaultdict(int)
    for c in own:
        flags = c.get("semantic_flags")
        if flags is None:
            flags = extract_semantic_flags(c.get("arguments") or [])
        for flag in dict.fromkeys(flags):
            by_flag[flag].add(c["source"])
            counts[flag] += 1
    out: list[dict[str, Any]] = []
    total = len(own)
    for flag, files in by_flag.items():
        family, category = semantic_flag_meta(flag)
        out.append(
            {
                "flag": flag,
                "family": family,
                "category": category,
                "scope": "all" if counts[flag] == total else "partial",
                "files": sorted(files),
            }
        )
    out.sort(key=lambda e: (SEMANTIC_CATEGORY_ORDER[e["category"]], _SEMANTIC_FAMILY_RANK[e["family"]], e["flag"]))
    return out


# ---------------------------------------------------------------------------------------------------
# 6. Recipe
# ---------------------------------------------------------------------------------------------------


def propose_recipe(tree: Path) -> dict | None:
    """A recipe guessed from the build files at the target root (to confirm with the user)."""
    if (tree / "CMakeLists.txt").is_file():
        command = "cmake -S . -B build && cmake --build build"
    elif (tree / "meson.build").is_file():
        command = "meson setup build && meson compile -C build"
    elif (tree / "configure").is_file():
        command = "./configure && make"
    elif (tree / "configure.ac").is_file() or (tree / "autogen.sh").is_file():
        command = "autoreconf -fi && ./configure && make"
    elif any((tree / n).is_file() for n in ("GNUmakefile", "Makefile", "makefile")):
        command = "make"
    else:
        return None
    return {"command": command, "workdir": ".", "packages": [], "env": {}, "test_command": None}


def load_recipe(args: argparse.Namespace) -> dict | None:
    """The recipe: the recipe file's `build` block, overridden by command-line options."""
    from run_metadata import normalize_build_recipe  # build-recipe validation lives with the metadata

    raw: dict[str, Any] = {}
    if args.recipe_file:
        data = load_json_optional(Path(args.recipe_file), None)
        if isinstance(data, dict) and isinstance(data.get("build"), dict):
            raw = dict(data["build"])
    if args.command:
        raw = {"command": args.command, "origin": "user"}
    if not raw.get("command"):
        return None
    if args.workdir:
        raw["workdir"] = args.workdir
    if args.package:
        raw["packages"] = list(args.package)
    if args.env:
        raw["env"] = dict(item.split("=", 1) for item in args.env)
    if args.test_command:
        raw["test_command"] = args.test_command
    return normalize_build_recipe(raw)


def packages_missing(packages: list[str]) -> list[str]:
    missing = []
    for pkg in packages:
        rc, out, _ = run_tool(["dpkg-query", "-W", "-f=${Status}", pkg])
        if rc != 0 or "install ok installed" not in out:
            missing.append(pkg)
    return missing


# ---------------------------------------------------------------------------------------------------
# 7. The run
# ---------------------------------------------------------------------------------------------------


def copy_target(target: Path, tree: Path) -> int:
    """Copy the read-only target into the scratch tree (no .git, no pipeline output); file count."""
    if tree.exists():
        shutil.rmtree(tree)

    def ignore(directory: str, names: list[str]) -> set[str]:
        skip = {".git"} & set(names)
        for n in names:
            p = Path(directory) / n
            if p.is_dir() and not p.is_symlink() and is_pipeline_output_dir(p):
                skip.add(n)
        return skip

    shutil.copytree(target, tree, symlinks=True, ignore=ignore)
    return sum(len(fs) for _, _, fs in tree.walk())


def run_sandboxed_shell(
    command: str, cwd: Path, scratch: Path, timeout: int, env: dict[str, str], wrap: list[str]
) -> Any:
    """`sh -c command` (optionally under `wrap`, e.g. bear) through sandbox_exec.py: a SandboxResult."""
    import sandbox_exec

    limits = sandbox_exec.Limits(cpu_seconds=timeout, processes=2048, file_size_mb=2048, open_files=4096)
    return sandbox_exec.run_sandboxed(
        [*wrap, "sh", "-c", command], [scratch], timeout, cwd=cwd, limits=limits, extra_env=env
    )


def build_env(recipe: dict, jobs: int) -> dict[str, str]:
    env = {"MAKEFLAGS": f"-j{jobs}", "CMAKE_BUILD_PARALLEL_LEVEL": str(jobs)}
    env.update(recipe.get("env") or {})
    return env


def _probe_error(what: str, rc: int, err: str) -> str:
    """A failed probe as one line: what failed, its exit code and the first line of its stderr."""
    first = next((ln.strip() for ln in err.splitlines() if ln.strip()), "")
    return f"{what} exited {rc}" + (f": {first[:200]}" if first else "")


def compile_symbols(
    entry: dict, tree: str, tmp: Path, index: int
) -> tuple[dict[str, tuple[str, str | None]], str | None]:
    """
    Defined symbols of one compile's object (recompiled into tmp for a compile-and-link command), and
    why the probe failed (None when it ran): an object that defines nothing gives ({}, None).
    """
    cwd = absolute(entry["cwd"], tree)
    if entry["implicit"]:
        obj = tmp / f"implicit-{index}.o"
        src = absolute(entry["source"], tree)
        rc, _, err = run_tool(compile_argv(entry["arguments"], src, str(obj)), cwd=cwd, timeout=300)
        if rc != 0:
            return {}, _probe_error("recompiling the object", rc, err)
    else:
        obj = Path(absolute(entry["object"], tree))
    if not obj.is_file():
        return {}, f"no object file {entry['object']} after the build"
    rc, out, err = run_tool(["nm", "--defined-only", "-l", "--", str(obj)], timeout=TOOL_TIMEOUT_S)
    if rc != 0:
        rc, out, err = run_tool(["nm", "--defined-only", "--", str(obj)], timeout=TOOL_TIMEOUT_S)
    return (parse_nm(out), None) if rc == 0 else ({}, _probe_error("nm", rc, err))


def compile_deps(entry: dict, tree: str) -> tuple[list[str], str | None]:
    """The compiler's dependency list (`-M`) of one compile, and why the probe failed (None when it ran)."""
    cwd = absolute(entry["cwd"], tree)
    src = absolute(entry["source"], tree)
    rc, out, err = run_tool(deps_argv(entry["arguments"], src), cwd=cwd, timeout=300)
    return (parse_make_deps(out, cwd), None) if rc == 0 else ([], _probe_error("the dependency probe (-M)", rc, err))


def function_ids(entry: dict, syms: dict[str, tuple[str, str | None]], tree: str) -> dict[str, dict]:
    """name -> {"id", "global"} for the functions an object defines (`file#name`)."""
    out: dict[str, dict] = {}
    for name, (typ, file) in syms.items():
        if typ not in FUNCTION_TYPES and typ != "t":
            continue
        where = entry["source"]
        if file and file.endswith(".h"):
            rel = tree_rel(absolute(file, absolute(entry["cwd"], tree)), tree)
            if rel:
                where = rel
        out[name] = {"id": f"{where}#{name}", "global": typ in FUNCTION_TYPES}
    return out


def _substitute_destdir(command: str) -> str:
    """Replace `{destdir}` with `$FRAMAC_DESTDIR` respecting POSIX shell quoting context."""
    placeholder = "{destdir}"
    out: list[str] = []
    i = 0
    n = len(command)
    quote: str | None = None
    while i < n:
        ch = command[i]
        if quote is None:
            if ch == "\\" and i + 1 < n:
                out.append(command[i : i + 2])
                i += 2
                continue
            if ch in ("'", '"'):
                quote = ch
                out.append(ch)
                i += 1
                continue
            if command.startswith(placeholder, i):
                out.append('"$FRAMAC_DESTDIR"')
                i += len(placeholder)
                continue
        elif quote == '"':
            if ch == "\\" and i + 1 < n:
                out.append(command[i : i + 2])
                i += 2
                continue
            if ch == '"':
                quote = None
                out.append(ch)
                i += 1
                continue
            if command.startswith(placeholder, i):
                after = command[i + len(placeholder) : i + len(placeholder) + 1]
                out.append("${FRAMAC_DESTDIR}" if after and (after.isalnum() or after == "_") else "$FRAMAC_DESTDIR")
                i += len(placeholder)
                continue
        else:
            if ch == "'":
                quote = None
                out.append(ch)
                i += 1
                continue
            if command.startswith(placeholder, i):
                out.append("'\"$FRAMAC_DESTDIR\"'")
                i += len(placeholder)
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def try_install(tree: Path, scratch: Path, recipe: dict, timeout: int) -> tuple[list[Path], str]:
    """Headers a `make install DESTDIR=` (or `cmake --install`) stages, or ([], why not)."""
    import sandbox_exec

    staging = scratch / "install"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    command = recipe.get("install_command")
    cwd = tree / recipe["workdir"]
    env = dict(recipe.get("env") or {})
    limits = sandbox_exec.Limits(cpu_seconds=timeout, processes=2048, file_size_mb=2048, open_files=4096)
    try:
        if command:
            env["FRAMAC_DESTDIR"] = str(staging)
            res = run_sandboxed_shell(_substitute_destdir(command), cwd, scratch, timeout, env, [])
        else:
            caches = sorted(tree.rglob("CMakeCache.txt"))
            makefile = next((cwd / n for n in ("GNUmakefile", "Makefile", "makefile") if (cwd / n).is_file()), None)
            if caches:
                argv = ["cmake", "--install", str(caches[0].parent.resolve()), "--prefix", str(staging)]
            elif makefile and re.search(r"^install\s*:", makefile.read_text(encoding="utf-8", errors="replace"), re.M):
                argv = ["make", "install", f"DESTDIR={staging}"]
            else:
                return [], "no install target"
            res = sandbox_exec.run_sandboxed(argv, [scratch], timeout, cwd=cwd, limits=limits, extra_env=env)
    except Exception as exc:  # noqa: BLE001 - the fallback must never fail the capture
        return [], f"install failed: {exc}"
    if res.returncode != 0:
        return [], f"install failed (rc={res.returncode})"
    headers = sorted(p for p in staging.rglob("*.h") if p.is_file())
    return headers, "install" if headers else "install staged no header"


def capture(args: argparse.Namespace) -> tuple[dict, int]:
    run_dir = Path.cwd()
    target = Path(args.target)
    scratch = Path(args.scratch)
    tree = scratch / "tree"
    logs = run_dir / "workspace" / "reports" / "build_capture"
    logs.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        "status": STATUS_NEEDS_RECIPE,
        "target": str(target),
        "scratch": {"root": str(scratch), "tree": str(tree)},
        "recipe": None,
        "build": None,
        "diagnostics": None,
        "compiles": [],
        "units": {},
        "entry_points": [],
        "public_headers": None,
        "snapshot": None,
        "test_rule": TEST_RULE,
        "warnings": [],
        "seconds": 0.0,
    }
    # The architecture guard, first half: nothing is copied or built on another machine than x86_64.
    host = host_machine()
    report["architecture"] = {"supported": SUPPORTED_ARCH, "host": host, "rule": ARCH_RULE}
    if host != SUPPORTED_ARCH:
        report["status"] = STATUS_UNSUPPORTED_ARCH
        report["diagnostics"] = host_diagnostics(host)
        return report, EXIT_UNSUPPORTED_ARCH
    recipe = load_recipe(args)
    if recipe is None:
        proposed = propose_recipe(target)
        report["diagnostics"] = {
            **diagnose(""),
            "first_error": "no build recipe recorded (run_metadata.py set-build)",
            "proposed_recipe": proposed,
        }
        return report, EXIT_NEEDS_RECIPE
    report["recipe"] = recipe
    tree_files = copy_target(target, tree)
    build_dir = tree / recipe["workdir"]
    if not build_dir.is_dir():
        report["diagnostics"] = {**diagnose(""), "first_error": f"working directory {recipe['workdir']} not found"}
        return report, EXIT_NEEDS_RECIPE
    missing_pkgs = packages_missing(recipe["packages"])
    events = scratch / "events.jsonl"
    jobs = job_count()
    # A Makefile that is not parallel-safe fails under -j, or stalls (CryptoLib under `bear` without the
    # broker's lease): after a non-zero exit or a timeout, retry once with one job, on a fresh copy, unless
    # the recipe sets the parallelism itself.
    plan = [jobs]
    if jobs > 1 and not {"MAKEFLAGS", "CMAKE_BUILD_PARALLEL_LEVEL"} & set(recipe["env"]):
        plan.append(1)
    attempts: list[dict] = []
    # `plan` always holds at least one job count, so the loop below always sets both.
    res: Any = None
    build_seconds = 0.0
    log = ""
    for n, j in enumerate(plan):
        if n:
            (logs / "build-parallel.log").write_text(log, encoding="utf-8")
            tree_files = copy_target(target, tree)
        events.unlink(missing_ok=True)
        t0 = time.monotonic()
        res = run_sandboxed_shell(
            recipe["command"],
            build_dir,
            scratch,
            args.timeout,
            build_env(recipe, j),
            ["bear", "intercept", "--output", str(events), "--"],
        )
        build_seconds = round(time.monotonic() - t0, 2)
        log = (res.stdout or "") + (res.stderr or "")
        attempts.append(
            {"jobs": j, "returncode": res.returncode, "timed_out": bool(res.timed_out), "seconds": build_seconds}
        )
        if res.returncode == 0 and not res.timed_out:
            break
    if len(attempts) > 1 and res.returncode == 0 and not res.timed_out:
        how = "timed out" if attempts[0]["timed_out"] else "failed"
        report["warnings"].append(
            f"the build {how} with {jobs} jobs and succeeded with one (not parallel-safe); "
            "see workspace/reports/build_capture/build-parallel.log"
        )
    (logs / "build.log").write_text(log, encoding="utf-8")
    if events.is_file():
        shutil.copyfile(events, logs / "events.jsonl")
    execs = read_executions(events)
    report["build"] = {
        "returncode": res.returncode,
        "timed_out": res.timed_out,
        "seconds": build_seconds,
        "jobs": attempts[-1]["jobs"],
        "attempts": attempts,
        "tree_files": tree_files,
        "executions": len(execs),
        "log": "workspace/reports/build_capture/build.log",
        "events": "workspace/reports/build_capture/events.jsonl",
    }
    if res.returncode != 0 or res.timed_out:
        report["diagnostics"] = diagnose(log, missing_pkgs)
        if res.timed_out:
            report["diagnostics"]["first_error"] = f"build timed out after {args.timeout} s"
        else:
            # A Windows checkout's CRLF script fails with a bare `not found`, `Illegal option -` or a
            # shell `Syntax error`; a CRLF configure.ac breaks the generated configure.
            crlf = line_endings.scan_crlf_scripts(tree)
            hint = line_endings.failure_hint("the build command", res.returncode, log, crlf, recipe["command"])
            if hint:
                report["diagnostics"]["crlf_scripts"] = line_endings.summary(crlf)
                report["warnings"].append(hint)
        return report, EXIT_NEEDS_RECIPE
    cap = classify_executions(execs, str(tree))
    vanished = drop_vanished_probes(cap, str(tree))
    if vanished:
        shown = ", ".join(r["output"] for r in vanished[:5]) + (", ..." if len(vanished) > 5 else "")
        report["warnings"].append(
            f"{len(vanished)} build-system probe(s) dropped: their sources and outputs are gone after the build "
            f"(build.vanished_probes): {shown}"
        )
    if cap.get("skipped_compiler_like"):
        for item in cap["skipped_compiler_like"]:
            report["warnings"].append(f"skipped compiler-like executable: {item}")
    if not cap["compiles"]:
        report["diagnostics"] = {
            **diagnose(log, missing_pkgs),
            "first_error": "the build compiled no C file (a prebuilt tree, or a recipe that does not build: "
            "add a clean step or name the build target)",
        }
        return report, EXIT_NEEDS_RECIPE
    # The architecture guard, second half: what the build produced, before anything is derived from it.
    arch = report["architecture"]
    arch.update(check_architecture(cap["compiles"], cap["artifacts"], str(tree)))
    if arch["unsupported"]:
        report["status"] = STATUS_UNSUPPORTED_ARCH
        report["diagnostics"] = target_diagnostics(arch)
        return report, EXIT_UNSUPPORTED_ARCH
    if arch["unknown"]:
        report["warnings"].append(
            f"the architecture of {arch['unknown']} of {arch['files']} build output(s) was not checked (not "
            "found after the build, or LLVM bitcode) and their command lines name no other target than x86_64"
        )
    analyse(report, cap, tree, scratch, recipe, args.timeout, jobs)
    report["status"] = STATUS_OK
    report["seconds"] = round(time.monotonic() - started, 2)
    return report, 0


def includes_setjmp_h(system_deps: list[str]) -> bool:
    """
    Whether a compile's system headers include the libc's `<setjmp.h>`, whose setjmp declaration Frama-C
    rejects (CERT MSC38-C): E-ACSL builds against glibc, so it cannot build that code
    (build_callgraph_dag.route_nonlocal_jumps). The libc's private `bits/setjmp.h` does not count: glibc's
    `<pthread.h>` includes it for `__jmp_buf` and declares `__sigsetjmp`, and E-ACSL builds that.
    """
    return any(
        posixpath.basename(d) == "setjmp.h" and posixpath.basename(posixpath.dirname(d)) != "bits" for d in system_deps
    )


def analyse(report: dict, cap: dict, tree: Path, scratch: Path, recipe: dict, timeout: int, jobs: int) -> None:
    """Units, flags, symbols, entry points and the snapshot of a successful build."""
    t = str(tree)
    compiles: dict[str, dict] = cap["compiles"]
    units = derive_units(cap, t)
    for u in units.values():
        if u.get("installed_as"):
            kept = [p for p in u["installed_as"] if (tree / p).is_file()]
            if kept:
                u["installed_as"] = kept
            else:
                u.pop("installed_as", None)
    tmp = scratch / "tmp"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    entries = sorted(compiles.values(), key=lambda c: c["object"])
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        dep_probes = dict(
            zip([c["object"] for c in entries], pool.map(lambda c: compile_deps(c, t), entries), strict=True)
        )
        sym_probes = dict(
            zip(
                [c["object"] for c in entries],
                pool.map(lambda ic: compile_symbols(ic[1], t, tmp, ic[0]), enumerate(entries)),
                strict=True,
            )
        )
    deps = {o: d for o, (d, _) in dep_probes.items()}
    syms = {o: s for o, (s, _) in sym_probes.items()}
    failed_probes = 0
    for c in entries:
        # Empty `headers`/`defined_functions` mean "compiled to nothing" only when the probe ran:
        # build_callgraph_dag.model_only_functions trusts an empty symbol list only then.
        errors = {"deps": dep_probes[c["object"]][1], "symbols": sym_probes[c["object"]][1]}
        c["probe_errors"] = {k: v for k, v in errors.items() if v}
        failed_probes += bool(c["probe_errors"])
    if failed_probes:
        report["warnings"].append(
            f"{failed_probes} compile(s) whose dependency or symbol probe failed (compiles[].probe_errors): "
            "their headers or defined functions are unknown, not empty"
        )
    system_headers: set[str] = set()
    for c in entries:
        project: list[str] = []
        system: list[str] = []
        for d in deps[c["object"]][1:]:
            r = tree_rel(d, t)
            (project if r is not None else system).append(r if r is not None else d)
        c["headers"] = sorted(set(project))
        c["includes_setjmp_h"] = includes_setjmp_h(system)
        system_headers |= set(system)
    fn_of = {c["object"]: function_ids(c, syms[c["object"]], t) for c in entries}
    main_files = {
        name: info["id"].split("#", 1)[0]
        for name, u in units.items()
        for o in u["objects"]
        if (info := fn_of.get(o, {}).get("main")) and info["global"]
    }
    for name in mark_test_drivers(units, main_files):
        report["warnings"].append(
            f"{name}: a test driver (`main` in {main_files[name]}, its other sources in a non-test unit), marked `test`"
        )
    for c in entries:
        # What the compiler emitted, for the DAG to compare with what Frama-C parsed: code behind a
        # macro the compiler defines and Frama-C does not (`__SSE2__`) is in the build only.
        c["defined_functions"] = sorted({info["id"] for info in fn_of[c["object"]].values()})
    project_headers = sorted({h for c in entries for h in c["headers"] if h.endswith(".h")})
    project_headers = sorted(set(project_headers) | {p.relative_to(tree).as_posix() for p in tree.rglob("*.h")})

    # Public headers (static libraries).
    public: dict[str, Any] = {"method": None, "files": []}
    public_paths: list[Path] = []
    installed_archives: set[str] = set()
    static_units = [n for n, u in units.items() if u["kind"] == "static_lib" and not u["test"]]
    if static_units:
        installed, why = try_install(tree, scratch, recipe, INSTALL_TIMEOUT_S)
        if why in ("install", "install staged no header"):
            staging = scratch / "install"
            if staging.is_dir():
                installed_archives = {p.name for p in staging.rglob("*.a") if p.is_file()}
        if installed:
            public = {"method": "install", "files": [str(p) for p in installed]}
            public_paths = installed
        else:
            src_dirs = source_dirs(compiles.values())
            outside = outside_source_dirs([h for h in project_headers if not posixpath.isabs(h)], src_dirs)
            if outside:
                public = {"method": "outside_source_dirs", "files": outside, "install": why}
            else:
                public = {"method": "consumers", "files": [], "install": why}
            public_paths = [tree / h for h in outside]
    report["public_headers"] = public

    # Entry points.
    declared_in_installed: dict[str, bool] = {}
    for name, u in units.items():
        own = [compiles[o] for o in u["objects"]]
        u["cppflags"] = unit_cppflags(own)
        u["semantic_flags"] = unit_semantic_flags(own)
        if not u["test"] and u["semantic_flags"]:
            total_files = len(u["files"])
            parts = [
                f"{e['flag']} (partial: {len(e['files'])}/{total_files} files)"
                if e["scope"] == "partial"
                else e["flag"]
                for e in u["semantic_flags"]
            ]
            report["warnings"].append(
                f"{name}: built with semantic compiler flag(s) {', '.join(parts)}: "
                "Frama-C (-machdep gcc_x86_64) and Phase 1 builds do not apply them"
            )
        entries_: set[str] = set()
        embedded: set[str] = set()
        exported_data: set[str] = set()
        globals_: dict[str, str] = {}
        for c in own:
            for fname, info in fn_of[c["object"]].items():
                if info["global"]:
                    globals_.setdefault(fname, info["id"])
        if u["kind"] == "executable":
            if "main" in globals_:
                entries_.add(globals_["main"])
            if "main" in globals_ and not u["test"]:
                # A library compiled straight into the executable: its globals declared in project headers.
                main_file = globals_["main"].split("#", 1)[0]
                api = {n: i for n, i in globals_.items() if n != "main" and i.split("#", 1)[0] != main_file}
                headers = sorted({h for c in own for h in c["headers"] if h.endswith(".h")})
                flags = absolute_flags(own[0]["flags"], t) + own[0]["system_flags"] if own else []
                if api and headers:
                    embedded = {api[n] for n in declared_in([tree / h for h in headers], set(api), flags)}
        elif u["kind"] == "shared_lib":
            binary = unit_binary_path(tree, name, u) or (tree / name)
            rc, out, _ = run_tool(["nm", "-D", "--defined-only", "--", str(binary)])
            nm_syms = parse_nm(out) if rc == 0 else {}
            exported = {s for s, (typ, _) in nm_syms.items() if typ in FUNCTION_TYPES}
            entries_ = {i for n, i in globals_.items() if n in exported}
            linked_fns = {
                fname
                for lk in u["links"]
                if lk in units
                for o in units[lk]["objects"]
                if o in fn_of
                for fname, info in fn_of[o].items()
                if info["global"]
            }
            exported_data = {
                s
                for s, (typ, _) in nm_syms.items()
                if typ in DATA_TYPES and s not in globals_ and s not in linked_fns and s not in _LINKER_DATA_SYMBOLS
            }
        elif u["kind"] == "static_lib":
            flags = absolute_flags(own[0]["flags"], t) + own[0]["system_flags"] if own else []
            entries_, warning = static_lib_entries(
                name, globals_, units, compiles, public, public_paths, project_headers, tree, flags
            )
            if public.get("method") == "install":
                declared_in_installed[name] = bool(entries_) and warning is None
            if warning:
                report["warnings"].append(warning)
        u["entry_points"] = sorted(entries_)
        u["embedded_api"] = sorted(embedded)
        if u["kind"] == "executable" and embedded:
            u["embedded_api_source"] = "header_declared_internal"
        u["exported_data_symbols"] = sorted(exported_data)
    for name, u in units.items():
        if not u["test"]:
            u["unit_visibility"] = classify_unit_visibility(
                name,
                u,
                units,
                public,
                declared_in_installed=declared_in_installed.get(name),
                installed_archive=Path(name).name in installed_archives,
                warnings=report["warnings"],
            )
    report["units"] = {n: units[n] for n in sorted(units)}
    report["entry_points"] = sorted({e for u in units.values() if not u["test"] for e in u["entry_points"]})
    for c in entries:
        c.setdefault("semantic_flags", extract_semantic_flags(c.get("arguments") or []))
    report["compiles"] = [
        {
            k: c[k]
            for k in (
                "source",
                "object",
                "cwd",
                "compiler",
                "arguments",
                "flags",
                "system_flags",
                "semantic_flags",
                "headers",
                "includes_setjmp_h",
                "defined_functions",
                "probe_errors",
            )
        }
        for c in entries
    ]
    report["build"]["probes_dropped"] = cap["probes_dropped"]
    report["build"]["vanished_probes"] = cap.get("vanished_probes") or []
    snapshot = Path.cwd() / target_env.SNAPSHOT_REL
    generated = generated_headers(entries, Path(report["target"]))
    gen_sources, gen_deleted = generated_sources(entries, Path(report["target"]), tree)
    report["snapshot"] = build_snapshot(
        snapshot,
        tree,
        units,
        system_headers,
        recipe,
        report["warnings"],
        generated=generated,
        generated_dirs=generated_include_dirs(generated, entries),
        generated_sources=gen_sources,
    )
    if gen_deleted:
        report["snapshot"].setdefault("generated", {})["sources_deleted"] = gen_deleted
        report["warnings"].append(
            f"{len(gen_deleted)} C source(s) the build generated, compiled and then deleted "
            f"({', '.join(gen_deleted[:5])}): the snapshot cannot keep them, so no analysis after Phase 0 "
            "finds them in workspace/work (snapshot.generated.sources_deleted)"
        )
    # The analyses after Phase 0 read workspace/work, not the scratch tree: the generated sources go there.
    gen_install = target_env.install_generated_sources(snapshot.parent, snapshot)
    if gen_install["annotated"]:
        report["warnings"].append(
            "generated source(s) with ACSL merged in workspace/work kept as they are, not replaced by this "
            f"capture's copy: {', '.join(gen_install['annotated'])}"
        )


def build_snapshot(
    snapshot: Path,
    tree: Path,
    units: dict,
    system_headers: set[str],
    recipe: dict,
    warnings: list[str],
    generated: list[str] | None = None,
    generated_dirs: list[str] | None = None,
    generated_sources: list[str] | None = None,
) -> dict:
    """
    Headers, libraries and their shared dependencies outside the project and libc, copied with a digest
    to the run's snapshot (<run>/workspace/snapshot): every container of the run mounts the run
    directory, so the analysis image finds them there (scripts/target_env.py). The headers and C sources
    the build generated in the tree (`generated`, `generated_sources`, tree-relative) go with them: the
    analyses read the target, not the scratch tree, and would miss `config.h` and `objs/ngx_modules.c`.
    """
    t = str(tree)
    libs: dict[str, str] = {}  # path -> how it was found
    for name, u in units.items():
        for ext in u["external_libs"]:
            path = resolve_link_lib(ext["ref"], ext["libdirs"], u.get("compiler"))
            if path:
                libs.setdefault(path, "link")
                real = os.path.realpath(path)
                if real != path:
                    libs.setdefault(real, "link")
            else:
                warnings.append(f"{name}: {ext['ref']} not resolved")
    rc, out, _ = run_tool(["ldconfig", "-p"])
    ldconfig = parse_ldconfig(out) if rc == 0 else {}
    starts = [
        bin_path
        for n, u in units.items()
        if u["kind"] in ("executable", "shared_lib") and (bin_path := unit_binary_path(tree, n, u)) is not None
    ]
    starts += [Path(p) for p in libs if _SHARED_RE.search(p)]
    for _, paths in shared_closure(starts, ldconfig).items():
        for p in paths:
            if tree_rel(p, t) is None:
                libs.setdefault(p, "needed")
    extra = [p for p in recipe.get("snapshot_extra") or []]
    extra_files: list[str] = []
    for p in extra:
        if os.path.isdir(p):
            extra_files += [str(f) for f in Path(p).rglob("*") if f.is_file()]
        elif os.path.isfile(p):
            extra_files.append(p)
        else:
            warnings.append(f"snapshot_extra: {p} not found")
    classes = classify_system_paths(set(system_headers) | set(libs))
    headers = [
        {"path": p, "package": classes[p]["package"], "class": classes[p]["class"]} for p in sorted(system_headers)
    ]
    libraries = [
        {"path": p, "package": classes[p]["package"], "class": classes[p]["class"], "via": how}
        for p, how in sorted(libs.items())
    ]
    exported = {e["path"]: e for e in headers + libraries if e["class"] in ("package", "unowned")}
    exported.update({p: {"path": p} for p in extra_files})
    outside = any(h["class"] == "libc" and not under_system_dir(posixpath.normpath(h["path"])) for h in headers)
    gaps = framac_libc_gaps(headers, system_dir_links() if outside else {})
    gap_sources = {g["source"] for g in gaps.values()}
    summary = export_snapshot(
        snapshot,
        exported,
        {h: tree / h for h in generated or []},
        generated_dirs,
        libc={p: Path(g["source"]) for p, g in gaps.items()},
        # Only when the build generated some: an export without them is the call it always was.
        **({"sources": {s: tree / s for s in generated_sources}} if generated_sources else {}),
    )
    result: dict[str, Any] = {
        "root": (snapshot / "root").as_posix(),
        "digest": summary["digest"],
        "files": summary["files"],
        "headers": [h for h in headers if h["class"] in ("package", "unowned")],
        "libraries": [lib for lib in libraries if lib["class"] in ("package", "unowned")],
        "excluded": {
            "libc_headers": sum(
                1 for h in headers if h["class"] == "libc" and posixpath.normpath(h["path"]) not in gap_sources
            ),
            "toolchain_headers": sum(1 for h in headers if h["class"] == "toolchain"),
            "libc_or_toolchain_libraries": sum(1 for lib in libraries if lib["class"] in ("libc", "toolchain")),
        },
        "packages": sorted({e["package"] for e in exported.values() if e.get("package")}),
        "extra": extra,
    }
    if summary["generated"] or summary.get("generated_sources"):
        result["generated"] = {"headers": sorted(generated or []), "include_dirs": list(generated_dirs or [])}
        if summary.get("generated_sources"):
            result["generated"]["sources"] = sorted(generated_sources or [])
    if gaps:
        result["framac_libc_gaps"] = [
            {"path": p, "package": gaps[p]["package"]}
            | ({"source": gaps[p]["source"]} if gaps[p]["source"] != p else {})
            for p in sorted(gaps)
        ]
    return result


# ---------------------------------------------------------------------------------------------------
# 8. Report, checkpoint, CLI
# ---------------------------------------------------------------------------------------------------


def validate_report(report: dict) -> list[str]:
    from minischema import Validator, load_schema

    here = Path(__file__).resolve().parent
    for cand in (here.parent / "schemas", Path("/opt/framac-pipeline/schemas")):
        path = cand / "build_capture.schema.json"
        if path.is_file():
            return Validator(load_schema(path)).errors(report)
    return ["schemas/build_capture.schema.json not found"]


def record_checkpoint(state: Path, report: dict) -> None:
    import checkpoint

    if report["status"] in BLOCKING_STATUSES:
        diag = report.get("diagnostics") or {}
        checkpoint.mark_blocked(
            state,
            report["status"],
            {"report": "workspace/reports/build_capture.json", "first_error": diag.get("first_error")},
        )
    else:
        for status in BLOCKING_STATUSES:
            checkpoint.clear_blocked(state, status)


def cmd_run(args: argparse.Namespace) -> int:
    try:
        report, code = capture(args)
    except Exception as exc:  # noqa: BLE001 - recorded as a status, never a traceback without a report
        report = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": utc_now(),
            "status": "error",
            "target": str(args.target),
            "error": f"{type(exc).__name__}: {exc}",
            "warnings": [],
        }
        code = 1
    errors = validate_report(report)
    if errors:
        report.setdefault("warnings", []).append("report does not match its schema: " + "; ".join(errors[:5]))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(out, report)
    if args.state and report.get("status") in (STATUS_OK, *BLOCKING_STATUSES):
        record_checkpoint(Path(args.state), report)
    summary: dict[str, Any] = {"status": report["status"], "report": str(out)}
    if report.get("status") == STATUS_OK:
        summary["units"] = {n: [u["kind"], len(u["files"]), u["test"]] for n, u in report["units"].items()}
        summary["snapshot_digest"] = (report.get("snapshot") or {}).get("digest")
        summary["seconds"] = report.get("seconds")
        sem_summary = {
            n: [e["flag"] for e in u["semantic_flags"]]
            for n, u in report["units"].items()
            if not u["test"] and u.get("semantic_flags")
        }
        if sem_summary:
            summary["semantic_flags"] = sem_summary
    elif report.get("diagnostics"):
        d = report["diagnostics"]
        summary.update(
            {k: d.get(k) for k in ("first_error", "missing_headers", "candidate_packages", "packages_not_installed")}
        )
        if d.get("proposed_recipe"):
            summary["proposed_recipe"] = d["proposed_recipe"]
        if report.get("status") == STATUS_UNSUPPORTED_ARCH:
            arch = report.get("architecture") or {}
            summary = {
                "status": report["status"],
                "report": str(out),
                "first_error": d.get("first_error"),
                "host": arch.get("host"),
                "unsupported": [describe_unsupported(e) for e in (arch.get("unsupported") or [])[:5]],
                "instructions": d.get("instructions") or [],
            }
    else:
        summary["error"] = report.get("error")
    print(json.dumps(summary, indent=1))
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture the target's build (Phase 0 build capture).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="Run the build recipe under bear and write the capture report")
    p.add_argument("--target", default="/target")
    p.add_argument("--scratch", default="/framac-scratch", help="the run's scratch volume")
    p.add_argument("--out", default="workspace/reports/build_capture.json")
    p.add_argument("--state", default="state", help="checkpoint directory ('' to leave it alone)")
    p.add_argument("--recipe-file", default="run-metadata.json", help="JSON file with a `build` block")
    p.add_argument("--command", default=None, help="build command (overrides the recipe file)")
    p.add_argument("--workdir", default=None)
    p.add_argument("--env", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("--package", action="append", default=[])
    p.add_argument("--test-command", default=None)
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S)
    q = sub.add_parser("propose", help="Print a recipe guessed from the build files")
    q.add_argument("--target", default="/target")
    args = parser.parse_args(argv)
    if args.cmd == "propose":
        print(json.dumps({"proposed_recipe": propose_recipe(Path(args.target))}, indent=1))
        return 0
    return cmd_run(args)


if __name__ == "__main__":
    sys.exit(main())
