#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

CAMELEER_ML="${ROOT_DIR}/cameleer/ival_core.ml"
ROCQ_SHIM_ML="${ROOT_DIR}/rocq/zarith_shim.ml"
ROCQ_EXTRACTED_DIR="${ROOT_DIR}/rocq/extracted"
ROCQ_ML="${ROCQ_EXTRACTED_DIR}/ival_core_rocq.ml"
ROCQ_API_ML="${ROCQ_EXTRACTED_DIR}/ival_core_rocq_api.ml"
DIFF_PROBE_ML="${SCRIPT_DIR}/diff_probe.ml"
C99_ORACLE_C="${SCRIPT_DIR}/c99_oracle.c"

OUT_FILE="${DIFF_OUT:-${SCRIPT_DIR}/diff_report.json}"
export DIFF_OUT="${OUT_FILE}"
export DIFF_SEED="${DIFF_SEED:-42}"
export DIFF_RANDOM_CASES="${DIFF_RANDOM_CASES:-200}"

for required in "${CAMELEER_ML}" "${ROCQ_SHIM_ML}" "${ROCQ_ML}" "${DIFF_PROBE_ML}" "${C99_ORACLE_C}"; do
  if [[ ! -f "${required}" ]]; then
    echo "ERROR: required file missing: ${required}" >&2
    exit 2
  fi
done

BUILD_DIR="$(mktemp -d /tmp/ival_diff_build.XXXXXX)"
trap 'rm -rf "${BUILD_DIR}"' EXIT

echo "[diff] Building & running C99 ground-truth oracle (gcc + clang, -O2 and -O0)..."
gcc -std=c99 -O2 -Wall -Wextra -Werror "${C99_ORACLE_C}" -o "${BUILD_DIR}/c99_gcc_O2"
gcc -std=c99 -O0 -Wall -Wextra -Werror "${C99_ORACLE_C}" -o "${BUILD_DIR}/c99_gcc_O0"
clang -std=c99 -O2 -Wall -Wextra -Werror "${C99_ORACLE_C}" -o "${BUILD_DIR}/c99_clang_O2"
clang -std=c99 -O0 -Wall -Wextra -Werror "${C99_ORACLE_C}" -o "${BUILD_DIR}/c99_clang_O0"

"${BUILD_DIR}/c99_gcc_O2" > "${BUILD_DIR}/c99_gcc_O2.txt"
"${BUILD_DIR}/c99_gcc_O0" > "${BUILD_DIR}/c99_gcc_O0.txt"
"${BUILD_DIR}/c99_clang_O2" > "${BUILD_DIR}/c99_clang_O2.txt"
"${BUILD_DIR}/c99_clang_O0" > "${BUILD_DIR}/c99_clang_O0.txt"

cmp "${BUILD_DIR}/c99_gcc_O2.txt" "${BUILD_DIR}/c99_gcc_O0.txt"
cmp "${BUILD_DIR}/c99_gcc_O2.txt" "${BUILD_DIR}/c99_clang_O2.txt"
cmp "${BUILD_DIR}/c99_gcc_O2.txt" "${BUILD_DIR}/c99_clang_O0.txt"
echo "[diff] C99 oracle: gcc (-O2/-O0) and clang (-O2/-O0) agree bit-for-bit on $(wc -l < "${BUILD_DIR}/c99_gcc_O2.txt") records."
export C99_ORACLE_FILE="${BUILD_DIR}/c99_gcc_O2.txt"

cp "${CAMELEER_ML}" "${BUILD_DIR}/ival_core.ml"
cp "${ROCQ_SHIM_ML}" "${BUILD_DIR}/zarith_shim.ml"
cp "${ROCQ_ML}" "${BUILD_DIR}/ival_core_rocq.ml"
if [[ -f "${ROCQ_EXTRACTED_DIR}/ival_core_rocq.mli" ]]; then
  cp "${ROCQ_EXTRACTED_DIR}/ival_core_rocq.mli" "${BUILD_DIR}/ival_core_rocq.mli"
fi
if [[ -f "${ROCQ_API_ML}" ]]; then
  cp "${ROCQ_API_ML}" "${BUILD_DIR}/ival_core_rocq_api.ml"
  if [[ -f "${ROCQ_EXTRACTED_DIR}/ival_core_rocq_api.mli" ]]; then
    cp "${ROCQ_EXTRACTED_DIR}/ival_core_rocq_api.mli" "${BUILD_DIR}/ival_core_rocq_api.mli"
  fi
  printf 'include Ival_core_rocq_api\n' > "${BUILD_DIR}/track_b_entry.ml"
else
  printf 'include Ival_core_rocq\n' > "${BUILD_DIR}/track_b_entry.ml"
fi
cp "${DIFF_PROBE_ML}" "${BUILD_DIR}/diff_probe.ml"

echo "[diff] Compiling Track A (Cameleer), Track B (Rocq), and diff_probe.ml against OCaml $(ocamlopt -version)..."

CMX_LIST=()

# 1. Track A (Cameleer verified OCaml)
ocamlfind ocamlopt -package zarith -I "${BUILD_DIR}" -c "${BUILD_DIR}/ival_core.ml"
CMX_LIST+=("${BUILD_DIR}/ival_core.cmx")

# 2. Track B (Rocq extracted OCaml + Zarith shim)
ocamlfind ocamlopt -package zarith -I "${BUILD_DIR}" -c "${BUILD_DIR}/zarith_shim.ml"
CMX_LIST+=("${BUILD_DIR}/zarith_shim.cmx")

if [[ -f "${BUILD_DIR}/ival_core_rocq.mli" ]]; then
  ocamlfind ocamlopt -package zarith -I "${BUILD_DIR}" -c "${BUILD_DIR}/ival_core_rocq.mli"
fi
ocamlfind ocamlopt -package zarith -I "${BUILD_DIR}" -c "${BUILD_DIR}/ival_core_rocq.ml"
CMX_LIST+=("${BUILD_DIR}/ival_core_rocq.cmx")

if [[ -f "${BUILD_DIR}/ival_core_rocq_api.ml" ]]; then
  if [[ -f "${BUILD_DIR}/ival_core_rocq_api.mli" ]]; then
    ocamlfind ocamlopt -package zarith -I "${BUILD_DIR}" -c "${BUILD_DIR}/ival_core_rocq_api.mli"
  fi
  ocamlfind ocamlopt -package zarith -I "${BUILD_DIR}" -c "${BUILD_DIR}/ival_core_rocq_api.ml"
  CMX_LIST+=("${BUILD_DIR}/ival_core_rocq_api.cmx")
fi

ocamlfind ocamlopt -package zarith -I "${BUILD_DIR}" -c "${BUILD_DIR}/track_b_entry.ml"
CMX_LIST+=("${BUILD_DIR}/track_b_entry.cmx")

# 3. Differential probe against live Frama-C 34.0~beta kernel
ocamlfind ocamlopt -package frama-c.kernel,zarith,unix -I "${BUILD_DIR}" -c "${BUILD_DIR}/diff_probe.ml"
CMX_LIST+=("${BUILD_DIR}/diff_probe.cmx")

# 4. Link shared plugin
ocamlfind ocamlopt -package frama-c.kernel,zarith,unix -shared "${CMX_LIST[@]}" -o "${BUILD_DIR}/diff_probe.cmxs"

echo "[diff] Running differential probe inside Frama-C ($(frama-c -version))..."
mkdir -p "$(dirname "${OUT_FILE}")"
frama-c -no-autoload-plugins -load-module "${BUILD_DIR}/diff_probe.cmxs"
echo "[diff] Report written to ${OUT_FILE}"
