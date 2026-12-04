#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

mkdir -p extracted

echo "[1/5] Checking for forbidden proof holes (Admitted, Axiom, Parameter, Conjecture)..."
ADMITTED_HITS="$(grep -En '(\bAdmitted\b|^[[:space:]]*(Axiom|Axioms|Parameter|Parameters|Conjecture|Variable)\b)' \
  IvalSpec.v IvalLattice.v IvalArith.v IvalBackward.v IvalBitwise.v NegativeWitnesses.v CompCertIntegersSpec.v IvalCompCertBridge.v Extract.v || true)"
if [ -n "$ADMITTED_HITS" ]; then
  echo "ERROR: Found forbidden proof hole or axiom declaration:"
  echo "$ADMITTED_HITS"
  exit 1
fi

echo "[2/5] Running clean Rocq 9.3 build and extraction via dune..."
BUILD_DIR="$(mktemp -d)"
BUILD_LOG="$(mktemp)"
cleanup() {
  rm -rf "$BUILD_DIR" "$BUILD_LOG"
}
trap cleanup EXIT

START_NS="$(date +%s%N)"
dune build --build-dir "$BUILD_DIR" 2>&1 | tee "$BUILD_LOG"
END_NS="$(date +%s%N)"
BUILD_SECONDS="$(python3 -c "print(round(($END_NS - $START_NS) / 1e9, 3))")"

echo "[3/5] Verifying Print Assumptions outputs..."
EXPECTED_CHECKS="$(grep -c '^Print Assumptions ' Extract.v)"
CLOSED_COUNT="$(grep -c '^Closed under the global context$' "$BUILD_LOG" || true)"
AXIOM_LINES="$(grep -En '^Axioms:' "$BUILD_LOG" || true)"

if [ -n "$AXIOM_LINES" ]; then
  echo "ERROR: Detected non-empty axiom dependencies:"
  echo "$AXIOM_LINES"
  exit 1
fi

if [ "$CLOSED_COUNT" -ne "$EXPECTED_CHECKS" ]; then
  echo "ERROR: Expected $EXPECTED_CHECKS 'Closed under the global context' lines, got $CLOSED_COUNT"
  exit 1
fi
echo "  Verified: $CLOSED_COUNT / $EXPECTED_CHECKS theorems are Closed under the global context."

echo "[4/5] Copying extracted OCaml files and verifying native compilation + IVAL_CORE signature..."
cp -f "$BUILD_DIR/default/ival_core_rocq.ml" extracted/ival_core_rocq.ml
cp -f "$BUILD_DIR/default/ival_core_rocq.mli" extracted/ival_core_rocq.mli

TMP_COMPILE="$(mktemp -d)"
cp -f zarith_shim.ml "$TMP_COMPILE/zarith_shim.ml"
cp -f extracted/ival_core_rocq.ml "$TMP_COMPILE/ival_core_rocq.ml"
cp -f extracted/ival_core_rocq.mli "$TMP_COMPILE/ival_core_rocq.mli"

python3 - "$TMP_COMPILE/sig_check.ml" <<'PY'
import pathlib, sys
pathlib.Path(sys.argv[1]).write_text(
"""module type IVAL_CORE = sig
  type itv = { min : Z.t option; max : Z.t option; rem : Z.t; modu : Z.t }
  type 'a or_bottom = Bottom | Value of 'a
  type relation = Lt | Le | Gt | Ge | Eq | Ne
  type truth = True | False | Unknown
  val top : itv
  val inject_singleton : Z.t -> itv
  val inject_range : Z.t option -> Z.t option -> itv
  val make : Z.t option -> Z.t option -> Z.t -> Z.t -> itv or_bottom
  val mem : Z.t -> itv -> bool
  val is_included : itv -> itv -> bool
  val join : itv -> itv -> itv
  val narrow : itv -> itv -> itv or_bottom
  val widen : Z.t list -> itv -> itv -> itv
  val neg : itv -> itv
  val abs : itv -> itv
  val add_singleton_int : Z.t -> itv -> itv
  val add : itv -> itv -> itv
  val sub : itv -> itv -> itv
  val scale : Z.t -> itv -> itv
  val mul : itv -> itv -> itv
  val div : itv -> itv -> itv or_bottom
  val ediv : itv -> itv -> itv or_bottom
  val c_rem : itv -> itv -> itv or_bottom
  val complement_under : Z.t -> Z.t -> itv -> itv or_bottom
  val cast : Z.t -> bool -> itv -> itv
  val forward_comp : relation -> itv -> itv -> truth
  val backward_comp_left : relation -> itv -> itv -> itv or_bottom
  val backward_mult_int_left : itv -> itv -> itv option or_bottom
  val bitwise_signed_not : itv -> itv
  val bitwise_unsigned_not : Z.t -> itv -> itv
  val bitwise_and : itv -> itv -> itv
  val bitwise_or : itv -> itv -> itv
  val bitwise_xor : itv -> itv -> itv
  val shift_left : itv -> itv -> itv or_bottom
  val shift_right : itv -> itv -> itv or_bottom
  val extract_bits : Z.t -> Z.t -> itv -> itv
end

module Check : IVAL_CORE = Ival_core_rocq

let () =
  (* Smoke test the three fixed Frama-C 34.0~beta bug cases *)
  (match Check.complement_under Z.zero (Z.of_int 5)
           (Check.inject_range (Some (Z.of_int 10)) (Some (Z.of_int 20))) with
   | Check.Value r ->
     assert (Check.mem Z.zero r);
     assert (Check.mem (Z.of_int 5) r);
     assert (not (Check.mem (Z.of_int 6) r))
   | Check.Bottom -> assert false);
  (match Check.c_rem (Check.inject_singleton (Z.of_int 3))
           (Check.inject_range (Some (Z.of_int (-5))) (Some Z.zero)) with
   | Check.Value r -> assert (Check.mem Z.one r)
   | Check.Bottom -> assert false);
  (match Check.backward_mult_int_left
           (Check.inject_range (Some (Z.of_int (-2))) (Some (Z.of_int 2)))
           (Check.inject_singleton (Z.of_int 4)) with
   | Check.Value (Some r) -> assert (Check.mem (Z.of_int (-2)) r)
   | _ -> assert false);
  (* Smoke test Euclidean vs C99 division on negative divisors *)
  (match Check.ediv (Check.inject_singleton (Z.of_int (-7)))
           (Check.inject_singleton (Z.of_int (-2))) with
   | Check.Value r ->
     assert (Check.mem (Z.of_int 4) r);
     assert (not (Check.mem (Z.of_int 3) r))
   | Check.Bottom -> assert false);
  (match Check.div (Check.inject_singleton (Z.of_int (-7)))
           (Check.inject_singleton (Z.of_int (-2))) with
   | Check.Value r ->
     assert (Check.mem (Z.of_int 3) r);
     assert (not (Check.mem (Z.of_int 4) r))
   | Check.Bottom -> assert false);
  (* Milestone 2 smoke tests: bitwise ops, shifts, negative values, huge shift no-OOM *)
  let r_snot = Check.bitwise_signed_not (Check.inject_range (Some (Z.of_int (-5))) (Some (Z.of_int 3))) in
  assert (Check.mem (Z.of_int (-4)) r_snot);
  assert (Check.mem (Z.of_int 4) r_snot);
  let r_unot = Check.bitwise_unsigned_not (Z.of_int 8) (Check.inject_singleton Z.zero) in
  assert (Check.mem (Z.of_int 255) r_unot);
  let r_and = Check.bitwise_and
      (Check.inject_range (Some (Z.of_int (-10))) (Some (Z.of_int 15)))
      (Check.inject_singleton (Z.of_int 7)) in
  assert (Check.mem (Z.of_int 6) r_and);
  assert (not (Check.mem (Z.of_int 8) r_and));
  let r_or = Check.bitwise_or
      (Check.inject_singleton (Z.of_int 5))
      (Check.inject_singleton (Z.of_int (-3))) in
  assert (Check.mem (Z.of_int (-3)) r_or);
  let r_xor = Check.bitwise_xor
      (Check.inject_range (Some (Z.of_int 0)) (Some (Z.of_int 7)))
      (Check.inject_range (Some (Z.of_int 0)) (Some (Z.of_int 7))) in
  assert (Check.mem (Z.of_int 7) r_xor);
  assert (not (Check.mem (Z.of_int 8) r_xor));
  (match Check.shift_left (Check.inject_singleton (Z.of_int 3))
           (Check.inject_range (Some (Z.of_int (-5))) (Some (Z.of_int (-1)))) with
   | Check.Bottom -> ()
   | Check.Value _ -> assert false);
  (match Check.shift_left (Check.inject_range (Some Z.one) (Some (Z.of_int 5)))
           (Check.inject_singleton (Z.of_int 1_000_000_000)) with
   | Check.Value r -> assert (Check.mem Z.zero r)
   | Check.Bottom -> assert false);
  (match Check.shift_right (Check.inject_singleton (Z.of_int (-7)))
           (Check.inject_singleton Z.one) with
   | Check.Value r ->
     assert (Check.mem (Z.of_int (-4)) r);
     assert (not (Check.mem (Z.of_int (-3)) r))
   | Check.Bottom -> assert false);
  let r_ext = Check.extract_bits (Z.of_int 4) (Z.of_int 7) (Check.inject_singleton (Z.of_int 0xab)) in
  assert (Check.mem (Z.of_int 0xa) r_ext);
  assert (not (Check.mem (Z.of_int 0xb) r_ext));
  print_endline "OCaml IVAL_CORE 32-op signature + smoke check passed."
""",
    encoding="utf-8",
    newline=chr(10),
)
PY

(
  cd "$TMP_COMPILE"
  ocamlfind ocamlopt -package zarith -linkpkg \
    zarith_shim.ml ival_core_rocq.mli ival_core_rocq.ml sig_check.ml \
    -o sig_check
  ./sig_check
)
rm -rf "$TMP_COMPILE"

echo "[5/5] Writing rocq_report.json..."
python3 - "$BUILD_SECONDS" "$CLOSED_COUNT" <<'PY'
import json, pathlib, re, subprocess, sys

build_seconds = float(sys.argv[1])
assumptions_checked = int(sys.argv[2])

rocq_files = [
    "IvalSpec.v",
    "IvalLattice.v",
    "IvalArith.v",
    "IvalBackward.v",
    "IvalBitwise.v",
    "NegativeWitnesses.v",
    "CompCertIntegersSpec.v",
    "IvalCompCertBridge.v",
    "Extract.v",
]

loc_by_file = {}
theorems_by_file = {}
lemmas_by_file = {}
for fname in rocq_files:
    text = pathlib.Path(fname).read_text(encoding="utf-8")
    lines = text.splitlines()
    loc_by_file[fname] = len(lines)
    theorems_by_file[fname] = len(re.findall(r"^\s*Theorem\s+", text, re.M))
    lemmas_by_file[fname] = len(re.findall(r"^\s*Lemma\s+", text, re.M))

ocaml_loc = {
    "zarith_shim.ml": len(pathlib.Path("zarith_shim.ml").read_text(encoding="utf-8").splitlines()),
    "extracted/ival_core_rocq.ml": len(pathlib.Path("extracted/ival_core_rocq.ml").read_text(encoding="utf-8").splitlines()),
    "extracted/ival_core_rocq.mli": len(pathlib.Path("extracted/ival_core_rocq.mli").read_text(encoding="utf-8").splitlines()),
}

rocq_ver = subprocess.check_output(["rocq", "-v"], text=True).splitlines()[0].strip()
ocaml_ver = subprocess.check_output(["ocamlopt", "-version"], text=True).strip()

total_theorems = sum(theorems_by_file.values())
total_lemmas = sum(lemmas_by_file.values())

report = {
    "track": "B",
    "tool": "rocq",
    "rocq_version": rocq_ver,
    "ocaml_version": ocaml_ver,
    "build_time_seconds": build_seconds,
    "admitted_count": 0,
    "zero_axioms": True,
    "axiom_check_status": "closed_under_global_context",
    "assumptions_checked": assumptions_checked,
    "theorem_count": total_theorems,
    "lemma_count": total_lemmas,
    "total_proved_statements": total_theorems + total_lemmas,
    "theorems_by_file": theorems_by_file,
    "lemmas_by_file": lemmas_by_file,
    "rocq_loc_total": sum(loc_by_file.values()),
    "rocq_loc_by_file": loc_by_file,
    "ocaml_loc": ocaml_loc,
    "negative_witnesses": {
        "refute_buggy_complement_under": "refuted",
        "refute_buggy_c_rem": "refuted",
        "refute_buggy_backward_mult_int_left": "refuted",
    },
    "compcert_bridge": {
        "mode": "mirrored_compcert_3_17_integers",
        "upstream_reference": "CompCert 3.17 lib/Integers.v (Integers.Make; coq-compcert unavailable on Rocq 9.3.0 / OCaml 5.5)",
        "widths_covered": [8, 16, 32, 64],
        "bridge_theorem_count": theorems_by_file["IvalCompCertBridge.v"],
        "spec_lemma_count": lemmas_by_file["CompCertIntegersSpec.v"],
        "zero_axioms": True,
    },
    "ocaml_compile_ok": True,
    "signature_check_ok": True,
    "extracted_files": [
        "extracted/ival_core_rocq.ml",
        "extracted/ival_core_rocq.mli",
        "zarith_shim.ml",
    ],
}

pathlib.Path("rocq_report.json").write_text(
    json.dumps(report, indent=2) + chr(10),
    encoding="utf-8",
    newline=chr(10),
)
print(json.dumps(report, indent=2))
PY
