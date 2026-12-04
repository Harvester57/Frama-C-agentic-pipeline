(* Audited GOSPEL specification of the Zarith [Z] module subset used by [Ival_core].
   Every [val] declaration matches Zarith 1.14's [z.mli] signature and mathematical
   semantics over unbounded integers.

   Division conventions (audited against Zarith 1.14 z.mli and GMP):
   - [Z.div] / [Z.rem]: C99 / ComputerDivision, truncating toward zero:
       a = b * cdiv_z a b + crem_z a b,
       |crem_z a b| < |b|,
       (a >= 0 -> crem_z a b >= 0) /\ (a <= 0 -> crem_z a b <= 0).
     Why3's [int.ComputerDivision] operators [/] and [mod] match this directly.
   - [Z.ediv] / [Z.erem] / [Z.ediv_rem]: Euclidean division with non-negative remainder
     for ALL nonzero divisors b (both b > 0 and b < 0):
       a = b * ediv_z a b + erem_z a b,
       0 <= erem_z a b < |b|.
     Defined constructively from ComputerDivision below (zero division axioms).
*)

module Z : sig
  type t = int

  (*@ function cdiv_z (a b: int) : int = div a b *)

  (*@ function crem_z (a b: int) : int = mod a b *)

  (*@ function ediv_z (a b: int) : int =
        let q = div a b in
        let r = mod a b in
        if r >= 0 then q
        else if b > 0 then q - 1
        else q + 1 *)

  (*@ function erem_z (a b: int) : int =
        let r = mod a b in
        if r >= 0 then r
        else if b > 0 then r + b
        else r - b *)

  (*@ predicate divides (d n: int) =
        if d = 0 then n = 0 else erem_z n d = 0 *)

  (*@ function gcd_z (a b: int) : int *)

  (*@ axiom gcd_nonneg: forall a b: int. gcd_z a b >= 0 *)

  (*@ axiom gcd_pos: forall a b: int. (a <> 0 \/ b <> 0) -> gcd_z a b >= 1 *)

  (*@ axiom gcd_zero_r: forall a: int. gcd_z a 0 = if a >= 0 then a else -a *)

  (*@ axiom gcd_zero_l: forall b: int. gcd_z 0 b = if b >= 0 then b else -b *)

  (*@ axiom gcd_divides_l: forall a b: int.
        gcd_z a b >= 1 -> erem_z a (gcd_z a b) = 0 *)

  (*@ axiom gcd_divides_r: forall a b: int.
        gcd_z a b >= 1 -> erem_z b (gcd_z a b) = 0 *)

  (*@ axiom gcd_le_l: forall a b: int. a >= 1 -> gcd_z a b <= a *)

  (*@ axiom gcd_le_r: forall a b: int. b >= 1 -> gcd_z a b <= b *)

  (*@ function lcm_z (a b: int) : int =
        if a = 0 || b = 0 then 0 else abs (ediv_z (a * b) (gcd_z a b)) *)

  val[@logic] zero : t
  (*@ axiom zero_def: zero = 0 *)

  val[@logic] one : t
  (*@ axiom one_def: one = 1 *)

  val[@logic] minus_one : t
  (*@ axiom minus_one_def: minus_one = -1 *)

  val succ : t -> t
  (*@ r = succ x
        ensures r = x + 1 *)

  val pred : t -> t
  (*@ r = pred x
        ensures r = x - 1 *)

  val abs : t -> t
  (*@ r = abs x
        ensures r = if x >= 0 then x else -x *)

  val neg : t -> t
  (*@ r = neg x
        ensures r = -x *)

  val add : t -> t -> t
  (*@ r = add x y
        ensures r = x + y *)

  val sub : t -> t -> t
  (*@ r = sub x y
        ensures r = x - y *)

  val mul : t -> t -> t
  (*@ r = mul x y
        ensures r = x * y *)

  val div : t -> t -> t
  (*@ r = div a b
        requires b <> 0
        ensures  r = cdiv_z a b *)

  val rem : t -> t -> t
  (*@ r = rem a b
        requires b <> 0
        ensures  r = crem_z a b *)

  val ediv : t -> t -> t
  (*@ r = ediv a b
        requires b <> 0
        ensures  r = ediv_z a b *)

  val erem : t -> t -> t
  (*@ r = erem a b
        requires b <> 0
        ensures  r = erem_z a b *)

  val ediv_rem : t -> t -> t * t
  (*@ q, r = ediv_rem a b
        requires b <> 0
        ensures  q = ediv_z a b /\ r = erem_z a b *)

  val equal : t -> t -> bool
  (*@ r = equal x y
        ensures r <-> x = y *)

  val leq : t -> t -> bool
  (*@ r = leq x y
        ensures r <-> x <= y *)

  val geq : t -> t -> bool
  (*@ r = geq x y
        ensures r <-> x >= y *)

  val lt : t -> t -> bool
  (*@ r = lt x y
        ensures r <-> x < y *)

  val gt : t -> t -> bool
  (*@ r = gt x y
        ensures r <-> x > y *)

  val compare : t -> t -> int
  (*@ r = compare x y
        ensures (r = 0 <-> x = y) /\ (r < 0 <-> x < y) /\ (r > 0 <-> x > y) *)

  val min : t -> t -> t
  (*@ r = min x y
        ensures r = if x <= y then x else y *)

  val max : t -> t -> t
  (*@ r = max x y
        ensures r = if x >= y then x else y *)

  val gcd : t -> t -> t
  (*@ r = gcd a b
        ensures r = gcd_z a b *)

  val lcm : t -> t -> t
  (*@ r = lcm a b
        ensures r = lcm_z a b *)

  val gcdext : t -> t -> t * t * t
  (*@ g, s, t = gcdext a b
        ensures g = gcd_z a b /\ g = a * s + b * t /\ g >= 0 *)
end
