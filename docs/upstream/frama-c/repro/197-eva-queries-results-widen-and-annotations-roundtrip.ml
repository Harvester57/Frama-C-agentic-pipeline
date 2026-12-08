open Frama_c_kernel

let pp_feedback = function
  | Property_status.Feedback.Valid -> "Valid"
  | Valid_but_dead -> "Valid_but_dead"
  | Invalid -> "Invalid"
  | Invalid_but_dead -> "Invalid_but_dead"
  | Invalid_under_hyp -> "Invalid_under_hyp"
  | Unknown -> "Unknown"
  | Unknown_but_dead -> "Unknown_but_dead"
  | Never_tried -> "Never_tried"
  | Considered_valid -> "Considered_valid"
  | Valid_under_hyp -> "Valid_under_hyp"
  | Inconsistent -> "Inconsistent"

let dump_statuses phase =
  let dead_count = ref 0 in
  let promoted_valid = ref 0 in
  Property_status.iter (fun ip ->
    match ip with
    | Property.IPCodeAnnot _ | Property.IPPredicate _ ->
      let fb = Property_status.Feedback.get ip in
      if fb = Valid_but_dead then incr dead_count;
      if fb = Valid then incr promoted_valid;
      Format.printf "%s: %a -> %s@." phase Property.pretty ip (pp_feedback fb)
    | _ -> ()
  );
  (!dead_count, !promoted_valid)

let run () =
  Eva__Analysis.compute ();
  let dead_before, valid_before = dump_statuses "before" in
  let saved = Eva__Eva_results.get_results () in
  Eva__Eva_results.set_results saved;
  let dead_after, valid_after = dump_statuses "after" in
  let ok = (dead_before = dead_after) && (valid_before = valid_after) in
  Format.printf "roundtrip_preserves_dead: before=(dead=%d,valid=%d) after=(dead=%d,valid=%d) (ok: %b)@."
    dead_before valid_before dead_after valid_after ok

let () = Boot.Main.extend run
