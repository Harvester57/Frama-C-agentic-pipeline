open Frama_c_kernel

let run () =
  (try Eva__Analysis.compute () with _ -> ());
  let found_invalid = ref false in
  let missed_red = ref false in
  Property_status.iter (fun ip ->
    match ip with
    | Property.IPCodeAnnot _ ->
      let fb = Property_status.Feedback.get ip in
      if fb = Invalid || fb = Invalid_under_hyp then begin
        found_invalid := true;
        let red = Eva__Red_statuses.is_red ip in
        if not red then missed_red := true;
        Format.printf "invalid_annot: %a is_red=%b (ok: %b)@."
          Property.pretty ip red red
      end
    | _ -> ()
  );
  if not !found_invalid then
    Format.printf "invalid_annot: none found (ok: false)@."

let () = Boot.Main.extend run
