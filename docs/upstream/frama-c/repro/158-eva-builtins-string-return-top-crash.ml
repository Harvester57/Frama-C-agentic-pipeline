let check label f args expected =
  let res, ok =
    try
      let v, alarm = f Cvalue.Model.empty_map args in
      let s = Format.asprintf "%a (alarm=%b)" Cvalue.V.pretty v alarm in
      s, alarm && s = expected
    with e ->
      "exception " ^ Printexc.to_string e, false
  in
  Format.printf "%s: %s (ok: %b)@." label res ok

let run () =
  ignore (Ast.get ());
  let top_ptr = Cvalue.V.top in
  let ch_a = Cvalue.V.inject_int (Z.of_int 97) in
  let n_5 = Cvalue.V.inject_int (Z.of_int 5) in
  check "strchr_v_top" Eva__Builtins_string.frama_c_strchr_wrapper
    [top_ptr; ch_a] "{{ ANYTHING }} (alarm=true)";
  check "wcschr_v_top" Eva__Builtins_string.frama_c_wcschr_wrapper
    [top_ptr; ch_a] "{{ ANYTHING }} (alarm=true)";
  check "strlen_v_top" Eva__Builtins_string.frama_c_strlen_wrapper
    [top_ptr] "[--..--] (alarm=true)";
  check "memchr_off_v_top" Eva__Builtins_string.frama_c_memchr_off_wrapper
    [top_ptr; ch_a; n_5] "[--..--] (alarm=true)"

let () = Boot.Main.extend run
