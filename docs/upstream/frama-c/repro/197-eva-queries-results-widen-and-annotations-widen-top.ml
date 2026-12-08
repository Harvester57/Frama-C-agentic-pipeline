open Frama_c_kernel

let run () =
  Eva__Eva_results.set_initial_state Cvalue.Model.top;
  Eva__Analysis.compute ()

let () = Boot.Main.extend run
