(* vim:sw=4 ts=4 sts=4 expandtab spell spelllang=en
*)
(* Copyright 2012, Cedric Cellier
 *
 * This file is part of RobiNet.
 *
 * RobiNet is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * RobiNet is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with RobiNet.  If not, see <http://www.gnu.org/licenses/>.
 *)
(**
   The description of a network, as a document one saves and reopens.

   What is written down is the network and not the simulation: the devices it
   is made of, how they are configured and what joins them, and nothing of what
   is happening. A simulation cannot be resumed where it stopped -- its queue is
   a closure per pending event, closed over the whole graph -- and does not need
   to be: pause, step and speed are what an interactive checkpoint would have
   been for. So a load builds the network again and lets it run from the
   beginning, and the clock, the counters, the logs, the address tables and the
   frames in flight do not come back.

   Only what the catalogue built can be written down. That is not a line between
   programs and the administration interface: a program is expected to build
   through {!Device.make} as well, handing its parameters as JSON values, which
   is a small price for not writing a serializer per constructor's argument
   list. What falls outside is a network wired by hand, calling the constructors
   and {!Eth.Cable.plug} directly; such a device cannot say what it was built
   with (see [Widget.made_with]) and a save leaves it out rather than guessing.
 *)
open Batteries
open SimTypes

(** {2 The document} *)

(** What one device is, in a document.
 *
 * Its parameters are those its catalogue entry declares, as they were coerced
 * when it was built -- with, for a device that had a choice to make, the choice
 * it made rather than the freedom it was given. *)
type device =
    { (* The catalogue entry that builds this, as {!Device.all} names it. *)
      type_ : string ;
      (* Where it sits, as a path relative to the simulation's root: the file
       * describes a network and not one instance of one, and must load into a
       * simulation of another name. The last component is the device's own
       * name, the rest its parent. *)
      path : string ;
      (* Where it is in the world, if it is anywhere. Travels beside the
       * properties rather than within them because a place is not something a
       * device is configured with: its two properties only read. *)
      location : Widget.location option ;
      params : (string * Widget.value) list ;
      (* Every property that can be set, of the device and of each of its parts,
       * keyed by the path of the widget that carries it relative to the device
       * itself -- the empty string being the device.
       *
       * The parts and not merely the device, because that is where the
       * configuration lives: a switch's speeds and inter-frame gaps are on its
       * interfaces, a router's addresses and gateways on its adapters. *)
      properties : (string * (string * Widget.value) list) list }

type t =
    { (* What version of this format the document is in. Bumped when a document
       * written by an older robinet would be read wrongly rather than merely
       * incompletely, which is the only kind of change a reader cannot absorb
       * on its own. *)
      version : int ;
      (* What the network is called. The name of the simulation it was saved
       * from, and no more than a label: loading does not rename anything. *)
      name : string ;
      (* In the order they must be built, which is the order they were built in
       * the first place. *)
      devices : device list ;
      (* What is to be *done* to that network once it is built, in order, as
       * against what it is made of: see {!SimTypes.startup_entry}. A document
       * written before there was such a thing has none, and reads as an empty
       * one. *)
      startup : Widget.startup_entry list }

let current_version = 1

(* {2 Environment variables}
 *
 * A document may name environment variables in its values: ["$NB_PORTS"],
 * ["${NB_PORTS}"], or ["${NB_PORTS:-8}"] for one that need not be set. Which
 * is only useful because any single value may be written as a string: what a
 * variable stands in for is text, and the kind it is read as is the document's
 * to say.
 *
 * Values only: a key is the name of a parameter or of a property, which the
 * reader is entitled to know by heart. A ['$'] that begins no name is one, so
 * "costs $5" is five dollars, and ["$$"] is a dollar whatever follows it. What
 * a variable expands to is not looked at again, so a value holding a ['$'] is
 * a value.
 *
 * Every document is read so, whichever way it comes; only the environment
 * differs: a file is read on behalf of whoever started this process and sees
 * theirs, a request sees none, so that only defaults and ["$$"] are left to
 * it. And a document is written so too, every ['$'] that would begin anything
 * doubled, so that what is saved reads back as it was, by either way. *)

let name_first c =
    (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c = '_'

let name_rest c = name_first c || (c >= '0' && c <= '9')

let is_name s =
    let n = String.length s in
    let rec ok i = i >= n || (name_rest s.[i] && ok (i + 1)) in
    n > 0 && name_first s.[0] && ok 1

let no_env _ = None

let env_subst_string ?(getenv=no_env) s =
    if not (String.contains s '$') then s else
    let n = String.length s in
    let buf = Buffer.create n in
    (* What a variable stands for, [dflt] when it is not set, and a refusal
     * when it is not set and has none: a name that expanded to nothing would
     * go wrong a long way from the line that misspelt it. *)
    let value name dflt =
        match getenv name with
        | Some v -> v
        | None ->
            (match dflt with
            | Some d -> d
            | None ->
                Widget.bad_value "$%s is not set (write \"${%s:-...}\" to give \
                                  it a default)" name name) in
    let rec loop i =
        if i < n then
            if s.[i] <> '$' then (
                Buffer.add_char buf s.[i] ;
                loop (i + 1)
            ) else if i + 1 < n && s.[i + 1] = '$' then (
                Buffer.add_char buf '$' ;
                loop (i + 2)
            ) else if i + 1 < n && s.[i + 1] = '{' then
                braced (i + 2)
            else if i + 1 < n && name_first s.[i + 1] then
                bare (i + 1)
            else (
                Buffer.add_char buf '$' ;
                loop (i + 1)
            )
    (* [$NAME], which ends where a name ends. *)
    and bare i =
        let j = ref i in
        while !j < n && name_rest s.[!j] do incr j done ;
        Buffer.add_string buf (value (String.sub s i (!j - i)) None) ;
        loop !j
    (* [${NAME}] or [${NAME:-what it is worth without one}]. *)
    and braced i =
        match String.index_from s i '}' with
        | exception Not_found ->
            Widget.bad_value "%S has a \"${\" that is never closed" s
        | j ->
            let body = String.sub s i (j - i) in
            let name, dflt =
                match String.find body ":-" with
                | exception Not_found -> body, None
                | k ->
                    String.sub body 0 k,
                    Some (String.sub body (k + 2) (String.length body - k - 2)) in
            if not (is_name name) then
                Widget.bad_value "%S names no variable" ("${"^ body ^"}") ;
            Buffer.add_string buf (value name dflt) ;
            loop (j + 1) in
    loop 0 ;
    Buffer.contents buf

(* The environment is read through [getenv] and not around it, so that these
 * can say what is set without setting it: a test that puts a variable in this
 * process leaves it there for every test after it. *)
(*$inject
  let subst =
      env_subst_string ~getenv:(function "VAR" -> Some "42" | _ -> None)
 *)
(*$= subst & ~printer:(fun s -> s)
  "42" (subst "$VAR")
  "42" (subst "${VAR}")
  "42" (subst "${VAR:-8}")
  "8" (subst "${UNSET:-8}")
  "" (subst "${UNSET:-}")
  "" (subst "")
  "port 42!" (subst "port $VAR!")
  "42-42" (subst "$VAR-${VAR}")
  "costs $5" (subst "costs $5")
  "trailing $" (subst "trailing $")
  "$VAR" (subst "$$VAR")
  "02:52:01:00:00:01" (subst "02:52:01:00:00:01")
 *)
(*$T subst
  (try ignore (subst "$UNSET") ; false with Widget.Bad_value _ -> true)
  (try ignore subst; ignore (env_subst_string "$VAR") ; false \
   with Widget.Bad_value _ -> true)
  (try ignore (subst "${UNSET}") ; false with Widget.Bad_value _ -> true)
  (try ignore (subst "${VAR") ; false with Widget.Bad_value _ -> true)
  (try ignore (subst "${}") ; false with Widget.Bad_value _ -> true)
  (try ignore (subst "${2VAR}") ; false with Widget.Bad_value _ -> true)
 *)

(* What [env_subst_string] reads back as [s] whatever the environment: a ['$']
 * is doubled when what follows it would make it the start of something. *)
let env_escape_string s =
    if not (String.contains s '$') then s else
    let n = String.length s in
    let buf = Buffer.create (n + 8) in
    String.iteri (fun i c ->
        Buffer.add_char buf c ;
        if c = '$' && i + 1 < n &&
           (s.[i + 1] = '$' || s.[i + 1] = '{' || name_first s.[i + 1])
        then Buffer.add_char buf '$'
    ) s ;
    Buffer.contents buf

(*$= env_escape_string & ~printer:(fun s -> s)
  "$$VAR" (env_escape_string "$VAR")
  "$${VAR}" (env_escape_string "${VAR}")
  "costs $5" (env_escape_string "costs $5")
  "$$$" (env_escape_string "$$")
 *)
(*$Q env_escape_string
  Q.string (fun s -> subst (env_escape_string s) = s)
  Q.(string_of (Gen.oneof_list [ '$' ; '{' ; '}' ; 'V' ; 'A' ; 'R' ; ':' ; '-' ])) \
    (fun s -> subst (env_escape_string s) = s)
 *)

(* Every string of a document, and nothing else: the names of the parameters
 * and of the properties are this reader's own. *)
let rec env_map f : Yojson.Basic.t -> Yojson.Basic.t = function
    | `String s -> `String (f s)
    | `List l -> `List (List.map (env_map f) l)
    | `Assoc l -> `Assoc (List.map (fun (k, v) -> k, env_map f v) l)
    | j -> j

let env_subst ?getenv = env_map (env_subst_string ?getenv)

let env_escape = env_map env_escape_string

(** {2 On the wire} *)

let json_of_location = function
    | None -> `Null
    | Some (l : Widget.location) ->
        `Assoc [ "lat", `Float l.lat ; "lon", `Float l.lon ]

(* For the fields read with [member_opt] only: what is empty is not written,
 * since it reads back as the same nothing. Not to be applied to values, an
 * empty one of which can be what a property is set to. *)
let optional_fields l =
    List.filter (fun (_, v) -> v <> `Null && v <> `Assoc [] && v <> `List []) l

let json_of_device d =
    `Assoc ([ "type", `String d.type_ ;
              "path", `String d.path ] @
            optional_fields
              [ "at", json_of_location d.location ;
                "params", `Assoc d.params ;
                "properties",
                   `Assoc (List.map (fun (path, props) ->
                               path, `Assoc props
                           ) d.properties) ])

(** One entry of a startup list, also as the API hands it out. *)
let json_of_startup (e : Widget.startup_entry) =
    `Assoc ([ "path", `String e.path ;
              "action", `String e.action ] @
            optional_fields [ "params", `Assoc e.params ] @
            Action.schedule_fields e.schedule)

let to_json t =
    env_escape @@
    `Assoc ([ "version", `Int t.version ;
              "name", `String t.name ;
              "devices", `List (List.map json_of_device t.devices) ] @
            optional_fields
              [ "startup", `List (List.map json_of_startup t.startup) ])

(** A document as it is written to a file: indented, since it is meant to be
 * read and edited by hand as much as by the interface. *)
let to_string t =
    Yojson.Basic.pretty_to_string (to_json t)

(* Everything below refuses with {!Widget.Bad_value}, which the API answers with
 * a 400: a document that cannot be read is the caller's mistake, and the
 * message is what tells them where to look. *)

let member what name = function
    | `Assoc l ->
        (match List.assoc_opt name l with
        | Some v -> v
        | None -> Widget.bad_value "%s has no %S" what name)
    | j ->
        Widget.bad_value "%s must be an object, not %s" what
            (Yojson.Basic.to_string j)

(* A field that need not be there. Left out and written [null] are the same
 * nothing: what a device has nothing to say about is not worth writing down,
 * and a document meant to be typed by hand is the shorter for it. Only reached
 * once [member] has had the object it wants. *)
let member_opt name = function
    | `Assoc l -> List.assoc_opt name l |? `Null
    | _ -> `Null

let to_assoc what = function
    | `Assoc l -> l
    | j -> Widget.bad_value "%s must be an object, not %s" what
               (Yojson.Basic.to_string j)

(* An object, or nothing at all, which is the empty one. *)
let to_assoc_opt what = function
    | `Null -> []
    | j -> to_assoc what j

let to_string_ what = function
    | `String s -> s
    | j -> Widget.bad_value "%s must be a string, not %s" what
               (Yojson.Basic.to_string j)

let location_of_json what = function
    | `Null -> None
    | j ->
        let coord name =
            let v = member what name j in
            match Widget.to_float v with
            | exception Widget.Bad_value _ ->
                Widget.bad_value "%s: %S must be a number, not %s" what name
                    (Yojson.Basic.to_string v)
            | f -> f in
        let l = Widget.{ lat = coord "lat" ; lon = coord "lon" } in
        (* The same refusal a location meets anywhere else: a coordinate out of
         * range is not a placement that happens to be odd, it is one that has
         * no spot on any map. *)
        (try Widget.check_location l
         with Invalid_argument m -> Widget.bad_value "%s: %s" what m) ;
        Some l

let device_of_json j =
    let what = "a device" in
    let path = to_string_ (what ^": \"path\"") (member what "path" j) in
    let what = "device "^ path in
    { type_ = to_string_ (what ^": \"type\"") (member what "type" j) ;
      path ;
      location = location_of_json (what ^": \"at\"") (member_opt "at" j) ;
      params = to_assoc_opt (what ^": \"params\"") (member_opt "params" j) ;
      properties =
        to_assoc_opt (what ^": \"properties\"") (member_opt "properties" j) |>
        List.map (fun (p, props) ->
            p, to_assoc (what ^": properties of "^ p) props) }

(** One entry of a startup list, also as the API is given it. *)
let startup_of_json j : Widget.startup_entry =
    let what = "a startup entry" in
    let path = to_string_ (what ^": \"path\"") (member what "path" j) in
    { path ;
      action = to_string_ (what ^": \"action\"") (member what "action" j) ;
      params = to_assoc_opt (what ^": \"params\"") (member_opt "params" j) ;
      schedule =
        (try Action.schedule_of_fields (fun name -> member_opt name j)
        with Widget.Bad_value m -> Widget.bad_value "%s: %s" what m) }

(*$R startup_of_json
    let sim = Simulation.make ~realtime:false "loops" in
    let root = sim.root in
    let w = Widget.make ~parent:root "w" in
    (* An action that takes one second: *)
    Widget.add_actions w [
        Widget.action "tick" ~handler:(fun s ->
            Simulation.delay w.power (Clock.Interval.sec 1.)
                (fun () -> Action.stop s) ()) ] ;
    let tick = Option.get (Action.find w "tick") in
    let schedule l =
        Action.schedule_of_fields (fun n -> List.assoc_opt n l |? `Null) in
    let secs (s : Action.state) = Clock.Time.to_secs s.started in
    let rounds (s : Action.state) =
        List.filter (fun (s' : Action.state) -> s'.loop = s.loop)
                    (Action.runs sim) |> List.rev in

    (* Waits, then starts each round a gap after the end of the one before: *)
    let first =
        Action.start ~schedule:(schedule [ "delay", `Int 2 ;
                                           "repeat_after", `Int 3 ;
                                           "times", `Int 3 ]) w tick [] in
    assert_bool "waits" first.waiting ;
    Simulation.run sim false ;
    assert_equal ~printer:dump [ 2. ; 6. ; 10. ] (List.map secs (rounds first)) ;
    assert_equal ~printer:dump [ 1 ; 2 ; 3 ]
                 (List.map (fun (s : Action.state) -> s.round) (rounds first)) ;
    assert_bool "all of them done"
        (List.for_all (fun (s : Action.state) ->
            match s.ended with Some (_, Value None) -> true | _ -> false
        ) (rounds first)) ;

    (* Cancelling any round, even one that is over, ends the loop: *)
    let first =
        Action.start ~schedule:(schedule [ "repeat_after", `Int 1 ]) w tick [] in
    Simulation.delay root.power (Clock.Interval.sec 4.5)
        (fun () -> Action.cancel first) () ;
    Simulation.run sim false ;
    assert_equal ~printer:dump None (Action.live_round first) ;
    assert_equal ~printer:string_of_int 3 (List.length (rounds first)) ;

    (* A round that fails ends the loop: *)
    let rounds_left = ref 2 in
    Widget.add_actions w [
        Widget.action "flaky" ~handler:(fun s ->
            decr rounds_left ;
            if !rounds_left > 0 then Action.stop s
            else Action.fail s "no more") ] ;
    let first =
        Action.start ~schedule:(schedule [ "repeat_after", `Int 1 ]) w
                     (Option.get (Action.find w "flaky")) [] in
    Simulation.run sim false ;
    assert_equal ~printer:string_of_int 2 (List.length (rounds first)) ;
    assert_equal ~printer:dump None (Action.live_round first) ;

    (* A loop with neither a gap nor an end is refused: *)
    assert_raises (Widget.Bad_value "repeating until stopped needs a \"repeat_after\" above zero")
        (fun () -> schedule [ "repeat_after", `Int 0 ]) ;

    (* A round waiting to switch its box back on outlives the box's power: *)
    let box = Widget.make ~parent:root ~own_power:true "box" in
    let on = Option.get (Action.find box "power on") in
    let s = Action.start ~schedule:(schedule [ "delay", `Int 1 ]) box on [] in
    Simulation.power_down box.power ;
    Simulation.run sim false ;
    assert_bool "box is on" box.power.on ;
    assert_bool "having run" (match s.ended with Some (_, Value _) -> true
                                                | _ -> false) ;

    (* And a startup entry keeps its schedule through JSON: *)
    let e = Action.entry_of ~schedule:(schedule [ "delay", `Float 1.5 ;
                                                  "times", `Int 2 ])
                            w "tick" [] in
    assert_equal ~printer:(Yojson.Basic.to_string % json_of_startup)
                 e (startup_of_json (json_of_startup e))
 *)

(* Every widget answers to "set-property", which none of them lists: *)
(*$R startup_of_json
    let sim = Simulation.make ~realtime:false "set-property" in
    let w = Widget.make ~parent:sim.root "w" in
    let x = ref 0 in
    Widget.add_properties w Widget.[
        property "x" ~kind:Int ~getter:(fun () -> `Int !x)
            ~setter:(fun v -> x := to_int v) ;
        property "ro" ~kind:Int ~getter:(fun () -> `Int 0) ] ;
    assert_bool "not listed"
        (not (List.exists (fun (a : Widget.action) ->
                  a.name = "set-property") w.actions)) ;
    let set = Option.get (Action.find w "set-property") in
    let schedule l =
        Action.schedule_of_fields (fun n -> List.assoc_opt n l |? `Null) in
    let s = Action.start ~schedule:(schedule [ "delay", `Int 2 ]) w set
                         [ "name", `String "x" ; "value", `String "42" ] in
    Simulation.delay sim.root.power (Clock.Interval.sec 1.)
        (fun () -> assert_equal ~msg:"not before its time" 0 !x) () ;
    Simulation.run sim false ;
    assert_equal ~msg:"the setter coerces" ~printer:string_of_int 42 !x ;
    assert_equal ~msg:"the value it replaced" ~printer:dump
                 (Some (Value (Some (`Int 0)))) (Option.map snd s.ended) ;
    (* What cannot be set is refused when asked, even for later: *)
    let refused params =
        try ignore (Action.start ~schedule:(schedule [ "delay", `Int 1 ]) w
                                 set params) ; false
        with Widget.Bad_value _ -> true in
    "a misspelt name" @? refused [ "name", `String "y" ; "value", `Int 1 ] ;
    "a read-only one" @? refused [ "name", `String "ro" ; "value", `Int 1 ] ;
    "no value" @? refused [ "name", `String "x" ] ;
    "anything else" @? refused [ "name", `String "x" ; "value", `Int 1 ;
                                 "values", `Int 2 ] ;
    (* A value the setter refuses fails the run: *)
    "a bad value" @?
        (try ignore (Action.start w set [ "name", `String "x" ;
                                          "value", `String "lots" ]) ; false
         with Widget.Bad_value _ -> true) ;
    assert_equal ~printer:string_of_int 42 !x ;
    (* From a startup list, as a document has it: *)
    Action.run_entries sim
        [ startup_of_json (`Assoc [
            "path", `String "w" ; "action", `String "set-property" ;
            "params", `Assoc [ "name", `String "x" ; "value", `Int 7 ] ;
            "delay", `Int 1 ]) ] ;
    Simulation.run sim false ;
    assert_equal ~printer:string_of_int 7 !x
 *)

let of_expanded_json j =
    let what = "a topology" in
    let version =
        let v = member what "version" j in
        match Widget.to_int v with
        | exception Widget.Bad_value _ ->
            Widget.bad_value "%s: %S must be a number, not %s" what "version"
                (Yojson.Basic.to_string v)
        | n -> n in
    (* A version from the future is refused rather than read hopefully: this
     * reader knows what it does not know. *)
    if version > current_version then
        Widget.bad_value "%s was written by a later robinet (version %d, and \
                          this one reads up to %d)" what version
            current_version ;
    { version ;
      name = to_string_ (what ^": \"name\"") (member what "name" j) ;
      devices =
        (match member what "devices" j with
        | `List l -> List.map device_of_json l
        | v -> Widget.bad_value "%s: %S must be a list, not %s" what "devices"
                   (Yojson.Basic.to_string v)) ;
      (* Absent in a document written before there was a startup list, and in
         one describing a network nothing is to be done to. *)
      startup =
        (match Yojson.Basic.Util.member "startup" j with
        | `Null -> []
        | `List l -> List.map startup_of_json l
        | v -> Widget.bad_value "%s: %S must be a list, not %s" what "startup"
                   (Yojson.Basic.to_string v)) }

(** Read a document, with [getenv] for its environment variables: none unless
 * said, see above. *)
let of_json ?getenv j =
    of_expanded_json (env_subst ?getenv j)

let of_string ?getenv s =
    match Yojson.Basic.from_string s with
    | exception _ ->
        Widget.bad_value "This is not a topology: it is not even JSON"
    | j -> of_json ?getenv j

(*$= of_string & ~printer:dump
  [ "sw", [ "" , [ "cut-through", `Bool true ] ] ] \
    (let t = of_string \
        "{\"version\":1,\"name\":\"n\",\"devices\":[\
           {\"type\":\"switch\",\"path\":\"sw\",\"at\":null,\
            \"params\":{\"ports\":4},\
            \"properties\":{\"\":{\"cut-through\":true}}}]}" in \
     List.map (fun d -> d.path, d.properties) t.devices)
 *)

(*$T of_string
  (* A document reads back as what was written, whatever it holds: *) \
  (let t = { version = current_version ; name = "n" ; \
             devices = [ { type_ = "switch" ; path = "a/sw" ; \
                           location = Some Widget.{ lat = 45.75 ; lon = 4.85 } ; \
                           params = [ "ports", `Int 4 ] ; \
                           properties = [ "", [ "cut-through", `Bool true ] ; \
                                          "iface#0", [ "MTU", `Int 1500 ] ] } ] ; \
             startup = [ SimTypes.{ path = "a/sw" ; action = "power on" ; \
                                    params = [ "now", `Bool true ] ; \
                                    schedule = \
                                      { delay = Clock.Interval.sec 2. ; \
                                        repeat_after = Some (Clock.Interval.sec 5.) ; \
                                        times = Some 3 } } ] } in \
   to_json (of_string (to_string t)) = to_json t)
  (* Nothing is written that a reader would take for nothing anyway, and it \
     still reads back as what was written: *) \
  (let t = { version = current_version ; name = "n" ; \
             devices = [ { type_ = "host" ; path = "h" ; location = None ; \
                           params = [] ; properties = [ "", [] ] } ] ; \
             startup = [ SimTypes.{ path = "h" ; action = "power on" ; \
                                    params = [] ; schedule = once } ] } in \
   to_json t = Yojson.Basic.from_string \
     "{\"version\":1,\"name\":\"n\",\
       \"devices\":[{\"type\":\"host\",\"path\":\"h\",\
                     \"properties\":{\"\":{}}}],\
       \"startup\":[{\"path\":\"h\",\"action\":\"power on\"}]}" && \
   of_string (to_string t) = t)
  (let t = { version = current_version ; name = "n" ; devices = [] ; \
             startup = [] } in \
   to_json t = Yojson.Basic.from_string \
     "{\"version\":1,\"name\":\"n\",\"devices\":[]}" && \
   of_string (to_string t) = t)
  (* A document from before there was a startup list has none, rather than \
     failing to read: *) \
  (let t = of_string \
      "{\"version\":1,\"name\":\"n\",\"devices\":[]}" in \
   t.startup = [])
  (* What a device has nothing to say about need not be written down: *) \
  (let t = of_string \
      "{\"version\":1,\"name\":\"n\",\"devices\":[\
         {\"type\":\"host\",\"path\":\"h\"}]}" in \
   match t.devices with \
   | [ { location = None ; params = [] ; properties = [] ; _ } ] -> true \
   | _ -> false)
  (* Nor what an action takes none of: *) \
  (let t = of_string \
      "{\"version\":1,\"name\":\"n\",\"devices\":[],\"startup\":[\
         {\"path\":\"h\",\"action\":\"power on\"}]}" in \
   match t.startup with \
   | [ { params = [] ; _ } ] -> true \
   | _ -> false)
  (* But a field that is there is still read for what it is: *) \
  (try ignore (of_string \
      "{\"version\":1,\"name\":\"n\",\"devices\":[\
         {\"type\":\"host\",\"path\":\"h\",\"params\":3}]}") ; false \
   with Widget.Bad_value _ -> true)
  (* And what cannot be read says so rather than coming back half built: *) \
  (try ignore (of_string "not json") ; false with Widget.Bad_value _ -> true)
  (try ignore (of_string "{\"version\":1,\"name\":\"n\"}") ; false \
   with Widget.Bad_value _ -> true)
  (try ignore (of_string "{\"version\":99,\"name\":\"n\",\"devices\":[]}") ; \
   false with Widget.Bad_value _ -> true)
  (try ignore (of_string "{\"version\":1,\"name\":\"n\",\"devices\":\
                          [{\"type\":\"switch\",\"path\":\"sw\",\
                            \"at\":{\"lat\":91.0,\"lon\":0.0},\
                            \"params\":{},\"properties\":{}}]}") ; false \
   with Widget.Bad_value _ -> true)
 *)

(** {2 Paths} *)

(* Where a widget sits relative to a root, and the way back: {!Widget}'s, since
 * a startup list names its widgets the same way a document does. Named here as
 * well, where this file's readers look for them. *)
let path_within = Widget.path_within
let find_within = Widget.find_within

(** {2 Reading a simulation} *)

(* Does a parameter of this kind name another widget? Such a parameter travels
 * as a path and not as the number it is in this process, which the next one
 * will hand to something else. *)
let rec names_a_widget = function
    | Widget_id -> true
    | Optional k | Hint (_, k) -> names_a_widget k
    | _ -> false

let params_of ~root (entry : Device.t) params =
    List.map (fun (name, v) ->
        let names_a_widget =
            match List.find_opt (fun (p : Device.param) -> p.name = name)
                                entry.params with
            | Some p -> names_a_widget p.kind
            | None -> false in
        if not names_a_widget then name, v else
        match v with
        | `Null -> name, `Null
        | `Int id ->
            (match Widget.find root id with
            | Some w ->
                (match path_within root w with
                | Some p -> name, `String p
                | None -> Widget.bad_value "%S names %s, which is not in this \
                                            simulation" name
                              (Widget.full_name w))
            | None ->
                Widget.bad_value "%S names widget %d, which is gone" name id)
        | v ->
            Widget.bad_value "%S must name a widget, and %s does not" name
                (Yojson.Basic.to_string v)
    ) params

(* Every property of [device] and of its parts that can be set, keyed by the
 * path of the widget carrying it relative to [device].
 *
 * On [setter] rather than on [can_set], which answers for the current instant:
 * a property that happens to be locked as the file is written is still part of
 * how this network is configured, and dropping it would be dropping it without
 * a word. Metrics are left out: they are what a device has counted, which a
 * network that is being described has not done yet. *)
let properties_of (device : Widget.t) =
    Widget.enum device |> List.of_enum |>
    List.filter_map (fun (w : Widget.t) ->
        let props =
            List.filter_map (fun (p : Widget.property) ->
                if p.setter = None || p.metric <> None then None else
                match p.getter () with
                | exception e ->
                    Widget.bad_value "Cannot read property %S of %s: %s"
                        p.name (Widget.full_name w) (Printexc.to_string e)
                | v -> Some (p.name, v)
            ) w.properties in
        if props = [] then None else
        Option.map (fun path -> path, props) (path_within device w))

(** The network a simulation is running, as a document, and the devices that
 * could not be written down.
 *
 * The second half is what was left out: a device the catalogue knows how to
 * build but that was not built through it, and which therefore cannot say with
 * which arguments (see [Widget.made_with]). Handed back rather than passed
 * over in silence, since the difference between the file and the network is
 * the one thing a save must not keep to itself.
 *
 * Reads a simulation's state, so it belongs inside {!Simulation.borrow} like
 * everything else that does. *)
let of_simulation (sim : Simulation.t) =
    let root = sim.root in
    let saved = ref [] and skipped = ref [] in
    (* By id, which is the order they were built in: a cable is younger than
     * both of its ends, since destroying a device destroys its cables, so
     * this is an order they can be built back in. *)
    Widget.enum root |> List.of_enum |>
    List.sort (fun (a : Widget.t) b -> compare a.id b.id) |>
    List.iter (fun (w : Widget.t) ->
        match Device.of_widget w with
        | None -> ()
        | Some entry ->
            (match w.made_with, path_within root w with
            | Some params, Some path ->
                saved := { type_ = entry.Device.name ; path ;
                           location = w.location ;
                           params = params_of ~root entry params ;
                           properties = properties_of w } :: !saved
            | _ ->
                skipped := Widget.full_name w :: !skipped)) ;
    { version = current_version ;
      name = sim.name ;
      devices = List.rev !saved ;
      (* As it stands, entries naming widgets that were skipped included: what
         is skipped is a device this interface cannot build back, and dropping
         what was to be done to it would quietly change the network rather than
         say what was left out. *)
      startup = sim.startup },
    List.rev !skipped

(*$R of_simulation
    let sim = Simulation.make ~realtime:false "sim" in
    let root = sim.root in
    let dev type_ name params =
        Device.make_from_params type_ ~parent:root name params in
    let h1 = dev "host" "h1" [] in
    let sw = dev "switch" "sw" [ "ports", `Int 4 ] in
    ignore (dev "cable" "" [ "from", `Int h1.id ;
                             "to", `Int sw.id ]) ;
    (* Built by hand, and so not something the file can hold: *)
    let hand = Hub.Switch.make ~parent:root 4 100 "by-hand" in
    let t, skipped = of_simulation sim in
    assert_equal ~printer:dump [ Widget.full_name hand.Hub.Switch.widget ]
                 skipped ;
    assert_equal ~printer:dump [ "host" ; "switch" ; "cable" ]
                 (List.map (fun d -> d.type_) t.devices) ;
    assert_equal ~printer:dump [ "h1" ; "sw" ; "h1-sw" ]
                 (List.map (fun d -> d.path) t.devices) ;
    (* A cable's ends name paths and not the numbers of this process: *)
    let cable = List.find (fun d -> d.type_ = "cable") t.devices in
    assert_equal ~printer:dump (`String "h1") (List.assoc "from" cable.params) ;
    assert_equal ~printer:dump (`String "sw") (List.assoc "to" cable.params) ;
    (* The configuration of the parts is there, and their counters are not: *)
    let sw = List.find (fun d -> d.type_ = "switch") t.devices in
    assert_bool "a switch's ports carry their own speeds"
        (List.exists (fun (path, props) ->
            path <> "" && List.mem_assoc "speeds" props) sw.properties) ;
    assert_bool "and none of its metrics"
        (List.for_all (fun (_, props) ->
            not (List.mem_assoc "volume" props)) sw.properties) ;
    (* And it all survives the trip through JSON: *)
    assert_equal ~printer:dump (to_json t) (to_json (of_string (to_string t)))
 *)

(** {2 Building a simulation} *)

(* The reverse of [params_of]: a parameter that names another widget arrives as
 * a path and has to be turned back into the id this process gave that widget.
 * An id is taken as it stands, for a document written by something other than
 * a save, since that is what the parameter's kind says it is. *)
let params_to_ids ~root (entry : Device.t) params =
    List.map (fun (name, v) ->
        let names_a_widget =
            match List.find_opt (fun (p : Device.param) -> p.name = name)
                                entry.params with
            | Some p -> names_a_widget p.kind
            | None -> false in
        if not names_a_widget then name, v else
        match v with
        | `Null | `Int _ -> name, v
        | `String path ->
            (match find_within root path with
            | Some w -> name, `Int w.id
            | None ->
                Widget.bad_value "%S names %S, which this network has not"
                    name path)
        | v ->
            Widget.bad_value "%S must name a widget, and %s does not" name
                (Yojson.Basic.to_string v)
    ) params

(* Where a device sits and what it is called: everything up to the last '/',
 * and the rest. *)
let parent_and_name path =
    match String.rindex_opt path '/' with
    | None -> "", path
    | Some i ->
        String.sub path 0 i,
        String.sub path (i + 1) (String.length path - i - 1)

let set_properties (device : Widget.t) properties =
    List.concat_map (fun (path, values) ->
        let where =
            if path = "" then Widget.full_name device
            else Widget.full_name device ^"/"^ path in
        match find_within device path with
        | None ->
            [ Printf.sprintf "%s: there is no such part" where ]
        | Some (w : Widget.t) ->
            List.filter_map (fun (name, v) ->
                match List.find_opt (fun (p : Widget.property) ->
                          p.name = name) w.properties with
                | None ->
                    Some (Printf.sprintf "%s: %S is not one of its properties"
                              where name)
                | Some p -> Widget.set_property ~where p v
            ) values
    ) properties

(** Build [t]'s network in [sim], in place of whatever it was running, and
 * answer with the properties that would not take.
 *
 * The two kinds of failure want opposite treatment. A device that cannot be
 * built raises {!Widget.Bad_value} and takes the whole load with it: half a
 * topology is not a smaller topology, and a network missing a switch is not
 * one anybody asked for. A property that will not take is collected and
 * handed back instead, since the network is still the one that was asked for.
 * A load that fails therefore leaves the simulation empty rather than half
 * built -- what it replaced is gone from the moment it starts, which is what
 * "in place of" means, and the file it came from is still on disk.
 *
 * Nothing is switched on until all of it stands: every box is born dark, and
 * what switches it on is its power-on in the startup list, which is run at the
 * end -- or later still, by whoever runs the simulation, for a caller with
 * something of its own to do in between, robinet having the interfaces its
 * portals name to make.
 *
 * That list is the document's when the document has one. When it has not --
 * one written before there was such a thing -- it is the one the devices
 * registered as they were built, which is a power-on for each of them, in the
 * order they were built in. Which is what such a document meant, and what the
 * phase this replaces did.
 *
 * Devices are built in the order the document lists them, which is the order
 * they were built in the first place, and each is configured as soon as it is
 * built. That is what makes a cable negotiate against what its two interfaces
 * advertise rather than against what they were made with: negotiation happens
 * when a cable is plugged and is not done again when the advertised speeds
 * change, and a cable is always younger than both of its ends. Nothing can be
 * sent while this goes on, whatever a device may have been switched on: it
 * runs at one instant of the simulation's clock and holds its lock throughout,
 * so what a device schedules on being built waits for the load to be over.
 *
 * Changes a simulation's state, so it belongs inside {!Simulation.borrow} like
 * everything else that does. *)
let to_simulation (sim : Simulation.t) t =
    let root = sim.root in
    (* What can be told before anything is destroyed, is: a document naming a
     * device this robinet does not have, or naming one twice, was never going
     * to load, and finding that out costs nothing. *)
    let entries =
        List.map (fun d ->
            match Device.find d.type_ with
            | None ->
                Widget.bad_value "%s: there is no such thing as a %S. See \
                                  /api/device-types for what there is"
                    d.path d.type_
            | Some entry -> d, entry
        ) t.devices in
    ignore (
        List.fold_left (fun seen (d, _) ->
            if List.mem d.path seen then
                Widget.bad_value "%S is in this document twice" d.path ;
            d.path :: seen
        ) [] entries) ;
    (* A document is the whole of a network, so loading one is not adding to
     * what is there. *)
    Simulation.clear sim ;
    let refused = ref [] in
    let make (d, entry) =
        let parent_path, name = parent_and_name d.path in
        let parent =
            match find_within root parent_path with
            | Some p -> p
            | None ->
                Widget.bad_value "%s: there is nothing called %S to put it in"
                    d.path parent_path in
        let params = params_to_ids ~root entry d.params in
        let w =
            (* Built and not started: what every device of this document has to
               be asked is asked below, once they all stand. *)
            match Device.make_from_params ~start:false d.type_ ~parent name
                                          params with
            | w -> w
            | exception Widget.Bad_value m ->
                Widget.bad_value "Cannot make %s, the %s of this network: %s"
                    d.path d.type_ m in
        Widget.place w d.location ;
        refused := !refused @ set_properties w d.properties in
    (* What was to be run before this load, which a load does not disturb: a
       document is the whole of a network, but a simulation may be running
       something this one knows nothing about. *)
    let before = sim.startup in
    (try List.iter make entries
    with e -> Simulation.clear sim ; raise e) ;
    (* The document's list if it has one; otherwise the one its devices
       registered while being built, which is a power-on for each of them in
       the order they were built -- what a document written before there was a
       startup list meant, and what the phase this replaces did. *)
    let registered = List.drop (List.length before) sim.startup in
    let theirs = if t.startup <> [] then t.startup else registered in
    Action.set_startup sim (before @ theirs) ;
    (* The network is whole before anything is asked of it: an action runs
       against a device that is there and answering, which is the whole reason
       this is a second pass and not something each device does as it is built.
       A simulation that has not started running yet is left to do it when it
       does, since that is when the rest of its list runs. *)
    if sim.startup_done then Action.run_entries sim theirs ;
    !refused

(** A simulation of its own for a network: made, loaded from [topology] if
 * there is one, and started unless [start] is false.
 *
 * Every simulation a reader asks for comes through here -- the interface's New
 * and Open, the binary's command line -- so that what a new simulation is is
 * settled once. Its own clock, not following the wall clock, since a network
 * with nothing in it has nothing to keep in step with and one that wants the
 * world outside says so by having a portal in it, which turns its simulation
 * realtime itself; paced at the speed of that world all the same, which is the
 * pace its delays and its rates are written in, and which leaves the machine
 * alone -- told to go as fast as it can it takes a core the moment anything in
 * it has something to do; and running, since a simulation nobody started is
 * one whose clock stands still for a reason the interface cannot show.
 *
 * [paused] is the caller's, and only the caller's: the interface pauses what
 * it creates because what was asked for is somewhere to build, and the binary
 * was asked to run a network.
 *
 * Starting it runs its startup list, which switches on what it is made of. A
 * caller with something to do before that -- making the interfaces its portals
 * name -- passes [~start:false] and calls [Simulation.start] itself.
 *
 * A document that will not load leaves nothing behind, not even the simulation
 * it was going to be: what was asked for was the network. *)
let new_simulation ?topology ?(paused=false) ?(start=true) name =
    let sim = Simulation.make ~realtime:false (Simulation.unique_name name) in
    Simulation.set_speed_ratio sim (Some 1.) ;
    let refused =
        match topology with
        | None -> []
        | Some t ->
            (match Simulation.borrow sim (fun () ->
                       to_simulation sim t) with
            | exception e -> Simulation.delete sim ; raise e
            | refused -> refused) in
    if paused then Simulation.pause sim () ;
    if start then ignore (Simulation.start sim) ;
    sim, refused

(* [a_network] below builds one whose cables are not on the ports a plain
 * replay would hand out: the first is unplugged and a third takes the port it
 * leaves, so rebuilding what is left, in order, would put the second cable
 * there instead and swap the two. Invisible on a switch, not on a router.
 *
 * [says] answers what a widget of a simulation reads a property of its as,
 * whether or not a document would have carried it.
 *
 * Neither says so where it is written: qtest ends an injected block at the
 * first comment terminator it meets, so a comment within one takes away the
 * rest of the block. *)
(*$inject
  let a_network name =
      let sim = Simulation.make ~realtime:false name in
      let root = sim.root in
      let dev t n p = Device.make_from_params t ~parent:root n p in
      let cable a b =
          dev "cable" "" [ "from", `Int a.id ; "to", `Int b.id ] in
      let h1 = dev "host" "h1" [ "static-ip", `String "192.168.0.1" ] in
      let h2 = dev "host" "h2" [ "static-ip", `String "192.168.0.2" ] in
      let sw = dev "switch" "sw" [ "ports", `Int 4 ] in
      let c1 = cable h1 sw in
      ignore (cable h2 sw) ;
      Simulation.remove_widget c1 ;
      let h3 = dev "host" "h3" [ "static-ip", `String "192.168.0.3" ] in
      ignore (cable h3 sw) ;
      sim

  let says (sim : Simulation.t) path name =
      match find_within sim.root path with
      | None -> `String ("no such widget: "^ path)
      | Some w ->
          (match List.find_opt (fun (p : Widget.property) -> p.name = name)
                               w.properties with
          | None -> `String ("no such property: "^ name)
          | Some p -> p.getter ())
 *)

(*$R to_simulation
    let a = a_network "a" in
    let doc_a, skipped = of_simulation a in
    assert_equal ~printer:dump [] skipped ;
    let b = Simulation.make ~realtime:false "b" in
    assert_equal ~printer:dump [] (to_simulation b doc_a) ;
    let doc_b, _ = of_simulation b in
    (* The whole document comes back, but for the name, which is the
       simulation's and which loading does not go about changing. *)
    assert_equal ~printer:Yojson.Basic.pretty_to_string
                 (to_json { doc_a with name = doc_b.name }) (to_json doc_b) ;
    (* The ports are the ones that were saved, and not the ones the first free
       port would be a second time round: *)
    assert_equal ~printer:dump (`Int 1) (says b "sw/#1" "connected" |> fun _ ->
        (List.find (fun d -> d.path = "h2-sw") doc_b.devices).params |>
        List.assoc "to port") ;
    assert_equal ~printer:dump (`Int 0)
        ((List.find (fun d -> d.path = "h3-sw") doc_b.devices).params |>
         List.assoc "to port") ;
    (* Every link negotiated again, from what the interfaces were configured
       to advertise and not from what they were built with: *)
    List.iter (fun path ->
        assert_equal ~msg:path ~printer:dump (`String "5Gbps full-duplex")
                     (says b path "link")
    ) [ "h2/eth" ; "h3/eth" ; "sw/#0" ; "sw/#1" ] ;
    (* And a choice a constructor made rather than was given -- an address
       drawn at random, which no property would carry back -- is the same
       choice, which is the whole of what recording it is for: *)
    List.iter (fun path ->
        assert_equal ~msg:path ~printer:dump (says a path "MAC")
                     (says b path "MAC")
    ) [ "h1/eth" ; "h2/eth" ; "h3/eth" ]
 *)

(*$R to_simulation
    (* A document that was never going to load leaves the network it was aimed
       at alone: what it names is looked up before anything is destroyed. *)
    let sim = a_network "kept" in
    let before, _ = of_simulation sim in
    let doc =
        of_string "{\"version\":1,\"name\":\"n\",\"devices\":[\
                     {\"type\":\"toaster\",\"path\":\"t\",\"at\":null,\
                      \"params\":{},\"properties\":{}}]}" in
    assert_raises (Widget.Bad_value
        "t: there is no such thing as a \"toaster\". See /api/device-types \
         for what there is")
        (fun () -> to_simulation sim doc) ;
    let after, _ = of_simulation sim in
    assert_equal ~printer:Yojson.Basic.pretty_to_string
                 (to_json before) (to_json after)
 *)

(*$R to_simulation
    (* A property that will not take is said rather than raised: the network is
       still the one that was asked for. *)
    let sim = Simulation.make ~realtime:false "refused" in
    let doc =
        of_string "{\"version\":1,\"name\":\"n\",\"devices\":[\
                     {\"type\":\"switch\",\"path\":\"sw\",\"at\":null,\
                      \"params\":{\"ports\":2},\
                      \"properties\":{\"\":{\"cut-through\":false,\
                                            \"colour\":\"red\"},\
                                      \"#9\":{\"MTU\":1500}}}]}" in
    let refused = to_simulation sim doc in
    assert_equal ~printer:dump 2 (List.length refused) ;
    (* And what could be done was done: *)
    assert_equal ~printer:dump (`Bool false) (says sim "sw" "cut-through") ;
    assert_equal ~printer:dump 1
        (List.length (Widget.find_by_path sim.root "refused/sw"))
 *)

(* The address a gateway has on the side it serves is the one the machines
 * behind it send their traffic to, and it keeps no property of it. Without a
 * parameter to write it down, a reload would put another one there. *)
(*$R to_simulation
    let a = Simulation.make ~realtime:false "gw-a" in
    ignore (Device.make_from_params "gateway" ~parent:a.root
                                    "gw" []) ;
    let doc, _ = of_simulation a in
    let gw = List.hd doc.devices in
    assert_bool "a gateway writes down the address it drew"
        (match List.assoc "MAC" gw.params with
        | `String _ -> true
        | _ -> false) ;
    let b = Simulation.make ~realtime:false "gw-b" in
    assert_equal ~printer:dump [] (to_simulation b doc) ;
    assert_equal ~printer:dump (says a "gw/router/#0/eth" "MAC")
                               (says b "gw/router/#0/eth" "MAC")
 *)

(* A router's limit on ICMP errors is saved and loaded, and so is that of the
 * router within a gateway: *)
(*$R to_simulation
    List.iter (fun (type_, path) ->
        let a = Simulation.make ~realtime:false "errors-a" in
        ignore (Device.make_from_params type_ ~parent:a.root "d" []) ;
        let r = Option.get (Widget.find_within a.root path) in
        let set name v =
            let p = List.find (fun (p : Widget.property) -> p.name = name)
                              r.properties in
            Option.get p.setter v in
        set "errors rate limit" (`Float 2.5) ;
        set "errors burst" (`Int 7) ;
        let doc, _ = of_simulation a in
        let b = Simulation.make ~realtime:false "errors-b" in
        assert_equal ~printer:dump []
            (to_simulation b (of_string (to_string doc))) ;
        assert_equal ~printer:dump (`Float 2.5) (says b path "errors rate limit") ;
        assert_equal ~printer:dump (`Int 7) (says b path "errors burst")
    ) [ "router", "d" ; "gateway", "d/router" ]
 *)
