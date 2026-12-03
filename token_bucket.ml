(* vim:sw=4 ts=4 sts=4 expandtab spell spelllang=en
*)
(* Copyright 2026, Cedric Cellier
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
(** A token bucket, to limit the rate of anything.

   It gains [rate] tokens per second, up to [burst]. Without a rate it is
   unlimited. It is refilled when asked, at the time it is given, and needs no
   timer. *)
open Batteries
module Interval = Clock.Interval
module Time = Clock.Time

type t =
    { mutable rate : float option ;
      mutable burst : float ;
      (* As of [last]: *)
      mutable tokens : float ;
      mutable last : Time.t }

let make ~now rate burst =
    { rate ; burst ; tokens = burst ; last = now }

let fill ~now t =
    t.tokens <- t.burst ;
    t.last <- now

(** Change the limits, and start again from a full bucket: *)
let set ~now t rate burst =
    t.rate <- rate ;
    t.burst <- burst ;
    fill ~now t

let refill ~now t =
    Option.may (fun rate ->
        let elapsed = Interval.to_secs (Time.diff now t.last) in
        t.tokens <- Float.min t.burst (t.tokens +. elapsed *. rate)
    ) t.rate ;
    t.last <- now

let is_full t = t.tokens >= t.burst

(** Whether there are [n] tokens, as of the last refill: *)
let has t n = t.rate = None || t.tokens >= n

let spend t n =
    if t.rate <> None then t.tokens <- t.tokens -. n

(** Refill, then take one token if there is one, and tell whether there was: *)
let take ~now t =
    refill ~now t ;
    let ok = has t 1. in
    if ok then spend t 1. ;
    ok

(* [taken rate burst times] tells which of these times, in seconds, got a
 * token: *)
(*$inject
  let taken rate burst times =
      let at = Clock.Time.of_secs in
      let t = make ~now:(at 0.) rate burst in
      List.filter (fun s -> take ~now:(at s) t) times
*)
(*$= taken & ~printer:(IO.to_string (List.print Float.print))
  [ 0. ; 0. ; 0. ] (taken (Some 1.) 3. [ 0. ; 0. ; 0. ; 0. ; 0.5 ])
  [ 0. ; 0. ; 1. ; 2. ] (taken (Some 1.) 2. [ 0. ; 0. ; 0. ; 1. ; 1. ; 2. ])
  [ 0. ; 0. ; 99. ; 99. ] (taken (Some 1.) 2. [ 0. ; 0. ; 99. ; 99. ; 99. ])
  [ 0. ; 2. ; 4. ] (taken (Some 0.5) 1. [ 0. ; 1. ; 2. ; 3. ; 4. ; 5. ])
  [ 0. ] (taken (Some 0.) 1. [ 0. ; 1. ; 99. ])
  [] (taken (Some 0.) 0. [ 0. ; 1. ; 99. ])
  [ 0. ; 0. ; 0. ] (taken None 1. [ 0. ; 0. ; 0. ])
*)
