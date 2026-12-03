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
 * TRX that performs Network Address Translation
 *
 * Network Address Translation (N.A.T.) is the process of replacing on the fly non routable
 * addresses used within a LAN by a unique routable address, so that hosts from the LAN
 * can communicate with the outside world by sharing the only routable IP address.
 * A [Nat.t] is a two sided device, with an inside and an outside, and an affected Ip address,
 * that will translate outgoing source addresses with it's own and restore it in incoming
 * packets. To match these incoming packets with the outgoing one it must use the UDP or
 * TCP client port and an internal memory of currently forwarded connections. This memory
 * is of bounded size.
 * Note that any packet that reach it will be forwarded.
 * A Nat.t is a TRX at IP level (it expects Ip packets). *)
open Batteries

open Bitstring
open Tools

module State =
struct
    (*$< State *)

    type socket = { proto : Ip.Proto.t ;  (** The IP protocol *)
                 src_addr : Ip.Addr.t ;   (** The tracked cnx source. *)
                 src_port : int ;
                 dst_addr : Ip.Addr.t ;   (** The tracked cnx destination. *)
                 dst_port : int }

    let socket_print oc s =
        Printf.fprintf oc "%s connection from %s:%d to %s:%d"
            (Ip.Proto.to_string s.proto)
            (Ip.Addr.to_string s.src_addr) s.src_port
            (Ip.Addr.to_string s.dst_addr) s.dst_port

    (* For ICMP, the message's type, code and id are tracked and the id is
     * substituted. *)
    type icmp_sock = { src_addr : Ip.Addr.t ;       (** The tracked cnx source. *)
                       dst_addr : Ip.Addr.t ;       (** The tracked cnx destination. *)
                       msg_type : Icmp.MsgType.t ;  (** The tracked ICMP type&code. *)
                             id : int }             (** The tracked ICMP id. *)

    let icmp_sock_print oc s =
        Printf.fprintf oc "ICMP message of type %s and id %d from %s to %s"
            (Icmp.MsgType.to_string s.msg_type) s.id
            (Ip.Addr.to_string s.src_addr)
            (Ip.Addr.to_string s.dst_addr)

    type cnx_keys =
        | None
        | SocketKeys of { inc_sock : socket ; out_sock : socket }
        | IcmpKeys of { inc_sock : icmp_sock ; out_sock : icmp_sock }

    type cnx = { orig_addr : Ip.Addr.t ;     (** The inside lan's host IP. *)
                  orig_num : int ;           (** The origin port/id used by this host. *)
                   nat_num : int ;           (** The random port/id used by NAT in the outside. *)
         mutable last_used : Clock.Time.t ;  (** Just for information *)
         (* Also store references to the two keys indexing this entry, so they
          * can be removed when this entry is overwritten (see [unkey_cnx]): *)
                      keys : cnx_keys }

    type port_forward = { proto : Ip.Proto.t ;
                       ext_port : int ;
                    internal_ip : Ip.Addr.t ;
                  internal_port : int }

    let port_forward ?(proto=Ip.Proto.tcp) ?internal_port internal_ip ext_port =
        let internal_port = internal_port |? ext_port in
        { proto ; ext_port ; internal_ip ; internal_port }

    (* TODO: add an optional sink inside IP *)
    type t = {    widget : Widget.t ;
                    addr : Ip.Addr.t ;                  (** our IP addr *)
        mutable min_port : int ;                        (** smallest port to use for outgoing source ports *)
       mutable nat_pings : bool ;                       (** whether to NAT outgoing PINGs or to drop them *)
       mutable send_errs : bool ;                       (** whether to send ICMP/TCP errors on bad incoming packets *)
    mutable answer_pings : bool ;                       (** whether to answer incoming pings in absence of port forwarding *)
   mutable port_forwards : port_forward list ;
                    cnxs : cnx OrdArray.t ;             (** all the cnxs we remember, either port or ICMP based *)
              inc_cnxs_h : (socket, int) Hashtbl.t ;    (** the hash to retrieve cnxs of packets INComing from the outside (the value is the index in [cnxs]) *)
              out_cnxs_h : (socket, int) Hashtbl.t ;    (** the hash to retrieve cnxs of packets OUTgoing to the outside *)
              inc_icmp_h : (icmp_sock, int) Hashtbl.t ; (** the hash to retrieve original ICMP ids on INComing packets (the value is *also* the index in [cnxs]) *)
              out_icmp_h : (icmp_sock, int) Hashtbl.t ; (** the hash to retrieve NATed ids on OUTgoing packets *)
              (* FIXME: Ideally, those functions are serializable references to
               * the TRX they are connected to: *)
            mutable emit : bitstring -> unit ;          (** the emit function (ie. carry packets to the outside *)
            mutable emit_busy_for : unit -> Clock.Interval.t ;
            mutable recv : bitstring -> unit ;          (** the receive functon (ie. forward incoming packets from the outside *)
            mutable recv_busy_for : unit -> Clock.Interval.t }

    (* [min_port] is used as [Random.int (65536 - min_port)]: out of range, it takes
     * down every packet the NAT handles, one event handler at a time. *)
    let checked_min_port p =
        if p > 0 && p < 65536 then p else
        Widget.bad_value "min port must be between 1 and 65535, not %d" p

    (*$T checked_min_port
      (try ignore (checked_min_port 1024) ; true with Widget.Bad_value _ -> false)
      (try ignore (checked_min_port 65535) ; true with Widget.Bad_value _ -> false)
      (* [Random.int (65536 - min_port)] would raise on either of these: *) \
      (try ignore (checked_min_port 65536) ; false with Widget.Bad_value _ -> true)
      (try ignore (checked_min_port 70000) ; false with Widget.Bad_value _ -> true)
      (try ignore (checked_min_port 0) ; false with Widget.Bad_value _ -> true)
      (try ignore (checked_min_port (-1)) ; false with Widget.Bad_value _ -> true)
     *)

    let no_cnx = {
        orig_addr = Ip.Addr.zero ;
        orig_num = 0 ;
        nat_num = 0 ;
        keys = None ;
        last_used = Clock.Time.beginning_of_time ;
    }

    (** Forget every tracked connection. *)
    let reset t =
        Log.(log t.widget.logger Info (lazy "Resetting the NAT table")) ;
        OrdArray.fill t.cnxs no_cnx ;
        Hashtbl.clear t.inc_cnxs_h ;
        Hashtbl.clear t.out_cnxs_h ;
        Hashtbl.clear t.inc_icmp_h ;
        Hashtbl.clear t.out_icmp_h

    (** Initialize the state for a NAT TRX. *)
    let make ?(min_port=1024) ?(num_max_cnxs=200) ?(nat_pings=true)
             ?(send_errs=true) ?(answer_pings=true)
             ~parent ?(port_forwards=[])
             addr =
        let min_port = checked_min_port min_port in
        let widget = Widget.make ~parent "nat" in
        Log.(log widget.logger Debug (lazy (Printf.sprintf "Creating a NATer for IP %s, with %d cnxs max" (Ip.Addr.to_string addr) num_max_cnxs))) ;
        let t = {
            widget ; addr ; min_port ; nat_pings ; send_errs ; answer_pings ;
            port_forwards ;
            cnxs = OrdArray.make num_max_cnxs no_cnx ;
            inc_cnxs_h = Hashtbl.create num_max_cnxs ;
            out_cnxs_h = Hashtbl.create num_max_cnxs ;
            inc_icmp_h = Hashtbl.create num_max_cnxs ;
            out_icmp_h = Hashtbl.create num_max_cnxs ;
            emit = ignore_bits ~logger:widget.logger ; emit_busy_for = never_busy ;
            recv = ignore_bits ~logger:widget.logger ; recv_busy_for = never_busy } in
        Widget.add_properties widget Widget.[
            property "addr" ~descr:"IP address" ~kind:String
                ~getter:(fun () -> `String (Ip.Addr.to_string t.addr)) ;
            property "min port"
                ~descr:"Smallest port to use for outgoing source ports."
                ~kind:Int
                ~getter:(fun () -> `Int t.min_port)
                ~setter:(fun v -> t.min_port <- checked_min_port (to_int v)) ;
            property "port forwards"
                ~kind:(list (row [| "protocol", IRange (0, 255) ;
                                    "external port", IRange (1, 65535) ;
                                    "internal IP", String ;
                                    "internal port", IRange (1, 65535) |]))
                ~descr:"Inbound connections to those ports can be forwarded to \
                        specific addresses and ports."
                ~getter:(fun () ->
                    `List (
                        List.map (fun pf ->
                            `Assoc [
                                "protocol", `Int (pf.proto :> int) ;
                                "external port", `Int pf.ext_port ;
                                "internal IP",
                                    `String (Ip.Addr.to_dotted_string pf.internal_ip) ;
                                "internal port", `Int pf.internal_port ]
                        ) t.port_forwards))
                ~setter:(fun v ->
                    t.port_forwards <-
                        to_list (fun row ->
                            let port what =
                                to_field what (to_int_range ~min:1 ~max:65535) row in
                            let proto =
                                to_field "protocol" (fun v ->
                                    Ip.Proto.o (to_int_range ~min:0 ~max:255 v)) row
                            and ext_port = port "external port"
                            and internal_ip =
                                to_field "internal IP" (fun v ->
                                    Ip.Addr.of_string (to_string v)) row
                            and internal_port = port "internal port" in
                            { proto ; ext_port ; internal_ip ; internal_port }
                        ) v) ;
            property "NAT pings"
                ~descr:"Whether to NAT outgoing pings or to drop them."
                ~kind:Bool
                ~getter:(fun () -> `Bool t.nat_pings)
                ~setter:(fun v -> t.nat_pings <- to_bool v) ;
            property "send errors"
                ~descr:"Whether to send ICMP/TCP errors on bad incoming packets."
                ~kind:Bool
                ~getter:(fun () -> `Bool t.send_errs)
                ~setter:(fun v -> t.send_errs <- to_bool v) ;
            property "answer pings"
                ~descr:"Whether to answer incoming pings in absence of port \
                        forwarding."
                ~kind:Bool
                ~getter:(fun () -> `Bool t.answer_pings)
                ~setter:(fun v -> t.answer_pings <- to_bool v) ] ;
        Widget.add_actions widget Widget.[
            action "flush"
                ~descr:"Forget every tracked connection: established ones \
                        break, as their replies no longer match anything."
                ~can_run:(fun () -> widget.power.on)
                ~handler:(fun s -> reset t ; Action.stop s) ] ;
        t

    (* Remove an overwritten tracked connection from the hashes: *)
    let unkey_cnx (t : t) = function
        | None -> ()
        | SocketKeys { inc_sock ; out_sock } ->
            Hashtbl.remove t.inc_cnxs_h inc_sock ;
            Hashtbl.remove t.out_cnxs_h out_sock
        | IcmpKeys { inc_sock ; out_sock } ->
            Hashtbl.remove t.inc_icmp_h inc_sock ;
            Hashtbl.remove t.out_icmp_h out_sock

    (* Where in [cnxs] to track a connection with those keys: in place of the
     * one that has any of them already, so that a key leads to a single
     * connection, or else of the least recently used. *)
    let slot_for (t : t) keys =
        let find inc_h inc_sock out_h out_sock =
            try Hashtbl.find inc_h inc_sock with Not_found ->
            try Hashtbl.find out_h out_sock with Not_found ->
            OrdArray.last t.cnxs in
        match keys with
        | None -> OrdArray.last t.cnxs
        | SocketKeys { inc_sock ; out_sock } ->
            find t.inc_cnxs_h inc_sock t.out_cnxs_h out_sock
        | IcmpKeys { inc_sock ; out_sock } ->
            find t.inc_icmp_h inc_sock t.out_icmp_h out_sock
    (*$>*)
end

module TRX =
struct
    (*$< TRX *)
    (**
    Behavior on incoming packets:
{v
    [Nat] <----------------------------- [Outside host]
              Src: outside_addr,
              Dst: nat_addr
            Ports: outside_port:nat_port
v}
    Lookup (outside_addr, outside_port, nat_port, proto) in inc_cnxs_h.
    If the cnx is found then replace the nat_addr:nat_port by cnx.orig_addr:cnx.orig_num.
    If nothing is found, just ignore the packet (or forward it to the sink host
    without changing the dest port).

    Behavior on outgoing packets:
{v
    [Inside host] -----------------------------> [Nat]
                      Src: inside_addr,
                      Dst: outside_addr,
                    Ports: inside_port:outside_port
v}
    Lookup (inside_addr, inside_port, outside_port, proto) in out_cnxs_h.
    If the cnx is found then replace the inside_addr:inside_port by nat_addr:cnx.nat_num.
    If nothing is found, create the cnx, with a random port that is not in use
    with that destination, as:
    {[ { nat_num=random_port; orig_addr=inside_addr; orig_num=inside_port } ]}
    and insert it with the above key in out_cnxs_h.
    Also, insert this cnx in inc_cnxs_h with key (outside_addr, outside_port, random_port, proto).

    *)

    (* A random port or ICMP id, from [min] to 65535, for which [key_of] is not
     * in [h] unless they all are. *)
    let pick_num h min key_of =
        let range = 65536 - min in
        let start = Random.int range in
        let rec loop i =
            let num = min + (start + i) mod range in
            if i < range && Hashtbl.mem h (key_of num) then loop (i + 1)
            else num in
        loop 0

    let start_tracking (st : State.t) orig_addr orig_num nat_num in_h in_k keys =
        let idx = State.slot_for st keys in
        let prev = OrdArray.get st.cnxs idx in
        let now_ = Simulation.now (Simulation.of_widget st.widget) in
        if prev.keys <> State.None then
            Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Recycling an old connection last used %s ago" Clock.(Interval.to_string Time.(diff now_ prev.last_used))))) ;
        State.unkey_cnx st prev.keys ;
        OrdArray.set st.cnxs idx
            { orig_addr ; orig_num ; nat_num ; keys ; last_used = now_ } ;
        (* replace also entry in one of the incoming hashes: *)
        Hashtbl.replace in_h in_k idx ;
        idx

    (* [bits], a TCP or UDP segment or the first fragment of one, with the port
     * [port_at] bytes in set to [port], on behalf of an address changed from
     * [old_addr] to [new_addr]. The checksum is adjusted (RFC 1624), as it may
     * cover fragments not at hand and a wrong one is to stay wrong. A UDP
     * datagram with no checksum keeps none. *)
    let patch_port proto port_at ~old_addr ~new_addr bits port =
        let b = Bytes.of_string (string_of_bitstring bits) in
        let old_port = Bytes.get_uint16_be b port_at in
        Bytes.set_uint16_be b port_at port ;
        let at = if proto = Ip.Proto.tcp then 16 else 6 in
        if Bytes.length b >= at + 2 then (
            let chk = Bytes.get_uint16_be b at in
            if proto = Ip.Proto.tcp || chk <> 0 then (
                let words a =
                    let i = Int32.to_int (Ip.Addr.to_int32 a) land 0xffffffff in
                    [ i lsr 16 ; i land 0xffff ] in
                let sum =
                    List.fold_left2 (fun sum old_w new_w ->
                        sum + (lnot old_w land 0xffff) + new_w
                    ) (lnot chk land 0xffff)
                    (old_port :: words old_addr) (port :: words new_addr) in
                let rec wrap s =
                    if s < 0x10000 then s
                    else wrap ((s land 0xffff) + (s lsr 16)) in
                let chk = lnot (wrap sum) land 0xffff in
                (* 0 means no checksum in UDP (RFC 768): *)
                let chk =
                    if chk = 0 && proto = Ip.Proto.udp then 0xffff else chk in
                Bytes.set_uint16_be b at chk
            )
        ) ;
        bitstring_of_string (Bytes.unsafe_to_string b)

    let patch_src_port proto = patch_port proto 0
    let patch_dst_port proto = patch_port proto 2

    (* [ip] with that payload, left as it is: [Ip.Pdu.pack] would give a
     * checksum to a UDP datagram that has none. *)
    let pack_translated ip l4 =
        concat [ Ip.Pdu.pack_header ip ; l4 ]

    let patch_icmp_id (icmp : Icmp.Pdu.t) new_id =
        let payload =
            match icmp.payload with
            | Ids (_id, seq, pld) -> Icmp.Pdu.Ids (new_id, seq, pld)
            | p -> p in
        Icmp.Pdu.pack { icmp with payload }

    let do_port_nat (st : State.t) (ip : Ip.Pdu.t) src_port dst_port =
        (* Do we already follow this socket? *)
        let out_sock = State.{ proto = ip.proto ;
                            src_addr = ip.src ;
                            src_port = src_port ;
                            dst_addr = ip.dst ;
                            dst_port = dst_port } in
        let n = hash_find_or_insert st.out_cnxs_h out_sock (fun () ->
            let inc_sock_of port =
                State.{ proto = ip.proto ;
                     src_addr = ip.dst ;
                     src_port = dst_port ;
                     dst_addr = st.addr ;
                     dst_port = port } in
            let nat_port = pick_num st.inc_cnxs_h st.min_port inc_sock_of in
            let inc_sock = inc_sock_of nat_port in
            start_tracking st ip.src src_port nat_port st.inc_cnxs_h inc_sock
                State.(SocketKeys { inc_sock ; out_sock })) in
        OrdArray.promote st.cnxs n ;
        (* perform source NAT *)
        let cnx = OrdArray.get st.cnxs n in
        cnx.last_used <- Simulation.now (Simulation.of_widget st.widget) ;
        let new_src_port = cnx.nat_num in
        let l4 =
            patch_src_port ip.proto ~old_addr:ip.src ~new_addr:st.addr
                           (ip.payload :> bitstring) new_src_port in
        st.emit (pack_translated { ip with src = st.addr } l4)

    let do_icmp_request_nat (st : State.t) (ip : Ip.Pdu.t) (icmp : Icmp.Pdu.t) msg_type id =
        (* If we track this ping already, reuse the former outside id: *)
        let out_sock = State.{ src_addr = ip.src ;
                               dst_addr = ip.dst ;
                               msg_type ; id } in
        let n = hash_find_or_insert st.out_icmp_h out_sock (fun () ->
            let inc_sock_of id =
                State.{ src_addr = ip.dst ;
                        dst_addr = st.addr ;
                        msg_type = Icmp.MsgType.reply_of msg_type ;
                        id } in
            let nat_id = pick_num st.inc_icmp_h 0 inc_sock_of in
            let inc_sock = inc_sock_of nat_id in
            start_tracking st ip.src id nat_id st.inc_icmp_h inc_sock
                State.(IcmpKeys { inc_sock ; out_sock })) in
        OrdArray.promote st.cnxs n ;
        (* Actually substitute the id: *)
        let cnx = OrdArray.get st.cnxs n in
        cnx.last_used <- Simulation.now (Simulation.of_widget st.widget) ;
        let new_id = cnx.nat_num in
        let payload = Payload.o (patch_icmp_id icmp new_id) in
        Log.(log st.widget.logger Debug (lazy (Printf.sprintf "NATing an ICMP packet, subst IP src %s->%s"
            (Ip.Addr.to_string ip.src)
            (Ip.Addr.to_string st.addr)))) ;
        let ip = { ip with src = st.addr ; payload } in
        st.emit (Ip.Pdu.pack ip)

    type unpacked_icmp_err_header =
        | TcpUdpCnx of { err_ip : Ip.Pdu.t ; src_port : int ; dst_port : int ;
                         rest : bitstring }
        | IcmpCnx of { err_ip : Ip.Pdu.t ; typ : int ; cod : int ;
                       checksum : int ; id : int ; rest : bitstring }

    let unpack_icmp_err_header (st : State.t) (pld : Payload.t) =
        match Ip.Pdu.unpack (pld :> bitstring) with
        | Ok err_ip ->
            (* After the complete IP header, the payload must have at least 8
             * bytes, and that's all we need for NAT, so unpack and patch
             * only that: *)
            if err_ip.proto = Ip.Proto.tcp ||
               err_ip.proto = Ip.Proto.udp then
                match%bitstring (err_ip.payload :> bitstring) with
                | {| src_port : 16 ; dst_port : 16 ; rest : -1 : bitstring |} ->
                    Some (TcpUdpCnx { err_ip ; src_port ; dst_port ; rest })
                | {| _ |} ->
                    Log.(log st.widget.logger Warning (lazy "Cannot decode ICMP err header as UDP/TCP")) ;
                    None
            else if err_ip.proto = Ip.Proto.icmp then
                match%bitstring (err_ip.payload :> bitstring) with
                | {| typ : 8 ; cod : 8 ; checksum : 16 ; id : 16 ;
                     rest : -1 : bitstring |} ->
                     Some (IcmpCnx { err_ip ; typ ; cod ; checksum ; id ; rest })
                | {| _ |} ->
                    Log.(log st.widget.logger Warning (lazy "Cannot decode ICMP err header as ICMP")) ;
                    None
            else (
                Log.(log st.widget.logger Debug (lazy ("Not NATing back ICMP error for IP proto "^ Ip.Proto.to_string err_ip.proto))) ;
                None
            )
        | Error s ->
            Log.(log st.widget.logger Warning (lazy ("Cannot decode IP header from ICMP payload: "^ Lazy.force s))) ;
            None

    let do_icmp_err_nat (st : State.t) (ip : Ip.Pdu.t) (icmp : Icmp.Pdu.t) ptr mtu pld =
        let emit_with_err_ip_pld err_ip_pld (err_ip : Ip.Pdu.t) =
            let err_ip = { err_ip with
                             dst = st.addr ; (* External version of the dest IP *)
                         payload = Payload.o err_ip_pld } in
            let pld = Payload.o (Ip.Pdu.pack err_ip) in
            let icmp = { icmp with payload = Header { ptr ; mtu ; pld } } in
            let payload = Payload.o (Icmp.Pdu.pack icmp) in
            let ip = { ip with src = st.addr ; payload } in
            st.emit (Ip.Pdu.pack ip) in
        unpack_icmp_err_header st pld |> Option.may (function
        | TcpUdpCnx { err_ip ; src_port ; dst_port ; rest } ->
            (* If this ICMP error is sent to an external dest, the original
             * packet that triggered the error was sent from this external
             * dest. Let's retrieve this tracked socket using the parameters
             * from the internal LAN, thus indexed in [out_cnxs_h]: *)
            let out_sock = State.{ proto = err_ip.proto ;
                                src_addr = err_ip.dst ;
                                dst_addr = err_ip.src ;
                                src_port = dst_port ;
                                dst_port = src_port } in
            (match Hashtbl.find st.out_cnxs_h out_sock with
            | exception Not_found ->
                Log.(log st.widget.logger Warning (lazy (Printf.sprintf2
                    "No idea about that outgoing %a which triggered this ICMP error"
                        State.socket_print out_sock)))
                (* Do not send another ICMP error on an ICMP error. *)
            | n ->
                OrdArray.promote st.cnxs n ;
                let cnx = OrdArray.get st.cnxs n in
                cnx.last_used <- Simulation.now (Simulation.of_widget st.widget) ;
                (* Patch the external version of the dest port: *)
                let%bitstring err_ip_pld =
                    {| src_port : 16 ; cnx.nat_num : 16 ;
                       rest : -1 : bitstring |} in
                emit_with_err_ip_pld err_ip_pld err_ip)
        (* An ICMP packet can also trigger an ICMP error: *)
        | IcmpCnx { err_ip ; typ ; cod ; checksum ; id ; rest } ->
            (* Will stay unchanged if it's already a reply: *)
            let msg_type = Icmp.MsgType.(reply_of (o (typ, cod))) in
            let out_sock = State.{ src_addr = err_ip.dst ;
                                   dst_addr = err_ip.src ;
                                   msg_type ; id } in
            (match Hashtbl.find st.out_icmp_h out_sock with
            | exception Not_found ->
                Log.(log st.widget.logger Warning (lazy (Printf.sprintf2
                    "Cannot find the %a which was expected as a reply
                     to the ICMP packet that caused this ICMP error"
                    State.icmp_sock_print out_sock)))
            | n ->
                OrdArray.promote st.cnxs n ;
                let cnx = OrdArray.get st.cnxs n in
                cnx.last_used <- Simulation.now (Simulation.of_widget st.widget) ;
                (* Put back the original dest IP and ICMP id in the
                 * ICMP copy of the IP header: *)
                let%bitstring err_ip_pld =
                    {| typ : 8 ; cod : 8 ; checksum : 16 ;
                       cnx.nat_num : 16 ;
                       rest : -1 : bitstring |} in
                emit_with_err_ip_pld err_ip_pld err_ip))

    let do_port_unnat (st : State.t) (ip : Ip.Pdu.t) src_port dst_port =
        let do_unnat n =
            OrdArray.promote st.cnxs n ;
            let cnx = OrdArray.get st.cnxs n in
            cnx.last_used <- Simulation.now (Simulation.of_widget st.widget) ;
            Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Translating back from NATed port %d to original port %d" cnx.nat_num cnx.orig_num))) ;
            let l4 =
                patch_dst_port ip.proto ~old_addr:ip.dst ~new_addr:cnx.orig_addr
                               (ip.payload :> bitstring) cnx.orig_num in
            st.recv (pack_translated { ip with dst = cnx.orig_addr } l4) in
        let inc_sock = State.{ proto = ip.proto ;
                            src_addr = ip.src ; src_port ;
                            dst_addr = ip.dst ; dst_port } in
        match Hashtbl.find st.inc_cnxs_h inc_sock with
        | exception Not_found ->
            (* Maybe it's declared in the port forwards: *)
            (match List.find (fun (pf : State.port_forward) ->
                       pf.proto = ip.proto && pf.ext_port = dst_port
                   ) st.port_forwards with
            | exception Not_found ->
                Log.(log st.widget.logger Warning (lazy (Printf.sprintf2
                    "No idea about that incoming %a" State.socket_print inc_sock))) ;
                if st.send_errs then (
                    if ip.proto = Ip.Proto.tcp then
                        match Tcp.Pdu.unpack (ip.payload :> bitstring) with
                        | Ok tcp ->
                            Tcp.Pdu.(make_reset_of tcp |> pack) |>
                            Ip.Pdu.make ip.proto st.addr ip.src |>
                            Ip.Pdu.pack |> st.emit
                        | _ ->
                            (* Not supposed to happen here *)
                            Log.(log st.widget.logger Error (lazy "Cannot unpack TCP?!"))
                    else if ip.proto = Ip.Proto.udp then
                        Icmp.Pdu.(make_port_unreachable ip |> pack) |>
                        Ip.Pdu.make Ip.Proto.icmp st.addr ip.src |>
                        Ip.Pdu.pack |> st.emit
                )
            | (pf : State.port_forward) ->
                (* TODO: for TCP, only on SYNs? *)
                Log.(log st.widget.logger Info (lazy (Printf.sprintf
                    "Incoming connection forwarded to port %d" dst_port))) ;
                (* Track this: *)
                let inc_sock = State.{ proto = ip.proto ;
                                    src_addr = ip.src ;
                                    src_port = src_port ;
                                    dst_addr = st.addr ;
                                    dst_port = dst_port }
                and out_sock = State.{ proto = ip.proto ;
                                    src_addr = pf.internal_ip ;
                                    src_port = pf.internal_port ;
                                    dst_addr = ip.src ;
                                    dst_port = src_port } in
                let n = start_tracking st pf.internal_ip pf.internal_port
                                       dst_port st.inc_cnxs_h inc_sock
                                       State.(SocketKeys { inc_sock ; out_sock }) in
                Hashtbl.add st.out_cnxs_h out_sock n ;
                (* With the tracking in place, go NAT: *)
                do_unnat n)
        | n ->
            do_unnat n

    let do_icmp_reply_unnat (st : State.t) (ip : Ip.Pdu.t) (icmp : Icmp.Pdu.t)
                            msg_type id =
        let inc_sock = State.{ src_addr = ip.src ;
                               dst_addr = ip.dst ;
                               msg_type ; id } in
        match Hashtbl.find st.inc_icmp_h inc_sock with
        | exception Not_found ->
            Log.(log st.widget.logger Warning (lazy (Printf.sprintf2
                "No idea about that incoming %a" State.icmp_sock_print inc_sock)))
            (* Do not sent out an ICMP error on an ICMP message. *)
        | n ->
            OrdArray.promote st.cnxs n ;
            let cnx = OrdArray.get st.cnxs n in
            cnx.last_used <- Simulation.now (Simulation.of_widget st.widget) ;
            let payload = Payload.o (patch_icmp_id icmp cnx.orig_num) in
            let ip = { ip with dst = cnx.orig_addr ; payload } in
            st.recv (Ip.Pdu.pack ip)

    let do_icmp_err_unnat (st: State.t) (ip : Ip.Pdu.t) (icmp : Icmp.Pdu.t)
                          ptr mtu (pld : Payload.t) =
        (* In that case we have to look at normal UDP/TCP connections.
         * Unpack the IP header from the payload: *)
        let recv_with_err_ip_pld err_ip_pld (err_ip : Ip.Pdu.t) (cnx : State.cnx) =
            let err_ip = { err_ip with
                             src = cnx.orig_addr ;
                         payload = Payload.o err_ip_pld } in
            let pld = Payload.o (Ip.Pdu.pack err_ip) in
            let icmp = { icmp with payload = Header { ptr ; mtu ; pld } } in
            let payload = Payload.o (Icmp.Pdu.pack icmp) in
            let ip = { ip with dst = cnx.orig_addr ; payload } in
            st.recv (Ip.Pdu.pack ip) in
        unpack_icmp_err_header st pld |> Option.may (function
        | TcpUdpCnx { err_ip ; src_port ; dst_port ; rest } ->
            (* Look for the socket answer that was expected instead: *)
            let inc_sock = State.{ proto = err_ip.proto ;
                                src_addr = err_ip.dst ;
                                src_port = dst_port ;
                                dst_addr = err_ip.src ;
                                dst_port = src_port } in
            (match Hashtbl.find st.inc_cnxs_h inc_sock with
            | exception Not_found ->
                Log.(log st.widget.logger Warning (lazy (Printf.sprintf2
                    "Cannot find the %a which was the expected answer to \
                     the packet that caused this ICMP error"
                    State.socket_print inc_sock)))
            | n ->
                OrdArray.promote st.cnxs n ;
                let cnx = OrdArray.get st.cnxs n in
                cnx.last_used <- Simulation.now (Simulation.of_widget st.widget) ;
                (* Put back the original source IP and port in the ICMP
                 * copy of the IP header: *)
                let%bitstring err_ip_pld =
                    {| cnx.orig_num : 16 ; dst_port : 16 ;
                       rest : -1 : bitstring |} in
                recv_with_err_ip_pld err_ip_pld err_ip cnx)
        | IcmpCnx { err_ip ; typ ; cod ; checksum ; id ; rest } ->
            let msg_type = Icmp.MsgType.(reply_of (o (typ, cod))) in
            let inc_sock = State.{ src_addr = err_ip.dst ;
                                   dst_addr = err_ip.src ;
                                   msg_type ; id } in
            (match Hashtbl.find st.inc_icmp_h inc_sock with
            | exception Not_found ->
                Log.(log st.widget.logger Warning (lazy (Printf.sprintf2
                    "Cannot find the %a which was expected as a reply
                     to the ICMP query that caused this ICMP error"
                    State.icmp_sock_print inc_sock)))
            | n ->
                OrdArray.promote st.cnxs n ;
                let cnx = OrdArray.get st.cnxs n in
                cnx.last_used <- Simulation.now (Simulation.of_widget st.widget) ;
                (* Put back the original source IP and ICMP id in the ICMP
                 * copy of the IP header: *)
                let%bitstring err_ip_pld =
                    {| typ : 8 ; cod : 8 ; checksum : 16 ;
                       cnx.orig_num : 16 ;
                       rest : -1 : bitstring |} in
                recv_with_err_ip_pld err_ip_pld err_ip cnx))

    let is_ip6 bits =
        match%bitstring bits with
        | {| 6 : 4 ; _ |} -> true
        | {| _ |} -> false

    (** bits are flowing from LAN to outside world. IPv6 is not translated. *)
    let tx (st : State.t) bits =
        if is_ip6 bits then st.emit bits else
        match Ip.Pdu.unpack bits with
        | Ok (ip : Ip.Pdu.t) ->
            if Ip.Addr.is_natable ip.src then (
                if ip.dst <> st.addr then (
                    if ip.proto = Ip.Proto.udp || ip.proto = Ip.Proto.tcp then (
                        match Ip.Pdu.get_ports ip with
                        | Ok (src_port, dst_port) ->
                            Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Translating outgoing packet of %d bytes from %s:%d to %s:%d" (bytelength bits) (Ip.Addr.to_string ip.src) src_port (Ip.Addr.to_string ip.dst) dst_port))) ;
                            do_port_nat st ip src_port dst_port
                        | Error s ->
                            Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Ignoring outgoing IP packet of %d bytes since it has no ports (%s)" (bytelength bits) (Lazy.force s))))
                    ) else if ip.proto = Ip.Proto.icmp then (
                        match Icmp.Pdu.unpack (ip.payload :> bitstring) with
                        | Ok (Icmp.Pdu.{ msg_type ; payload = Ids (id, _, _) } as icmp)
                          when Icmp.MsgType.is_request msg_type ->
                            if st.nat_pings then (
                                Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Translating outgoing ICMP request of %d bytes from src:%s, id:%d to dst:%s" (bytelength bits) (Ip.Addr.to_string ip.src) id (Ip.Addr.to_string ip.dst)))) ;
                                do_icmp_request_nat st ip icmp msg_type id
                            ) else
                                Log.(log st.widget.logger Debug (lazy "Not NATing outgoing ICMP"))
                        (* We should also NAT outgoing ICMP errors: *)
                        | Ok (Icmp.Pdu.{ payload = Header { ptr ; mtu ; pld } ; _ } as icmp) ->
                            Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Translating outgoing ICMP error of %d bytes from src:%s to dst:%s" (bytelength bits) (Ip.Addr.to_string ip.src) (Ip.Addr.to_string ip.dst)))) ;
                            do_icmp_err_nat st ip icmp ptr mtu pld
                        (* And that's all: *)
                        | Ok _ ->
                            Log.(log st.widget.logger Debug (lazy "Ignoring outgoing uninteresting ICMP packet"))
                        | Error s ->
                            Log.(log st.widget.logger Debug (lazy ("Ignoring bad outgoing ICMP packet: "^ Lazy.force s)))
                    ) else (
                        Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Ignoring outgoing IP packet of %d bytes since it's neither UDP, TCP or ICMP" (bytelength bits))))
                    )
                ) else (
                    Log.(log st.widget.logger Debug (lazy "Ignoring outgoing packet destined for my public address"))
                )
            ) else (
                Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Ignoring outgoing IP packet from non NATable address %s" (Ip.Addr.to_string ip.src))))
            )
        | Error s ->
            Log.(log st.widget.logger Debug (lazy ("Ignoring bad outgoing IP packet: "^ Lazy.force s)))

    let rx (st : State.t) bits =
        Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Received %d bytes" (bytelength bits)))) ;
        if is_ip6 bits then st.recv bits else
        match Ip.Pdu.unpack bits with
        | Ok (ip : Ip.Pdu.t) ->
            if ip.dst = st.addr then (
                if ip.proto = Ip.Proto.udp || ip.proto = Ip.Proto.tcp then (
                    match Ip.Pdu.get_ports ip with
                    | Ok (src_port, dst_port) ->
                        do_port_unnat st ip src_port dst_port
                    | Error s ->
                        Log.(log st.widget.logger Debug (lazy ("Ignoring bad incoming UDP/TCP packet: "^ Lazy.force s)))
                ) else if ip.proto = Ip.Proto.icmp then (
                    match Icmp.Pdu.unpack (ip.payload :> bitstring) with
                    | Ok (Icmp.Pdu.{ msg_type ; payload = Ids (id, seq, _) } as icmp) ->
                        if Icmp.MsgType.is_reply msg_type then (
                            Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Translating incoming ICMP reply of %d bytes from %s, id:%d" (bytelength bits) (Ip.Addr.to_string ip.src) id))) ;
                            do_icmp_reply_unnat st ip icmp msg_type id
                        ) else (
                            (* When a_request, look for a port_forwards for ICMP: *)
                            match List.find (fun (pf : State.port_forward) ->
                                        pf.proto = ip.proto
                                   ) st.port_forwards with
                            | exception Not_found ->
                                if Icmp.MsgType.is_echo_request msg_type && st.answer_pings then    (
                                    Icmp.Pdu.(make_echo_reply id seq |> pack) |>
                                    Ip.(Pdu.make Proto.icmp st.addr ip.src) |>
                                    Ip.Pdu.pack |> st.emit
                                ) else
                                    Log.(log st.widget.logger Debug (lazy "Ignoring incoming ICMP request"))
                            | (_pf : State.port_forward) ->
                                (* TODO: track this ICMP request and port forward it *)
                                ()
                        )
                    | Ok (Icmp.Pdu.{ payload = Header { ptr ; mtu ; pld } ; _ } as icmp) ->
                        Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Translating an incoming ICMP error of %d bytes from %s" (bytelength bits) (Ip.Addr.to_string ip.src)))) ;
                        do_icmp_err_unnat st ip icmp ptr mtu pld
                    | Ok _ ->
                        Log.(log st.widget.logger Debug (lazy "Ignoring uninteresting incoming ICMP packet"))
                    | Error s ->
                        Log.(log st.widget.logger Debug (lazy ("Ignoring bad incoming ICMP packet"^ Lazy.force s)))
                ) else (
                    Log.(log st.widget.logger Debug (lazy "Ignoring uninteresting incoming IP packet"))
                )
            ) else (
                Log.(log st.widget.logger Debug (lazy (Printf.sprintf "Ignoring incoming IP packet for %s (I'm %s)" (Ip.Addr.to_string ip.dst) (Ip.Addr.to_string st.addr))))
            )
        | Error s ->
            Log.(log st.widget.logger Debug (lazy ("Ignoring incoming non-IP packet: "^ Lazy.force s)))

    (** [make ip n] returns a {!Tools.trx} corresponding to a NAT device (tx is for transmitting from the LAN to the outside) that can track [n] sockets. *)
    let make (st : State.t) =
        { ins = { write = tx st ;
                  busy_for = (fun () -> st.emit_busy_for ()) ;
                  set_read = fun f busy_for ->
                      st.recv <- f ; st.recv_busy_for <- busy_for } ;
          out = { write = rx st ;
                  busy_for = (fun () -> st.recv_busy_for ()) ;
                  set_read = fun f busy_for ->
                      st.emit <- f ; st.emit_busy_for <- busy_for } }

    (* Translation both ways keeps a right checksum right, a wrong one wrong
     * and a missing one missing, first fragments included: *)
    (*$R make
        let sim = Simulation.make ~realtime:false "nat-checksum" in
        let a = Ip.Addr.of_string in
        let inside = a "192.168.0.2" and public = a "80.82.17.127"
        and far = a "80.82.17.1" in
        let nat = make (State.make ~parent:sim.root public) in
        let out = ref None and into = ref None in
        nat.out.set_read (fun bits -> out := Some bits) never_busy ;
        nat.ins.set_read (fun bits -> into := Some bits) never_busy ;
        let take what (r : bitstring option ref) src dst =
            assert_bool (what ^": nothing came out") (!r <> None) ;
            let ip = Result.get_ok (Ip.Pdu.unpack (Option.get !r)) in
            r := None ;
            assert_equal ~msg:(what ^": source") src ip.Ip.Pdu.src ;
            assert_equal ~msg:(what ^": destination") dst ip.Ip.Pdu.dst ;
            ip in
        let l4_of (ip : Ip.Pdu.t) = (ip.payload :> bitstring) in
        (* The sum over the pseudo header and a whole segment, which is zero
         * when its checksum is right: *)
        let residue (ip : Ip.Pdu.t) l4 =
            let%bitstring pseudo = {|
                Ip.Addr.to_int32 ip.src : 32 ; Ip.Addr.to_int32 ip.dst : 32 ;
                0 : 8 ; (ip.proto :> int) : 8 ; bytelength l4 : 16 |} in
            sum (concat [ pseudo ; l4 ]) in
        let port_of ip = Result.get_ok (Ip.Pdu.get_ports ip) in
        let data = bitstring_of_string (String.init 100 Char.chr) in
        let udp src dst =
            Udp.Pdu.(make ~src_port:(Udp.Port.o src) ~dst_port:(Udp.Port.o dst)
                          data |> pack)
        and tcp src dst =
            Tcp.Pdu.(make ~src_port:(Tcp.Port.o src) ~dst_port:(Tcp.Port.o dst)
                          data |> pack) in
        let packet src dst proto l4 =
            Ip.Pdu.(make proto src dst l4 |> pack) in
        (* Send what [forge] makes of a packet each way and hand over to
         * [check] what was sent and what came out of the NAT: *)
        let round_trip name proto segment forge check =
            let sent = forge (packet inside far proto (segment 1234 80)) in
            nat.ins.write sent ;
            let ip = take (name ^" out") out public far in
            check (name ^" out") sent ip ;
            let nat_port = fst (port_of ip) in
            let sent = forge (packet far public proto (segment 80 nat_port)) in
            nat.out.write sent ;
            let ip = take (name ^" back") into far inside in
            check (name ^" back") sent ip ;
            assert_equal ~msg:(name ^": port") 1234 (snd (port_of ip)) in
        (* Overwrite byte [at] of the L4 payload: *)
        let poke at v bits =
            let b = Bytes.of_string (string_of_bitstring bits) in
            Bytes.set_uint8 b (20 + at) v ;
            bitstring_of_string (Bytes.to_string b) in
        let assert_int msg = assert_equal ~msg ~printer:string_of_int in
        [ "UDP", Ip.Proto.udp, udp ; "TCP", Ip.Proto.tcp, tcp ] |>
        List.iter (fun (name, proto, segment) ->
            round_trip name proto segment identity (fun what _ ip ->
                assert_int (what ^": checksum") 0 (residue ip (l4_of ip))) ;
            (* A corrupted payload is off by as much as it was: *)
            let residue_of_bits bits =
                let ip = Result.get_ok (Ip.Pdu.unpack bits) in
                residue ip (l4_of ip) in
            round_trip (name ^" corrupted") proto segment (poke 60 0xff)
                (fun what sent ip ->
                    assert_bool (what ^": not broken")
                        (residue_of_bits sent <> 0) ;
                    assert_int (what ^": checksum")
                        (residue_of_bits sent) (residue ip (l4_of ip))) ;
            (* The first fragment, completed with the others, which hold nothing
             * but data: *)
            let fragments bits =
                Ip.Pdu.fragment 60 (Result.get_ok (Ip.Pdu.unpack bits)) in
            let others =
                List.tl (fragments (packet inside far proto (segment 1 2))) |>
                List.map (fun bits ->
                    l4_of (Result.get_ok (Ip.Pdu.unpack bits))) in
            round_trip (name ^" fragmented") proto segment
                (fun bits -> List.hd (fragments bits))
                (fun what _ ip ->
                    assert_int (what ^": checksum")
                        0 (residue ip (concat (l4_of ip :: others))))) ;
        round_trip "UDP without checksum" Ip.Proto.udp udp
            (fun bits -> poke 7 0 (poke 6 0 bits))
            (fun what _ ip ->
                match Udp.Pdu.unpack (l4_of ip) with
                | Ok udp -> assert_int (what ^": checksum") 0 udp.checksum
                | Error e -> assert_failure (Lazy.force e))
     *)

    (* Connections to the same destination have distinct ports, as long as there
     * are enough of them, and pings have distinct ids: *)
    (*$R make
        let sim = Simulation.make ~realtime:false "nat-collisions" in
        let a = Ip.Addr.of_string in
        let public = a "80.82.17.127"
        and far = a "80.82.17.1" and far2 = a "80.82.17.2" in
        let host i = a (Printf.sprintf "192.168.0.%d" i) in
        let make_nat () =
            (* Only three ports: *)
            let st = State.make ~min_port:65533 ~parent:sim.root public in
            let nat = make st in
            let out = ref None and into = ref None in
            nat.out.set_read (fun bits -> out := Some bits) never_busy ;
            nat.ins.set_read (fun bits -> into := Some bits) never_busy ;
            (* What comes out, if anything, of writing [bits] there: *)
            let via (dev : dev) r bits =
                r := None ;
                dev.write bits ;
                Option.map (fun b -> Result.get_ok (Ip.Pdu.unpack b)) !r in
            st, via nat.ins out, via nat.out into in
        let udp src src_port dst dst_port =
            Udp.Pdu.(make ~src_port:(Udp.Port.o src_port)
                          ~dst_port:(Udp.Port.o dst_port)
                          empty_bitstring |> pack) |>
            Ip.Pdu.make Ip.Proto.udp src dst |> Ip.Pdu.pack in
        let assert_int msg = assert_equal ~msg ~printer:string_of_int in
        let num_distinct l = List.length (List.sort_unique Int.compare l) in
        let _, send, reply = make_nat () in
        let connect i dst =
            let ip = Option.get (send (udp (host i) 1234 dst 80)) in
            i, dst, fst (Result.get_ok (Ip.Pdu.get_ports ip)) in
        let port_of (_, _, port) = port in
        (* Whether the reply reaches the host that connected: *)
        let is_tracked (i, dst, port) =
            match reply (udp dst 80 public port) with
            | None -> false
            | Some ip -> ip.Ip.Pdu.dst = host i in
        let cnxs = List.init 3 (fun i -> connect (i + 1) far) in
        assert_int "distinct ports" 3 (num_distinct (List.map port_of cnxs)) ;
        assert_bool "all tracked" (List.for_all is_tracked cnxs) ;
        let other = connect 4 far2 in
        assert_bool "another destination is tracked" (is_tracked other) ;
        assert_bool "and takes no port" (List.for_all is_tracked cnxs) ;
        let extra = connect 5 far in
        assert_bool "one too many is tracked" (is_tracked extra) ;
        assert_int "in place of a single one"
            2 (List.length (List.filter is_tracked cnxs)) ;
        assert_bool "to the same destination" (is_tracked other) ;
        let _, send, _ = make_nat () in
        let ping i =
            let ip =
                Icmp.Pdu.(make_echo_request i 1 |> pack) |>
                Ip.Pdu.make Ip.Proto.icmp (host 1) far |> Ip.Pdu.pack |>
                send |> Option.get in
            match Icmp.Pdu.unpack (ip.Ip.Pdu.payload :> bitstring) with
            | Ok Icmp.Pdu.{ payload = Ids (id, _, _) ; _ } -> id
            | _ -> assert_failure "not a ping" in
        assert_int "distinct ids" 200 (num_distinct (List.init 200 ping)) ;
        (* Two external ports leading to the same internal one, from the same
         * remote port: the last one only is tracked. *)
        let st, _, reply = make_nat () in
        st.port_forwards <-
            List.map (State.port_forward ~proto:Ip.Proto.udp ~internal_port:80
                                         (host 1)) [ 8080 ; 8081 ] ;
        List.iter (fun port ->
            assert_bool "forwarded" (reply (udp far 1234 public port) <> None) ;
            assert_int "incoming keys" 1 (Hashtbl.length st.inc_cnxs_h) ;
            assert_int "outgoing keys" 1 (Hashtbl.length st.out_cnxs_h)
        ) [ 8080 ; 8081 ; 8080 ]
     *)
    (*$>*)
end
