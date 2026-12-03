# The simulation document

A *document* is a network written down: the file the administration interface
saves, and the file `robinet` runs.

```
% robinet examples/packet-pair.json          # run that network
% robinet --ui examples/packet-pair.json     # and watch it in a browser
% robinet --admin                            # an empty one, to build in the UI
```

It holds the network and nothing of the simulation running it: no clock, no
counters, nothing that was going on. It is JSON, indented when saved, and meant
to be read and edited by hand as much as by the interface.

This describes what goes in one. The wire schema is in
[openapi.yaml](openapi.yaml) (`Topology`); the catalogue of devices is
`device.ml`, which is the one place a device type is declared, and the one
place to look when this file has gone stale.

## The whole of it

```json
{
  "version": 1,
  "name": "two-hosts",
  "devices": [ ... ],
  "startup": [ ... ]
}
```

| key | meaning |
| --- | --- |
| `version` | Currently 1. Bumped only when an older robinet would read a newer document *wrongly* rather than merely incompletely. |
| `name` | What the network is called. A label: loading renames nothing. `robinet` names the simulation after it, or after the file when it is blank. |
| `devices` | Everything the network is made of, in the order it must be built. |
| `startup` | What to ask of it once it stands. May be left out; see below. |

Loading is all or nothing for the shape of the network: a device that cannot be
built takes the whole load with it and leaves the simulation empty. A *property*
that will not take is a different matter — it is reported and skipped, and the
network still loads, because it is still the network that was asked for.

## A device

```json
{ "type": "host",
  "path": "h1",
  "at": { "lat": 48.8566, "lon": 2.3522 },
  "params": { "static-ip": "192.168.0.1" },
  "properties": { "eth": { "loss": 0.01 } } }
```

| key | meaning |
| --- | --- |
| `type` | A catalogue entry: `host`, `switch`, `hub`, `router`, `gateway`, `portal`, `recorder`, `replayer`, `synthesizer`, `cable`, `note`. |
| `path` | Where it sits, relative to the simulation's root. The last component is its own name, the rest its parent — `"h1"` at the root, `"rack/h1"` inside something already listed. |
| `at` | Where it is in the world, or `null`. Beside the parameters and not among them: a place is not something a device is configured with. |
| `params` | What it is built with (below). Anything left out takes its default. |
| `properties` | What it is configured with, once built (below). |

Only `type` and `path` are required. `at`, `params` and `properties` may be
left out entirely when there is nothing to say — written `null` or empty means
the same — which is what the examples below do, and what a save from the
interface does too.

**Order matters.** Devices are built in the order they are listed, and each is
configured as it is built, so a cable must come after both of the things it
joins. That order is also what makes a cable negotiate against what its two
interfaces advertise: negotiation happens when a cable is plugged, and a cable
is always younger than both its ends.

A negotiation settles on the fastest speed both ends advertise, and on full
duplex only if both are up for it: a link runs at one speed, not at a list of
them. **Two ends with no speed in common make no link at all** — not a slow
one. Nothing says so but a `Failed negotiation` warning in the interface's log,
and the interface then drops everything, sent or received. So the two ends of
every link must be given overlapping `speeds`. A port that advertises nothing
in particular, a recorder's, takes whatever the other end offers. A tap
advertises nothing of its own either, but it does not answer for itself: it
passes the question across to the far side of the link it is cut into, so the
two ends settle with each other.

## How values are written

| kind | written as | example |
| --- | --- | --- |
| optional anything | `null` for nothing | `"caplen": null` |
| address, netmask, MAC, CIDR | a string | `"192.168.0.1"`, `"02:52:01:00:00:01"`, `"192.168.0.0/24"` |
| one of a list of choices | its number | `"speed": 1` (100Mbps) |
| several of them | a list of numbers | `"speeds": [0, 1, 2, 3, 4]` |
| a duration | seconds, as a number | `"interval": 1.0` |
| a length | meters | `"length": 10.0` |
| a gateway | a MAC *or* an IP, whichever it reads as | `"via": "203.0.113.5"` |
| one end of a cable | the **path** of a device in this document | `"from": "h1"` |

A cable's ends are widget ids over the API and paths in a document: the file
describes a network and not one instance of one, and must load into a
simulation whose widgets were built afresh.

**Any single value may be written as a string**, whatever the table above says
it is: `"ports": "5"` is the `"ports": 5` beside it, and so are `"loss":
"0.01"`, `"full duplex": "true"` and `"speeds": ["5", "7"]`. What it is to be
read as is the document's to say and never the spelling's, so a string that
does not read as one is refused as loudly as a wrong value is. Only single
values, though: a list is a list and an object an object, however their
contents are written.

Ethernet speeds are numbered `0`–`8`: 10Mbps, 100Mbps, 1Gbps, 2.5Gbps, 5Gbps,
10Gbps, 25Gbps, 40Gbps, 100Gbps. A hub accepts the first two only.

A router's `load balancing` is numbered `0`–`3`: first matching, track flow,
random, round robin. It says which of the most specific routes that matched a
packet actually carries it — see *Routing tables* below. A router interface's `reverse path
filter` is numbered `0`–`2`: off, strict, loose.

## Environment variables

A value written as a string is also what lets a document be parameterised: a
document names environment variables in its values, and what they stand for
is text.

```json
{ "type": "switch", "path": "sw", "params": { "ports": "$NB_PORTS" } }
```

`$NAME` and `${NAME}` are that variable, and `${NAME:-8}` is one that need not
be set. **A variable that is not set and has no default is refused**, naming
itself, rather than read as nothing: a misspelt name that quietly became `""`
would go wrong a long way from the line that wrote it.

`$$` is a dollar, and so is a `$` that begins no name — `"costs $5"` is five
dollars. What a variable stands for is not looked at again, so a value holding
a `$` is a value. Values only: a key is the name of a parameter or of a
property.

They are expanded once, as the document is read, so saving the network writes
what it was built with and not the names it was written with. Saving also
doubles every `$` that would otherwise begin a variable or a `$$`, so that a
saved network reads back as it was saved.

A document arriving over the API is read the same way, but in an empty
environment, since a file is read on behalf of whoever started `robinet` and a
request is not: there, `${NAME:-8}` is its default, `$$` is still a dollar, and
a bare `$NAME` is refused.

## The catalogue

What a device is *built* with is a short list — the few things one is asked for
when buying the real thing. Everything else is a property, set afterwards on the
thing itself.

### host

A machine with a single network adapter. With `static-ip` or `addresses` it
is configured statically; with neither it goes looking for a DHCP server,
which gives IPv4 only — and with `SLAAC` too, it is dual-stack.

| param | kind | default | |
| --- | --- | --- | --- |
| `static-ip` | optional string | `null` | Its IPv4 address, such as `"10.0.0.1"`, or with a prefix length, `"10.0.0.1/24"`, which then wins over `netmask`. |
| `netmask` | optional string | `"255.255.255.0"` | What it can reach without a gateway. A DHCP client is told by its lease and has this only to fall back on. |
| `addresses` | list of strings | `[]` | Its other addresses, of either family, each with its prefix length: `["2001:db8::1/64"]`. One without is alone on its subnet. |
| `SLAAC` | bool | `false` | Takes IPv6 addresses and the default IPv6 route from router advertisements. |
| `DAD` | bool | `false` | Uses its static IPv6 addresses only once duplicate address detection has found no other node with them. |
| `path MTU discovery` | optional bool | `null` | Sends IPv4 with don't-fragment set and takes the path MTUs routers report for it. Unset, only on a host with IPv6. |
| `path MTU timeout` | optional 1…4294967295 | `600` | Seconds a learnt path MTU holds; `null`, forever. |
| `MTU plateaus` | list of 68…65535 | `[68,296,508,1006,1492,2002,4352,8166,17914,32000]` | The path MTUs to guess from when an error does not tell one (RFC 1191). |
| `min path MTU` | 68…65535 | `68` | The smallest IPv4 path MTU taken from an error. |
| `gateway` | optional string | `null` | Where to send what is not on its subnets, for the family of that gateway. Both families need the adapter's `gateways`. |
| `nameserver` | optional string | `null` | Which DNS server to ask, of either family. It is asked for the addresses of the families the host has one of. |
| `search suffix` | optional string | `null` | Appended to the names it resolves. |
| `MAC` | optional string | `null` | Drawn at random when left out. |

A host with an IPv6 address or `SLAAC` also takes the link-local address of
its MAC, `fe80::` and the modified EUI-64 of it
(`02:52:0a:00:00:02` gives `fe80::52:aff:fe00:2`). With `SLAAC` it then
solicits routers and, from each advertisement, takes an address of its MAC in
every /64 prefix marked autonomous, and the advertising router as default IPv6
route after those of its adapter's `gateways`. An address is used only once
duplicate address detection has found no other node with it, a second later;
until it is, nothing is answered for it. With `DAD` its static IPv6 addresses
are checked the same way; otherwise they are used from boot. A SLAAC address
goes when its prefix's
valid lifetime runs out, and the route when the router lifetime does, unless a
later advertisement renews them; a router lifetime of 0 withdraws the route at
once. Those addresses are listed, read only, in its `autoconfigured
addresses`. An advertised MTU from 1280 to the adapter's sizes the IPv6
packets and TCP segments of the connections opened after it, and an advertised
hop limit other than 0 is what those packets, and later replies and pings, are
sent with.

A host does path MTU discovery. A router's *packet too big*, or with
`path MTU discovery` its *fragmentation needed*, about a packet the host sent,
lowers the MTU of the path to that destination: the open connections send
smaller segments at once, resending those that were dropped, and the later
ones start with them. A UDP datagram that was dropped is lost; the next ones
leave in fragments, which hosts reassemble. The MTU reported is raised to 1280 for IPv6 and
`min path MTU` for IPv4, or guessed from `MTU plateaus` if it is 0; an error
about a TCP segment not in flight, or that would not lower the MTU, is
ignored. What it learnt is listed, read only, in `path MTUs`, until it expires.

A DHCP lease may also bring an interface MTU, from 68 to the adapter's, which
then sizes its IPv4 packets and TCP segments, and a `path MTU timeout` and
`MTU plateaus` that replace its own while it holds the lease.

### switch

Forwards frames to the port it last saw their destination on.

| param | kind | default | |
| --- | --- | --- | --- |
| `ports` | 2…1024 | `8` | How many cables it takes. |
| `speeds` | list of speeds | `[0,1,2,3,4]` | What every port advertises. |
| `full duplex` | bool | `true` | |
| `MACs` | 1…1000000 | `1024` | How many addresses it remembers at once. |

### hub

A repeater: whatever reaches one port leaves by every other.

| param | kind | default | |
| --- | --- | --- | --- |
| `ports` | 2…1024 | `8` | |
| `speed` | `0` (10Mbps) or `1` (100Mbps) | `1` | One fixed speed, as a real repeater has. |

A hub advertises that one speed and half duplex, and nothing besides, so every
interface plugged into one must keep `0` or `1` among its own `speeds` or the
link will not come up.

### tap

A passive device that copies a link without taking part in it. What crosses
between ports 0 and 1 is forwarded unchanged, and copied to **port 2 on its way
from 0 to 1, port 3 on its way back**. Those last two are outputs: whatever is
plugged into one of them is never heard on the link.

Nothing to build it with, and nothing to configure: no params, no properties,
no power switch. It has no speed of its own either, which is the reason to
reach for one. A link that is to be watched can be cut with a hub, but a hub is
a 10 or 100Mbps device and drags every interface on its segment down with it.

A tap is instead **transparent to negotiation**: asked what it can do, it
points at whatever is on the far side of the link, so the two ends settle with
each other exactly as they would on a bare cable. Two 5Gbps adapters stay at
5Gbps; two ends with no speed in common still make no link, rather than being
quietly bridged. Until the second cable is there the first has nothing to
settle against and its end stays down — plugging the second one settles both,
so the order the two cables are written in does not matter.

A recorder takes as many cables as it is given, so both directions usually go
to the same one: a cable from port 2 and another from port 3, both to the
recorder. With only one of the two, only that direction is written down.

### policer

Drops what goes from port 0 to port 1 beyond some limits; what goes from port 1
to port 0 passes as it is. Like a tap, it is transparent to negotiation. It has
a power switch, and passes nothing while off.

| param | kind | default | |
| --- | --- | --- | --- |
| `start` | `0` (at power on) or `1` (at first packet) | `0` | When the duration starts counting. |
| `max packets` | optional int | `null` | How many packets may pass. |
| `max volume` | optional int | `null` | How many bytes of frames may pass. |
| `max duration` | optional duration | `null` | For how long frames may pass. |
| `max packet rate` | optional float | `null` | Packets per second. |
| `max throughput` | optional float | `null` | Bytes of frames per second. |
| `max syns` | optional int | `null` | How many TCP SYNs (without ACK) may pass. |
| `max syn rate` | optional float | `null` | TCP SYNs (without ACK) per second. |

A limit on a total (packets, volume, duration), once reached, drops everything
until its flag (`max packets reached`, `max volume reached`, `expired`) is
reset to false, which starts its count again (the duration from then, or from
the next packet). A limit on a rate drops what goes beyond it, a second's worth
(at least one packet or SYN) being allowed at once. The limits on SYNs (TCP SYNs without ACK, that open
connections, over IPv4 or IPv6, VLAN-tagged or not) work the same, but drop
only SYNs: `max syns`, once reached, drops them until `max syns reached` is
reset. The `dropped` metric counts what was dropped, by the limit that dropped
it (`max-packets`, `max-volume`, `expired`, `max-packet-rate`,
`max-throughput`, `max-syns`, `max-syn-rate`).

### firewall

Passes the IP packets, IPv4 or IPv6, between its inside, port 0, and its
outside, port 1, that its rules accept. Like a tap, it is transparent to negotiation.
It has a power switch, and passes nothing while off.

| param | kind | default | |
| --- | --- | --- | --- |
| `inside rules` | list of rules | `[{"verdict": 0, "CIDR": "0.0.0.0/0", "TCP flags": []}, {"verdict": 0, "CIDR": "::/0", "TCP flags": []}]` | For the addresses on the inside. |
| `outside rules` | list of rules | `[{"verdict": 0, "CIDR": "0.0.0.0/0", "TCP flags": []}, {"verdict": 0, "CIDR": "::/0", "TCP flags": []}]` | For the addresses on the outside. |
| `uninspectable` | `0` (accept) or `1` (deny) | `1` | For what is neither IP nor ARP, or carries IP in IP (protocols 4, 41 and 47, past IPv6 extension headers). |
| `MAC` | optional string | `null` | The Ethernet source that what goes out must have. |

A rule is `{"verdict": 0, "CIDR": "10.0.0.0/8", "TCP flags": []}`, `0`
accepting and `1` denying, IPv4 or IPv6; an address stands for itself alone
(/32 or /128). Or it is on TCP flags instead, with a `null` CIDR, and matches
the segments that have all those flags raised, whatever their addresses:
`{"verdict": 1, "CIDR": null, "TCP flags": [4, 6, 7]}` denies those with SYN,
CWR and ECE. The flags are numbered `0`–`7`: URG, ACK, PSH, RST, SYN, FIN,
CWR, ECE. Either field may be left out: `"TCP flags"` for none, `"CIDR"`
for `null`. The rules are tried in
order, the first that matches decides, and an address none matches is
denied.

The inside rules judge the source of what goes out and the destination of what
comes in; the outside rules the other address. A quoted IP header, in an ICMP
error, is judged the other way round, as it travelled the other way; and an
ICMP error that comes in is judged by its quoted header only, so that the
routers that send them need not be accepted; so is an ICMPv6 error. The TCP
flags of a quoted header are not read, and nor are those of a fragment but
the first. ARP
passes, and so does neighbor discovery (ICMPv6 with a hop limit of 255).

The `passed` and `dropped` metrics count packets by `direction` (`out` from
port 0, `in` from port 1), and dropped ones by `cause` too (`inside`,
`outside`, `TCP flags`, `MAC`, `uninspectable`).

### router

Forwards packets between its interfaces. It arrives with an **empty routing
table** and interfaces with no address: where a packet goes is configuration,
not something the machine is built with. See *Routing tables* below.

| param | kind | default | |
| --- | --- | --- | --- |
| `ports` | 1…1024 | `4` | Interfaces, one cable each. |
| `speeds` | list of speeds | `[0,1,2,3,4]` | What every interface advertises. |
| `MAC range` | string | `""` | Leading octets every interface's address shares (`"00:11:22"`), the rest drawn at random. |
| `MACs` | string | `""` | The addresses themselves instead, comma separated, one per port. |

`speeds` is what every interface starts with; one that is to differ is set on
its own afterwards, under `"#0"`… in `properties`.

### gateway

A router with a NAT, a DHCP server and a resolver behind it. **Port 0 is the
outside, port 1 the network it serves.**

| param | kind | default | |
| --- | --- | --- | --- |
| `public address` | string | `"192.0.2.1"` | What it is known by outside, and what it translates its LAN to. |
| `public netmask` | optional string | `null` | Left out, everything outside is directly reachable — right for a gateway plugged into a LAN of real machines, wrong for one hanging off a router. |
| `public gateway` | optional string | `null` | Where to send what that netmask does not cover, as an IP or a MAC. |
| `LAN` | string | `"192.168.0.0/24"` | The network behind it. Its **first** address is the gateway, and the pool it hands out starts at the second. |
| `LAN IPv6` | optional string | `null` | An IPv6 prefix for the network behind it, such as `"2001:db8:1::/64"`, routed without translation. Its first address, `::1`, is the gateway's. |
| `public IPv6` | optional string | `null` | Its IPv6 address outside, with its prefix length. |
| `public IPv6 gateway` | optional string | `null` | Where to send the IPv6 that prefix does not cover, as an IP or a MAC. |
| `max connections` | 1…1000000 | `500` | Translations its NAT holds at once. |
| `MAC` | optional string | `null` | Its address on the LAN side, which is the one the machines behind it send to. |

IPv6 is not translated: without `LAN IPv6` the gateway forwards none, and with
it it advertises that prefix to the machines behind it, which configure
themselves with `SLAAC` (there is no DHCPv6). Its own IPv6 addresses answer as
a router's do, each only on its side: ping, and errors for TCP and UDP, but no
DHCP or DNS. The outside must route that prefix to `public IPv6`.

On the LAN a gateway is **one machine at one address**: `.1` is where its
clients send what is to be forwarded, and also the DHCP server that leased them
their own address, the resolver they were told to use, and what answers their
pings. Inside there are two things wearing that address — a router for what is
passing through and a server for what is addressed to the gateway itself — and
which of them gets a frame is settled by reading it, not by giving them an
address each.

That inside is not a length of wire: nothing collides on it and it has no speed
of its own, so a gateway neither slows down what crosses it nor drops a reply
that comes back while it is still sending. The LAN cable negotiates with the
router's first interface, which is the adapter really behind that socket, and
the server's adapter is set to match. So the LAN runs as fast as its two ends
agree on; put a hub on it and it is the hub, as ever, that decides.

Sharing `.1` has one consequence for the router: an ARP for the server's
address is one for its own, which nobody answers. So its LAN interface learns
the neighbours on its subnet from what they send (`learn neighbors from
incoming` at subnet), and that is how it finds the server.

### portal

Opens a real interface of the machine and exchanges packets with the real world.
**The portal's name is the interface's name.** Switching it on opens the
interface, so the interface must exist by then — `robinet --portals=veth` makes
a namespace and a veth pair for every portal of every document it loads. A
portal turns its simulation over to the wall clock.

A portal passes on frames as it captures them, checksums and sizes included, so
what sends into it must not leave those to offloading: with checksum offload
on, the next kernel drops the packet, and with segmentation offload on, robinet
is handed TCP segments far larger than the MTU. `--portals=veth` turns both off
(with `ethtool -K <portal>-ns tx off`) on the end of the pair in the namespace.

| param | kind | default | |
| --- | --- | --- | --- |
| `promisc` | bool | `true` | |
| `filter` | string | `""` | pcap filter for what to capture. |
| `caplen` | optional 1…65535 | `null` | Defaults to a whole frame at the interface MTU: the MTU plus 18 bytes, for the Ethernet header and a VLAN tag. |

A veth sends as fast as the kernel writes, so the portal stands for the real
machine's adapter: what it captures goes onto the cable one frame after the
other at the speed the cable negotiated, a burst waiting in the portal's queue
rather than colliding at the other end. A frame captured while that queue is
full is dropped, and counted as `rx-dropped` in its `volume`.

With `--portals=veth`, the end in the namespace also sends no faster than that
speed, through a `tbf` qdisc holding `tx queue length` frames: the queue is then
in the sender's kernel, where a sender that does not pace itself is made to
wait. Before any cable is plugged, the qdisc holds it to 10Mbps, the lowest
speed, and it follows every speed negotiated after that.

| property | kind | default | |
| --- | --- | --- | --- |
| `tx queue length` | 0… | `1000` | Frames that may wait for the link, as Linux's `txqueuelen`. |
| `shaping` | string, read-only | `"none"` | The speed the namespace's end is held to; `none` when robinet did not make the interface, or `failed: …`. |

### recorder

Writes every packet that reaches it into a pcap file. One port. It has no power
switch: naming a file opens it and starts the recording, and emptying the name
ejects it.

What is written waits in a buffer and reaches the disk when the file is ejected
or when robinet quits, which a `SIGKILL` does not let it do. Set `flush` to
read a recording while it fills, at the price of a write per packet.

| param | kind | default | |
| --- | --- | --- | --- |
| `file name` | optional string | `null` | A file in the pcap library, `/tmp` by default. Nothing is recorded until there is one. |
| `flush` | bool | `false` | Push every packet out as it is written. |
| `caplen` | optional 1…65535 | `null` | |
| `DLT` | optional int | `1` | 1 is EN10MB. |

### replayer

The dual of a recorder: plays a pcap file into whatever is plugged into it. No
power switch either; it is started with the `start replay` action.

| param | kind | default | |
| --- | --- | --- | --- |
| `file name` | optional string | `null` | A file in the pcap library. |
| `loop` | bool | `false` | Start again from the beginning at the end. |

### synthesizer

A traffic generator: emits a stream of packets it makes up. What it emits is
three properties — see *The packet synthesizer* below.

| param | kind | default | |
| --- | --- | --- | --- |
| `adapters` | 1…1024 | `1` | Ethernet adapters, one cable each. All are driven by the same generators. |
| `speeds` | list of speeds | `[0,1,2,3,4]` | |
| `independent` | bool | `false` | Whether every adapter draws its own values rather than emitting the very same packets. |

### cable

Joins two devices, and delays and corrupts what crosses it. The one device that
cannot exist on its own, which is why its two ends are parameters: a cable with
one end loose is not a cable that needs finishing, it is nothing at all.

| param | kind | default | |
| --- | --- | --- | --- |
| `from`, `to` | path | — | The two devices. |
| `from port`, `to port` | optional int | `null` | Which port of each; left out, the first free one. |
| `length` | optional meters | `null` | Left out, the distance between the two points on the map — and nothing at all when either end is not placed. |
| `propagation speed` | optional 0.1…1 | `0.7` | How fast a signal travels along it, as a fraction of the speed of light in vacuum. |
| `error rate` | 0…1 | `0.0` | Faulty bits per bit transmitted. |

Those two are what give a cable its latency: what crosses it is delayed by
`length / propagation speed` seconds, the default 0.7 being roughly what real
fibre does. The distance read off the map is the great-circle distance between
the two `at` points.

### note

Something written on the map: no ports, no power, nothing to simulate.

| param | kind | default | |
| --- | --- | --- | --- |
| `text` | string | `""` | |

## Properties

Parameters build a device; properties configure it. They are keyed by the path
of the widget that carries them **relative to the device**, the empty string
being the device itself:

```json
"properties": {
  "": { "routes": [ ... ] },
  "nat": { "port forwards": [ ... ] },
  "#0": { "loss": 0.01 }
}
```

The parts too, because that is where much of the configuration lives: a
router's interfaces are `#0`, `#1`…, a host's adapter is `eth`, a
synthesizer's are `eth0`, `eth1`…, and a gateway is a whole box of parts.

Only what can be set is worth writing: metrics, and answers that are worked out
rather than chosen, a save leaves out. What each holds, by the path it is
under:

| device | path | properties |
| --- | --- | --- |
| host | `""` | `static-ip`, `static-netmask`, `addresses`, `SLAAC`, `DAD`, `nameserver`, `hostname`, `search suffix`, `prefer IPv6` |
| | `eth` | *its adapter* |
| switch | `""` | `cut-through` |
| | `#0`… | *its ports* |
| hub | `""` | `speed` |
| tap | | *none* |
| policer | `""` | `max packets`, `max volume`, `max duration`, `max packet rate`, `max throughput`, `max syns`, `max syn rate`; the flags `max packets reached`, `max volume reached`, `max syns reached`, `expired` (which are only reset); and, read only, `start`, `packets`, `volume`, `syns`, `elapsed` |
| firewall | `""` | `inside rules`, `outside rules`, `uninspectable`, `MAC` |
| router | `""` | `routes`, `errors probability`, `errors delay`, `errors rate limit`, `errors burst`, `cut-through bytes`, `load balancing`, `buffer capacity`, `drop hop-by-hop`, `drop segment routing`, `drop IPv6 fragments` |
| | `#0`… | *its interfaces*, and `link fragmentation`, `max queue delay`, `errors probability`, `errors delay`, `router advertisements`, `router lifetime`, `cur hop limit`, `reverse path filter` |
| | `admin` | `hostname`, `search suffix`, `prefer IPv6` — the stack answering for all the router's addresses, whichever interface they arrive at |
| gateway | `router`, `router/#0`, `router/#1` | *a router and its two interfaces* |
| | `nat` | `min port`, `port forwards`, `NAT pings`, `send errors`, `answer pings` |
| | `srv`, `srv/eth` | *the host it serves DHCP and DNS from* |
| | `srv/dhcpd` | `authoritative`, `lease time`, `netmask`, `broadcast`, `gateway`, `DNS`, `NTP`, `domain name`, `MTU`, `path MTU timeout`, `MTU plateaus` |
| | `srv/named` | `default TTL` |
| recorder | `""` | `file name`, `recording`, `flush` |
| replayer | `""` | `file name`, `loop` |
| synthesizer | `""` | `emitting`, `generators`, `stream`, `packet`, `independent` |
| | `eth0`… | *its adapters* |
| cable | `""` | `length`, `propagation speed`, `error rate` |
| note | `""` | `text` |

*An Ethernet adapter* is `speeds`, `full-duplex` and `inter-frame-gap`, and on
one with an IP stack above it also `MTU` (68…65535), `gateways`, `delay`,
`loss`, `answer neighbor requests`, `accept neighbor announcements`, `learn
neighbors from incoming` and `neighbor timeout` — a loss of 0.01 drops one frame in a hundred, which
is how a machine is made to misbehave without touching the cable. `gateways`
rows are `{"destination": "0.0.0.0/0", "via": "10.0.0.1"}`, IPv4 or IPv6,
`via` an IP or a MAC, or `null` for reaching the destination directly; a
`destination` address beside a dotted `mask`, as older simulations have it,
still reads. An adapter carries IPv4 and IPv6 alike, and finds a neighbour's
hardware address with ARP for the one and neighbor discovery for the other: it
learns it when it asks for it, or when the neighbour asks for its own, and
forgets it `neighbor timeout` seconds after it last learnt it (60 unless set;
unset, never), to ask again for the next frame; with
`accept neighbor announcements` it also learns one that merely announces
itself (see `announce addresses` below), which is what spares the first frame
to a neighbour the wait of an exchange. It is off unless set, as on most real
machines. `answer neighbor requests`, on unless unset, has it answer the ARP
requests and neighbor solicitations for its own addresses; off, it still asks
for others' with them, as an adapter whose addresses some other stack answers
for. `learn neighbors from incoming` (`0`–`2`: never, subnet, always) has it
also learn the sender of every IP packet it receives, from the frame that
brought it: never, unless set, as real machines do; only senders on one of its
subnets; or any, a distant one then being reached through whoever handed its packet over. Its MAC is a parameter of the device it belongs to,
not a property: an address is not something a running machine is reconfigured
with.

A router's interface also has `link fragmentation`, on unless set otherwise: an
IPv4 packet longer than the interface's MTU leaves in fragments, unless it says
not to fragment it. One that is not fragmented, either way, is dropped and
reported with an ICMP *fragmentation needed* giving that MTU — as the router's
`errors probability` allows, which at 0 makes it a silent black hole. An IPv6
packet is never fragmented, and is reported with an ICMPv6 *packet too big*.
Hosts act on both (see *host*).
A packet whose next hop does not answer three ARP requests or neighbor
solicitations, a second apart, is dropped and reported with an ICMP *host
unreachable*, or an ICMPv6 *address unreachable*.

IPv6 is routed as IPv4 is, its hop limit standing for the TTL and its errors
reported with ICMPv6, except for link-local addresses and link-scoped
multicast, which are never forwarded. A router's `drop hop-by-hop` and `drop
segment routing`, off unless set, and `drop IPv6 fragments`, on unless set,
drop silently the IPv6 packets to forward that carry a hop-by-hop options
header, a segment routing header or a fragment header, as many networks do;
counted under `extension-dropped`. Otherwise they are forwarded unchanged,
their options left unread.

A router's interface also has its own `errors probability` and `errors delay`,
1 and 0 unless set otherwise. An error about a packet that came in through
that interface is reported with the product of the router's probability and
the interface's, after the sum of both delays.

A router's `errors rate limit`, `null` (no limit) unless set, is how many ICMP
errors it sends per second, all interfaces together, `errors burst` (50) of
them being allowed at once after a silence. *Fragmentation needed* and *packet
too big* are not limited. `errors rate-limited` counts those not sent.

A router's interface's `reverse path filter`, off unless set, silently drops
the packets it receives unless the router's way back to their source leaves
by that interface (strict) or exists at all (loose), as in RFC 3704. The way
back is the route the router's own packet to that source would take: the
first of the most specific that match its destination with `first matching`,
any of them otherwise, so that one of several balanced links does not drop what comes in
through another. A source that is one of the router's addresses never
passes, and unspecified and link-local ones always do. Drops are counted
under the interface's `rpf-dropped`.

A router's interface with an IPv6 address also has a link-local one, from its
MAC as a host's. Its neighbor advertisements say it is a router, without
which a host would drop it from its default routers. With `router advertisements`, off unless set, it advertises
from it the IPv6 prefixes on its link — those of its addresses, and those
routed out of it without a `via` that hold one of them — autonomous if /64,
with its MTU, `router lifetime` (0…9000 seconds, 1800 unless set; 0 is not
to be used as a default router) and `cur hop limit` (0…255, 64 unless set; 0
leaves it to the hosts). It sends three when switched on, 16 seconds apart,
then one every 200 to 600 seconds, and answers solicitations within half a
second. The prefixes are valid for 30 days.

A router's `buffer capacity` is the RAM, in bytes, it holds the frames waiting
for an interface to be free in. A third of it is reserved to the interfaces in
equal parts; the rest is shared, and taken by whichever interface fills its own
share first. A frame that fits in neither is dropped, and counted under
`tail-dropped` for the port it was to leave by.

Whatever RAM is left, an interface never queues more than its `max queue
delay` (0.2 secs unless set otherwise) at the speed it negotiated: a frame
that would wait longer is dropped and counted the same way, unless the queue
is empty. So a port that came up at 100Mbps on a 10Gbps router holds 200ms of
100Mbps, not of 10Gbps.

Left out, or `null`, the capacity is just what every port needs to fill its
own `max queue delay` at once, worked out from the speeds the links
negotiated as they come and go: 250MB for two ports at 5Gbps, nothing for a
router with no link. `actual buffer capacity` reads what it currently is, and
`buffered` the RAM in use: the reserves, whatever queues, plus what the queues
take from the shared part.

The current list for anything is one request away — `GET
/api/simulations/<s>/widgets/<w>/properties` gives each one's name, kind,
description and whether it can be set just now — and saving a network from the
interface writes out exactly what can be read back, which is the table above.

Properties are restored in the order they are written, which matters where one
is read against another: a synthesizer's `generators` must come before the
`stream` and `packet` that name them.

### Routing tables

A router's `routes` is a list of rows. Of those matching a packet, only **the
most specific** are kept: a route to the router itself (`"output port": null`)
beats any other, then a row testing anything besides the destination
(input port, source, protocol, DSCP or ports) beats one testing the
destination only, then the longest `dst mask` wins (/24 beats /16, which beats
`0.0.0.0/0` and no `dst mask` at all). Any of the tests may be `null`, which is
no test at all:

```json
{ "input port": 0, "src mask": null, "dst mask": "10.0.1.1/24",
  "ip proto": null, "dscp": null, "src port": null, "dst port": null,
  "output port": null, "via": null }
```

| field | |
| --- | --- |
| `input port` | Only packets that came in there. |
| `src mask`, `dst mask` | CIDR the address must fall in, IPv4 or IPv6. |
| `ip proto` | 0…255 (6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6), past IPv6 extension headers. |
| `dscp` | 0…63, the top 6 bits of IPv4's ToS or IPv6's traffic class (46 EF, 0 best effort). May be left out. |
| `src port`, `dst port` | `"80"`, `"1024-65535"`, `"1024-"`, `"-1023"`. |
| `output port` | Where it goes… |
| `via` | …and through which gateway, as an IP or a MAC. `null` for directly. |

Several equally specific rows may match one packet, and `load balancing` says
which of them takes it: the first in table order (the default), the one the source and destination hash to
(so that a flow keeps its path), one at random, or each in turn. Write the same
destination several times, once per outgoing link, and that is how a router is
given more than one way there.

**`"output port": null` is not a route to nowhere: it is a route to the router
itself** — and it is where a router gets its addresses. The first such row that
applies to an interface gives that interface the address *and the netmask* of
its `dst mask`, and each further one another address, of either family. So `"dst mask": "10.0.1.1/24"` with `"input port": 0` makes
interface 0 answer for 10.0.1.1 and treat 10.0.1.0/24 as directly reachable,
while `"10.0.1.1/32"` would make it answer for the same address and need a
`via` to reach anything at all. That is the shape to use between routers, where
every hop is named explicitly. The router answers for each of its addresses
through any interface: a packet for one that comes in through another
interface is matched against these rows as if it had come in through the one
holding it.

### The packet synthesizer

Three properties, which must be written in this order:

`generators` — named integer generators, so the same drawn value can be used in
several places:

```json
[ { "name": "payload size",
    "generator": { "uniform": { "from": 960, "up to (excluded)": 1000 } } } ]
```

One of `{"constant": n}`, `{"increment": {"start": n, "step": n}}`,
`{"uniform": {"from": n, "up to (excluded)": n}}`,
`{"normal": {"mean": f, "standard deviation": f}}`.

`stream` — how many and how far apart:

```json
{ "stop after": 2, "distance": null, "distance from end": true }
```

`stop after` is `null` for forever. `distance` is a number of **bits** to the
next packet, or `null` for back to back — which is also the floor, since a port
cannot start a frame before it has finished the one before it.

`packet` — a stack of layers, outermost first, each field a constant
(`{"const": v}`), a generator (`{"gen": "its name"}`), or `null` for automatic:

```json
[ { "name": "Eth",  "fields": { "source": { "const": "00:11:22:33:44:01" },
                                "destination": { "const": "00:11:22:33:44:02" },
                                "protocol": null, "payload": null } },
  { "name": "Ip",   "fields": { "source": { "const": "10.0.0.1" },
                                "destination": { "const": "10.0.0.2" },
                                "protocol": null, "time to live": null, ... } },
  { "name": "Udp",  "fields": { "source port": { "const": 40000 },
                                "destination port": { "const": 7 },
                                "length": null, "checksum": null,
                                "payload": null } },
  { "name": "Data", "fields": { "gen": "payload size" } } ]
```

A field made of parts — a record, a list, a variant — takes a synth for each
part, or a single one for the whole. TCP `options` is a list, each option an
object naming it with a synth for what it carries: `{"MSS": {"const": 1460}}`,
`{"window scale": null}`, `{"NOP": null}`, `{"SACK permitted": null}`,
`{"SACK": [{"left edge": …, "right edge": …}]}`,
`{"timestamps": {"value": …, "echo reply": …}}`, `{"EOL": …}` (the bytes after
it) or `{"other": …}` (raw bytes, kind and length included).
At most 40 bytes of them, zero padded to a multiple of 4.

IP `options` are alike: `{"NOP": null}`, `{"EOL": …}`, `{"other": …}`,
`{"record route": {"pointer": …, "route": [ "10.0.0.1", … ]}}`, the same for
`"loose source route"` and `"strict source route"`, and
`{"timestamp": {"pointer": …, "overflow": …, "stamps": …}}`, the stamps being
one of `{"timestamps": [ … ]}`, `{"addresses and timestamps": [{"address": …,
"timestamp": …}]}` or `{"prespecified": [ … ]}`. Pointers count bytes from the
start of the option, from 1. Left automatic, a route or a list of stamps has
one empty slot.

IPv6 `extensions` are a list in packet order; `next header` names the upper
layer and the chain is rebuilt from the list. Each is
`{"hop-by-hop options": [ … ]}` or `{"destination options": [ … ]}`,
`{"routing": …}`, `{"fragment": {"offset": …, "more fragments": …, "id": …}}`
(offset in 8-byte units) or `{"other": {"type": …, "body": …}}` (the bytes
after the next header byte, length included). Options are `{"Pad1": null}`,
`{"PadN": …}` (that many zero bytes), `{"PDM": {"scale DTLR": …,
"scale DTLS": …, "PSN this packet": …, "PSN last received": …,
"delta time last received": …, "delta time last sent": …}}`,
`{"alternate marking": {"flow monitoring id": …, "loss": …, "delay": …}}`,
`{"minimum path MTU": {"minimum": …, "returned": …, "R": …}}` or
`{"other": …}` (type and length included). A routing header is
`{"segment routing": {"segments left": …, "flags": …, "tag": …,
"segments": [ "2001:db8::1", … ], "TLVs": [ … ]}}`, segments final destination
first and TLVs `{"Pad1": null}`, `{"PadN": …}`, `{"HMAC": {"D": …, "key id": …,
"HMAC": …}}` or `{"other": …}`; or `{"other": {"type": …, "segments left": …,
"data": …}}`. Headers are padded to a multiple of 8 bytes with Pad1 or PadN
(zeroes for an other routing header). Left automatic, a segment list has one
empty slot and segments left points at its last segment.

An automatic value is a *plausible* one and not any the field could hold: a
protocol number says what is above it, a length counts what is below, a TTL is
64, an IP id is the previous packet's plus one, IP and TCP options and IPv6
extensions are none. `Data` is the raw bottom layer and its whole `fields` is
one value: from a generator, it is that many random bytes. Layer names are `Eth`, `Arp`, `Ip`, `Ip6`, `Udp`,
`Tcp`, `Icmp`, `Icmp6`, `Dns`, `Dhcp`, `Vlan`, `Sll`, `Pcap`, `Data`; a field left out
of `fields` is refused, so write them all, `null` for the ones to leave alone.

A synthesizer emits nothing until `emitting` is set. Set in a document, it
starts when the box is switched on.

## The startup list

A document says what a network is *made of*; the startup list says what is to
be *done* to it, once all of it stands and is answering.

```json
"startup": [
  { "path": "h1", "action": "power on" },
  { "path": "h1", "action": "ping",
    "params": { "target": "192.168.0.2", "count": 3 } }
]
```

`path` and `action` are required, `params` only when the action takes some.
The path is relative to the simulation's root — a path and not an id, since the
list outlives the process that wrote it. The entries start in order, at one
instant of the clock, unless told to wait (below).

An entry may also say when, and how many times:

```json
{ "path": "h1", "action": "ping", "params": { "target": "192.168.0.2" },
  "delay": 10, "repeat_after": 5, "times": 3 }
```

| field | means | left out |
| --- | --- | --- |
| `delay` | seconds to wait before the first run | `0`: straight away |
| `repeat_after` | seconds from the end of one run to the start of the next | no repeat |
| `times` | how many runs in all, at least 1 | until cancelled, if `repeat_after` is set; once otherwise |

`times` without `repeat_after` repeats with no gap. Repeating until cancelled
needs a `repeat_after` above zero.

Repeating is a loop, not a timetable: a run never starts before the one before
it is over, however long that one takes. A run that fails, or is withdrawn —
cancelled, its widget deleted, or its box switched off while it ran — ends the
loop, and cancelling any run of a loop ends the whole of it. The wait between two runs does not draw on the box's
own power, so a loop can switch a box off and on again.

**Every box is born dark**, and what switches it on is its `power on` here. So:

- **An empty or absent `startup` means the power-ons the devices registered as
  they were built** — one for each, in the order they were built. That is what a
  document written before there was a startup list meant, and it is the sane
  default.
- **A list that is present replaces that entirely.** Write one, and every box
  you leave out stays off. The easiest way to get a correct one is to let
  robinet write it: load the document with `"startup": []`, then read
  `GET /api/simulations/<s>/startup`, or save the network from the interface.

What can be asked:

| action | of | params |
| --- | --- | --- |
| `power on`, `power off` | anything with a power switch of its own: hosts, switches, hubs, routers, gateways, portals, synthesizers and **cables** (but not recorders, replayers or notes) | — |
| `announce addresses` | a router, on every port that has an address; or one adapter with an address: a host's `eth`, a router's `#0`… — a gratuitous ARP for each IPv4 address, an unsolicited neighbor advertisement for each IPv6 one | — |
| `ping` | a host | `target` (address or name), `count` (3), `interval` secs (1), `timeout` secs (4) |
| `start TCP server`, `start UDP server` | a host | `port`, how it behaves (below), and for TCP its buffers (below) |
| `start TCP client`, `start UDP client` | a host | `target` (address or name), `port`, `source port` (random), how it behaves (below), when to stop: `duration` secs, `volume` bytes sent and received (both unset), and for TCP its buffers (below) |
| `stop` | a server or a client (below) | — |
| `start replay`, `stop replay` | a replayer | — |
| `flush` | a gateway's `nat`: forgets every connection it tracks, so established ones break | — |
| `set-property` | anything | `name` of one of its properties, and the `value` to give it |

`GET /api/simulations/<s>/widgets/<w>/actions` lists what one widget will
answer to, and what each takes — all but `set-property`, which every widget
answers to and none lists.

`set-property` is what a document's `properties` do, put off or repeated as
the entry says: the value is written as it would be there, and the run comes
to the value it replaced. So a router that swaps between two routing tables
every five minutes is two entries, each setting its `routes` to one of them,
both repeated after ten minutes and the second delayed by five. A property that is not there or cannot be set is
refused as the list starts, delay or not; a value the property will not
take fails its run when it is due, and that ends its loop.

A server or a client runs under a part of its host named after its port —
`h2/server-tcp:5001`, `h1/client-udp:6000` — or, for a client given no source
port, after what it connects to: `h1/client-tcp:10.0.0.2:5001`. That part
shows the bytes `sent` and `received` so far, and answers `stop`. Both ends
take the same `behavior`, one of three shapes: `{"sink": null}` (the default)
discards what comes in, `{"echo": null}` sends it back, and
`{"random": {"min size": 1, "max size": 1000, "interval": 0.5}}` sends messages
of between `min size` and `max size` bytes, `interval` secs apart on average.
Over TCP, both ends also take a `send buffer` (65536 bytes), how much can wait
to be sent before the sender is made to wait, and a `receive buffer` (6291456
bytes), the window advertised to the peer, at most 1073725440; a server gives
them to every connection it accepts, and its part shows them. A
client also stops when the server
closes the connection, and a server or a client stops with the power of its
host or when its part is deleted. The run that started it then ends with what
it exchanged.

One thing to know before putting much in a list: **an entry without a `delay`
runs at time zero**, before anything has settled. A DHCP client waits a few
seconds before its first request, and one with `SLAAC` takes up to four seconds
to configure, so an undelayed `ping` goes out before the host has an address.
Give it a `delay` that outlives the wait.

## Examples

Each of these runs as it stands. Start with `robinet --ui <file>` to watch, or
`robinet --speed=max <file>` to let it go as fast as it will. Add
`--duration=<secs>` to stop the network after that many simulated seconds and
quit, which is what a script wants: nothing to interrupt, and the recordings
are complete when the program is done.

Whatever a run draws at random — the addresses left out of a document, the path
a router balancing at random picks, the moment a DHCP client first asks —
follows from one seed, printed at startup. Runs repeat one another unless
`--seed` is given, which draws a seed from the machine, and `--seed=<n>` runs
again the one that printed that number.

### Two hosts on a cable

```json
{
  "version": 1,
  "name": "two-hosts",
  "devices": [
    { "type": "host", "path": "h1",
      "params": { "static-ip": "192.168.0.1" } },
    { "type": "host", "path": "h2",
      "params": { "static-ip": "192.168.0.2" } },
    { "type": "cable", "path": "h1-h2",
      "params": { "from": "h1", "to": "h2" } }
  ],
  "startup": [
    { "path": "h1", "action": "power on" },
    { "path": "h2", "action": "power on" },
    { "path": "h1-h2", "action": "power on" },
    { "path": "h1", "action": "ping",
      "params": { "target": "192.168.0.2", "count": 3 } }
  ]
}
```

The ping's result — `{"sent": 3, "received": 3, ...}` — is on h1's page in the
interface, and in `GET /api/simulations/0/actions`.

### Three hosts on a switch

The cables say neither port, so each takes the first one free.

```json
{
  "version": 1,
  "name": "one-switch",
  "devices": [
    { "type": "switch", "path": "sw",
      "params": { "ports": 4 } },
    { "type": "host", "path": "h1",
      "params": { "static-ip": "192.168.0.1" } },
    { "type": "host", "path": "h2",
      "params": { "static-ip": "192.168.0.2" } },
    { "type": "host", "path": "h3",
      "params": { "static-ip": "192.168.0.3" } },
    { "type": "cable", "path": "sw-h1",
      "params": { "from": "sw", "to": "h1" } },
    { "type": "cable", "path": "sw-h2",
      "params": { "from": "sw", "to": "h2" } },
    { "type": "cable", "path": "sw-h3",
      "params": { "from": "sw", "to": "h3" } }
  ],
  "startup": [
    { "path": "sw", "action": "power on" },
    { "path": "h1", "action": "power on" },
    { "path": "h2", "action": "power on" },
    { "path": "h3", "action": "power on" },
    { "path": "sw-h1", "action": "power on" },
    { "path": "sw-h2", "action": "power on" },
    { "path": "sw-h3", "action": "power on" },
    { "path": "h1", "action": "ping",
      "params": { "target": "192.168.0.3", "count": 2 } }
  ]
}
```

### A host behind a gateway, by DHCP

No `static-ip`, so the host asks. It is leased 192.168.0.2, the first address
of the pool, and told the gateway itself for both its route out and its
resolver. The ping is aimed at the gateway and asks for eight, because the
first few go out before the lease and are lost: expect four or five answered,
the client waiting a random moment before it asks.

```json
{
  "version": 1,
  "name": "a-gateway",
  "devices": [
    { "type": "gateway", "path": "gw",
      "params": { "public address": "192.0.2.1", "LAN": "192.168.0.0/24" } },
    { "type": "host", "path": "h" },
    { "type": "cable", "path": "gw-h",
      "params": { "from": "gw", "to": "h", "from port": 1 } }
  ],
  "startup": [
    { "path": "gw", "action": "power on" },
    { "path": "h", "action": "power on" },
    { "path": "gw-h", "action": "power on" },
    { "path": "h", "action": "ping",
      "params": { "target": "192.168.0.1", "count": 8 } }
  ]
}
```

### A tap

A tap cut into the cable between two hosts, with a recorder on both of its
mirror ports so that either direction is written down. This writes
`/tmp/a-tap.pcap`: two ARP frames and four ICMP. Neither host is any the wiser
-- and neither is slowed down, which is what a hub in the same place would have
done.

```json
{
  "version": 1,
  "name": "a-tap",
  "devices": [
    { "type": "tap", "path": "tap" },
    { "type": "host", "path": "h1",
      "params": { "static-ip": "192.168.0.1" } },
    { "type": "host", "path": "h2",
      "params": { "static-ip": "192.168.0.2" } },
    { "type": "recorder", "path": "rec",
      "params": { "file name": "a-tap.pcap" } },
    { "type": "cable", "path": "h1-tap",
      "params": { "from": "h1", "to": "tap", "to port": 0 } },
    { "type": "cable", "path": "tap-h2",
      "params": { "from": "tap", "to": "h2", "from port": 1 } },
    { "type": "cable", "path": "tap-rec-out",
      "params": { "from": "tap", "to": "rec", "from port": 2 } },
    { "type": "cable", "path": "tap-rec-in",
      "params": { "from": "tap", "to": "rec", "from port": 3 } }
  ],
  "startup": [
    { "path": "h1", "action": "power on" },
    { "path": "h2", "action": "power on" },
    { "path": "h1-tap", "action": "power on" },
    { "path": "tap-h2", "action": "power on" },
    { "path": "tap-rec-out", "action": "power on" },
    { "path": "tap-rec-in", "action": "power on" },
    { "path": "h1", "action": "ping",
      "params": { "target": "192.168.0.2", "count": 2 } }
  ]
}
```

The ports are spelled out because which is which is the whole of the device:
`0` and `1` are the link, `2` and `3` the copies. The tap itself is not in the
startup list, having nothing to switch on.

### Two routers

Two LANs, a link between them, and a host on each. Every router row of the
first two kinds gives an interface its address; the last two say where the two
networks are. The `/30` between the routers is what lets each reach the other
directly; the `/24`s are what let each reach its own host.

```json
{
  "version": 1,
  "name": "two-routers",
  "devices": [
    { "type": "router", "path": "r1",
      "params": { "ports": 2 },
      "properties": { "": { "routes": [
        { "input port": 0, "src mask": null, "dst mask": "10.0.1.1/24",
          "ip proto": null, "src port": null, "dst port": null,
          "output port": null, "via": null },
        { "input port": 1, "src mask": null, "dst mask": "10.0.0.1/30",
          "ip proto": null, "src port": null, "dst port": null,
          "output port": null, "via": null },
        { "input port": null, "src mask": null, "dst mask": "10.0.1.0/24",
          "ip proto": null, "src port": null, "dst port": null,
          "output port": 0, "via": null },
        { "input port": null, "src mask": null, "dst mask": "10.0.2.0/24",
          "ip proto": null, "src port": null, "dst port": null,
          "output port": 1, "via": "10.0.0.2" } ] } } },
    { "type": "router", "path": "r2",
      "params": { "ports": 2 },
      "properties": { "": { "routes": [
        { "input port": 0, "src mask": null, "dst mask": "10.0.0.2/30",
          "ip proto": null, "src port": null, "dst port": null,
          "output port": null, "via": null },
        { "input port": 1, "src mask": null, "dst mask": "10.0.2.1/24",
          "ip proto": null, "src port": null, "dst port": null,
          "output port": null, "via": null },
        { "input port": null, "src mask": null, "dst mask": "10.0.2.0/24",
          "ip proto": null, "src port": null, "dst port": null,
          "output port": 1, "via": null },
        { "input port": null, "src mask": null, "dst mask": "10.0.1.0/24",
          "ip proto": null, "src port": null, "dst port": null,
          "output port": 0, "via": "10.0.0.1" } ] } } },
    { "type": "host", "path": "h1",
      "params": { "static-ip": "10.0.1.2", "netmask": "255.255.255.0",
                  "gateway": "10.0.1.1" } },
    { "type": "host", "path": "h2",
      "params": { "static-ip": "10.0.2.2", "netmask": "255.255.255.0",
                  "gateway": "10.0.2.1" } },
    { "type": "cable", "path": "r1-h1",
      "params": { "from": "r1", "to": "h1", "from port": 0 } },
    { "type": "cable", "path": "r1-r2",
      "params": { "from": "r1", "to": "r2", "from port": 1, "to port": 0 } },
    { "type": "cable", "path": "r2-h2",
      "params": { "from": "r2", "to": "h2", "from port": 1 } }
  ],
  "startup": [
    { "path": "r1", "action": "power on" },
    { "path": "r2", "action": "power on" },
    { "path": "h1", "action": "power on" },
    { "path": "h2", "action": "power on" },
    { "path": "r1-h1", "action": "power on" },
    { "path": "r1-r2", "action": "power on" },
    { "path": "r2-h2", "action": "power on" },
    { "path": "h1", "action": "ping",
      "params": { "target": "10.0.2.2", "count": 3 } }
  ]
}
```

### A generator

Two UDP datagrams of a hundred-odd random bytes, back to back, from a made-up
machine to a real one, with a recorder watching. `emitting` is set in the
document, so it starts when the box is switched on.

```json
{
  "version": 1,
  "name": "a-generator",
  "devices": [
    { "type": "hub", "path": "hub",
      "params": { "ports": 3 } },
    { "type": "host", "path": "h",
      "params": { "static-ip": "10.0.0.2", "netmask": "255.255.255.0",
                  "MAC": "00:11:22:33:44:02" } },
    { "type": "synthesizer", "path": "gen",
      "params": { "adapters": 1 },
      "properties": { "": {
        "generators": [
          { "name": "payload size",
            "generator": { "uniform": { "from": 100,
                                        "up to (excluded)": 200 } } } ],
        "stream": { "stop after": 2, "distance": null,
                    "distance from end": true },
        "packet": [
          { "name": "Eth",
            "fields": { "source": { "const": "00:11:22:33:44:01" },
                        "destination": { "const": "00:11:22:33:44:02" },
                        "protocol": null, "payload": null } },
          { "name": "Ip",
            "fields": { "type of service": null, "total length": null,
                        "id": null, "don't fragment": { "const": false },
                        "more fragments": null, "fragment offset": null,
                        "time to live": null, "protocol": null,
                        "source": { "const": "10.0.0.1" },
                        "destination": { "const": "10.0.0.2" },
                        "options": null, "payload": null } },
          { "name": "Udp",
            "fields": { "source port": { "const": 40000 },
                        "destination port": { "const": 7 },
                        "length": null, "checksum": null, "payload": null } },
          { "name": "Data", "fields": { "gen": "payload size" } } ],
        "independent": false,
        "emitting": true } } },
    { "type": "recorder", "path": "tap",
      "params": { "file name": "a-generator.pcap" } },
    { "type": "cable", "path": "hub-h",
      "params": { "from": "hub", "to": "h" } },
    { "type": "cable", "path": "hub-gen",
      "params": { "from": "hub", "to": "gen" } },
    { "type": "cable", "path": "hub-tap",
      "params": { "from": "hub", "to": "tap" } }
  ],
  "startup": [
    { "path": "hub", "action": "power on" },
    { "path": "h", "action": "power on" },
    { "path": "gen", "action": "power on" },
    { "path": "hub-h", "action": "power on" },
    { "path": "hub-gen", "action": "power on" },
    { "path": "hub-tap", "action": "power on" }
  ]
}
```

### Playing a capture back

What the previous example recorded, played into another network. A replayer has
no power switch: `start replay` is what sets it going.

```json
{
  "version": 1,
  "name": "a-replay",
  "devices": [
    { "type": "hub", "path": "hub",
      "params": { "ports": 3 } },
    { "type": "replayer", "path": "play",
      "params": { "file name": "a-generator.pcap", "loop": false } },
    { "type": "recorder", "path": "tap",
      "params": { "file name": "a-replay.pcap" } },
    { "type": "cable", "path": "hub-play",
      "params": { "from": "hub", "to": "play" } },
    { "type": "cable", "path": "hub-tap",
      "params": { "from": "hub", "to": "tap" } }
  ],
  "startup": [
    { "path": "hub", "action": "power on" },
    { "path": "hub-play", "action": "power on" },
    { "path": "hub-tap", "action": "power on" },
    { "path": "play", "action": "start replay" }
  ]
}
```

### A whole one

`examples/packet-pair.json` puts most of this together: ten routers across an
ocean, two NATed LANs, a hub and a recorder on each, and a generator on one of
them sending two frames under its neighbour's address, through both NATs, to
the machine at the far end. The two captures are the same two frames seen from
either side, which is what makes the translation visible: they leave as
192.168.10.3 and arrive as 198.51.100.1.

### Both families

`examples/dual-stack.json` is a small network speaking IPv4 and IPv6 at once.
An office switch holds alice, with an address of each family, and bob, with
only an IPv6 one; a router, core, joins it to a server behind a firewall.
alice's and the server's addresses are static, given with their prefix length
(`static-ip` and `addresses`), and their adapters have one default route per
family in their `gateways`. bob has `SLAAC`, and core `router advertisements`
on its office port, so bob takes `2001:db8:1:0:52:aff:fe00:2` and core as its
default route. core takes its addresses from its routing table, one row to
itself per family and port, and drops packets with a hop-by-hop header. The
firewall's rules mix both families, and deny bob alone.

At startup the server echoes TCP port 7; alice pings it at both its addresses
and then talks to it over IPv6 for two seconds, while bob's pings, once it has
configured itself, go unanswered.

### Load balancing over an ocean

`examples/two-continents.json` is what the load balancing is for: two full
meshes of six routers, one address each and ports 0 to 4 for the five
neighbours, joined by four crossings between the two eastern-US routers and the
two western-European ones. Each continent is one /16, so a router reaches the
whole of the other one through a single pair of rows — the two crossings for a
router that has them, the two routers that have them for everyone else.

How fast the links are and how the routers share out their two ways is left to
the environment:

| variable | default | |
| --- | --- | --- |
| `ATLANTIC_SPEED` | `7` (40Gbps) | The one speed the four crossings advertise. |
| `ATLANTIC_LOAD_BALANCING` | `3` (round robin) | Of new-york, ashburn, lisbon and london. |
| `LAND_SPEED` | `5` (10Gbps) | The one speed every other router port advertises. |
| `LAND_LOAD_BALANCING` | `2` (random) | Of the eight other routers. |

```
% ATLANTIC_SPEED=2 ATLANTIC_LOAD_BALANCING=1 robinet examples/two-continents.json
```

Each end is a LAN of one machine at 100Gbps, whatever those say, with a tap
cut into its cable, so that the slowest link between the two is on land or at
sea and never at either end. rec-us and rec-eu record what crosses those two
cables, in `/tmp/us-eu_<tag>.pcap` and `/tmp/eu-us_<tag>.pcap`, where `<tag>`
is `atlantic-7-3_land-5-2` for the four variables as they are by default.

gen-us sends three frames of 1KiB to host-eu: one, then 0.1s later two back to
back — a packet pair. A pair that met a router still asking for its next hop's
address would wait out that ARP exchange together and arrive as close as it
left, so the startup list ends with every router and host-eu announcing their
addresses, and the ports on the ways east accept them. The first frame is
there only to hold the pair back until those announcements have crossed the
ocean, since nothing in that startup list is delayed.

`examples/two-continents-sweep.sh` runs the network once for every combination
of the four, and prints how far apart the pair arrived next to what the slowest
link would space them by. Taking the same way, they arrive one frame of that
link apart; taken apart by a router's balancing, the difference between their
two ways is what separates them.

## See also

- [openapi.yaml](openapi.yaml) — the administration API, and the schema of
  everything above.
- [device.ml](device.ml) — the catalogue: the one place a device type is declared.
- `examples/` — documents to start from.
