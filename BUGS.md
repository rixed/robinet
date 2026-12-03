# BUGS

List known bugs to be dealt with later.
Removed once fixed.

## NAT

Fragmented TCP and UDP datagrams do not cross the NAT. The first fragment is
translated and forwarded, but the others have no ports and are dropped.

They need a table filled by the first fragment, keyed on direction, source,
destination, protocol and IP identification, with entries that expire. Later
fragments found there get their address rewritten and are forwarded; those
arriving before the first one can be dropped (although RFC 4787 asks for UDP
fragments to be accepted in any order).
