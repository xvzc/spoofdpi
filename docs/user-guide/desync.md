# Desync Configuration

Settings that desynchronize traffic from DPI, in the `[desync]` section:

- [TLS](#tls): `tls-*` keys, for TLS traffic such as HTTPS.
- [QUIC](#quic): `quic-*` keys, for QUIC traffic such as HTTP/3.
- [UDP](#udp): `udp-*` keys, for other UDP traffic.
- [Fake TTL](#fake-ttl): `fake-ttl-*` keys, the TTL of the fake packets of every kind.
- [Safe SNI](#safe-sni): `safe-sni`, the server name that fake packets carry.

The command-line flag of a key is `--desync-<key>`, such as `--desync-tls-split` for
`tls-split`. A [`[[desync.rules]]`](rules.md#desync-rules) entry can set any of these
keys for the domains or IP ranges it matches; an option that no matching rule sets
follows `[desync]`.

## TLS

The `tls-*` options change the Client Hello of TLS connections.

### `tls-split`

`type: string`

Specifies how the Client Hello is split into pieces, sent as separate TCP segments.
`(default: "mode=sni")`

The value is `mode=MODE`, followed by the options of the mode as `:KEY=VALUE`:

| Value | Effect |
| :--- | :--- |
| `mode=sni` | Splits the server name into one piece per byte. |
| `mode=random` | Splits at random positions, drawn for each Client Hello. |
| `mode=chunk` | Splits into chunks of 35 bytes. |
| `mode=chunk:size=N` | Splits into chunks of `N` bytes, from 1 to 255. Smaller sizes send more packets. |
| `mode=chunk:size=N..M` | Splits into chunks of the sizes from `N` to `M`, in a random order for each Client Hello. |
| `mode=custom:pos=ITEM,...` | Splits at the positions in the list; see [Custom Positions](#custom-positions). |
| `mode=none` | Does not split. |

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-split mode=chunk:size=10
```

**TOML Config**
```toml
[desync]
tls-split = "mode=custom:pos=2,sni,sni-5,90..110"
```

#### Custom Positions

Each item of `pos` is a position to split at, in bytes:

- `N`: `N` bytes from the start of the TLS record, header included. `pos=1` splits off
  the first byte.
- `sni`, `midsni`, `endsni`: the first byte of the server name, its middle, and the
  byte after it.
- `end`: the end of the record.
- An anchor followed by `+N` or `-N`: `N` bytes after or before it, such as `sni+3` or
  `end-10`.
- `N..M`, or an anchor followed by `+N..M` or `-N..M`: a random position in the range,
  drawn for each Client Hello. `sni-3..7` is from 7 to 3 bytes before the server name.

The items may come in any order.

### `tls-split-disorder`

`type: boolean`

Specifies whether to delay some pieces of the split Client Hello. `(default: false)`

Delayed pieces are sent with a TTL of 1, so they reach the server only when they are
retransmitted, after the pieces sent after them. The delayed pieces are the 1st, 3rd,
5th, 7th and 9th, and about one in ten of the pieces after them, in every split mode. A
Client Hello that is not split, as with `mode=none`, is not delayed.

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-split-disorder
```

**TOML Config**
```toml
[desync]
tls-split-disorder = true
```

### `tls-fake-preflight`

`type: uint8`

Specifies the number of fake packets to be sent before the actual Client Hello.
`(default: 0)`

Fake packets are split like the real Client Hello;
[`tls-split-disorder`](#tls-split-disorder) does not apply to them. Their TTL is set by
the [`fake-ttl-*` options](#fake-ttl).

Fake packets are not sent to servers on the local link. To turn them off for other
nearby servers, such as those behind a LAN router or on a corporate network, use a
[desync rule](rules.md#desync-rules) for their CIDRs:

```toml
[[desync.rules]]
name = "no fakes on the LAN"
match = { cidrs = ["10.0.0.0/8"] }
tls-fake-preflight = 0
tls-fake-stutter = 0
```

Fake packets are sent to IPv6 servers too when
[`ip-families`](connection.md#ip-families) has `ipv6`. On Linux, do not set
`net.ipv6.auto_flowlabels=3`; it breaks IPv6 fakes.

spoofdpi does not detect VPNs. Fake packets sent into a VPN tunnel do not reach the
censor (see [Conflicts with a VPN](app.md#conflicts-with-a-vpn)).

!!! note
    Fake packets, of every kind, require root privileges and packet capture
    capabilities. They need an interface spoofdpi can capture on: Ethernet, loopback,
    raw IP or PPP.

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-fake-preflight 7
```

**TOML Config**
```toml
[desync]
tls-fake-preflight = 7
```

### `tls-fake-stutter`

`type: uint8`

Specifies the number of fake copies of each segment of the Client Hello to send with
it. `(default: 0)`

For each real segment, as split by [`tls-split`](#tls-split), spoofdpi sends N copies of
its bytes as fake packets, with the real segment at a random position among the N + 1
packets. Copies use the same TTL as other fake packets and can be combined with
[`tls-fake-preflight`](#tls-fake-preflight).
[`tls-fake-preflight-data`](#tls-fake-preflight-data) is not used for them.
[`tls-split-disorder`](#tls-split-disorder) applies to the real segments only.

[`tls-fake-seq-offset`](#tls-fake-seq-offset),
[`tls-fake-ack-offset`](#tls-fake-ack-offset) and
[`tls-fake-bad-md5sig`](#tls-fake-bad-md5sig) apply to the copies. Keep
`tls-fake-seq-offset` at `0` with this option unless the DPI needs otherwise; then use
at most minus the Client Hello length, such as `-10000`.

Each segment becomes N + 1 packets, so a [`tls-split`](#tls-split) that makes many
segments, such as a small `mode=chunk:size=N`, sends many packets.

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-split mode=chunk:size=10 --desync-tls-fake-stutter 1
```

**TOML Config**
```toml
[desync]
tls-split = "mode=chunk:size=10"
tls-fake-stutter = 1
```

### `tls-fake-preflight-data`

`type: byte array`

Customizes the content of the fake packets used by
[`tls-fake-preflight`](#tls-fake-preflight). [`tls-fake-stutter`](#tls-fake-stutter)
does not use it: its fakes are copies of the real segments.
`(default: a Client Hello for the safe-sni name, padded to the length of the real one)`

When empty, each fake is a Client Hello for the [`safe-sni`](#safe-sni) name, padded to
the length of the real Client Hello. If the real one is shorter than the smallest fake,
the fake is longer. Bytes you set are sent as they are, and should be a valid (or
semi-valid) TLS Client Hello or other protocol data. To turn the fakes off, set
[`tls-fake-preflight`](#tls-fake-preflight) to `0`.

**Command-Line Flag**: a comma-separated string of hexadecimal bytes.
```console
$ spoofdpi --desync-tls-fake-preflight-data "0x16, 0x03, 0x01, 0x00, 0xa1"
```

**TOML Config**: an array of integers (bytes).
```toml
[desync]
tls-fake-preflight-data = [0x16, 0x03, 0x01, 0x00]
```

### `tls-fake-seq-offset`

`type: int64`

Adds an offset to the connection's TCP sequence number in fake packets, both
[`tls-fake-preflight`](#tls-fake-preflight) and [`tls-fake-stutter`](#tls-fake-stutter).
It may be negative; its absolute value must be less than 2^32. `(default: 0)`

With `0`, fakes overlap the real data, which works against DPI that tracks the TCP
window. With this option alone, a fake that reaches the server is harmless only with an
offset of at most minus the fake's length ([`tls-fake-stutter`](#tls-fake-stutter):
minus the Client Hello length), such as `-10000`. To keep the sequence number DPI
expects, use [`tls-fake-ack-offset`](#tls-fake-ack-offset) or
[`tls-fake-bad-md5sig`](#tls-fake-bad-md5sig) instead. Test values on your network.

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-fake-preflight 2 --desync-tls-fake-seq-offset -10000
```

**TOML Config**
```toml
[desync]
tls-fake-preflight = 2
tls-fake-seq-offset = -10000
```

### `tls-fake-ack-offset`

`type: int64`

Adds an offset to the TCP acknowledgment number of fake packets, with the same range as
[`tls-fake-seq-offset`](#tls-fake-seq-offset). A suitable offset makes a server drop
fakes that reach it. `(default: 0)`

Offsets from `1` to `2147483647`, or from `-1073725441` to `-2147483647`, make a server
drop the fake. Some DPI ignores fakes that acknowledge data the server has not sent, so
the recommended value is `-1073741824` (-2^30).

Services handle such fakes differently, though: some drop them, while others accept
them and the connection breaks. So it is recommended to set this option per service
with a [desync rule](rules.md#desync-rules), rather than globally:

```toml
[[desync.rules]]
name = "tls-fake-ack-offset for example.com"
match = { domains = ["example.com", "*.example.com"] }
tls-fake-ack-offset = -1073741824
```

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-fake-preflight 2 --desync-tls-fake-ack-offset -1073741824
```

**TOML Config**
```toml
[desync]
tls-fake-preflight = 2
tls-fake-ack-offset = -1073741824
```

### `tls-fake-bad-md5sig`

`type: boolean`

If set to `true`, fake packets, both [`tls-fake-preflight`](#tls-fake-preflight) and
[`tls-fake-stutter`](#tls-fake-stutter), carry a TCP MD5 signature option with a random
digest. `(default: false)`

It is meant to make fakes that reach the server harmless, while the sequence and
acknowledgment numbers stay exactly as DPI expects.

Services handle the MD5 signature option differently, though: some drop such fakes,
while others break the connection entirely. So it is recommended to enable this option
per service with a [desync rule](rules.md#desync-rules), rather than globally:

```toml
[[desync.rules]]
name = "md5sig for example.com"
match = { domains = ["example.com", "*.example.com"] }
tls-fake-bad-md5sig = true
```

!!! warning
    Some middleboxes drop packets that carry this option. If one sits between you and
    the DPI, the fakes never reach the DPI.

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-fake-stutter 1 --desync-tls-fake-bad-md5sig
```

**TOML Config**
```toml
[desync]
tls-fake-stutter = 1
tls-fake-bad-md5sig = true
```

### `tls-syn-ack-timeout`

`type: uint16`

The maximum time in milliseconds to wait, before sending fake packets, for the server's
SYN/ACK to be captured. `(default: 100)`

The SYN/ACK gives the connection's real sequence numbers and the number of hops to the
server, which sets the TTL of fake packets. If it is not captured in time, the fakes
use random sequence numbers, and a hop count learned earlier for the server, or
[`fake-ttl-default`](#fake-ttl-default) when none is known. `0` disables waiting: only
what is already learned is used.

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-syn-ack-timeout 50
```

**TOML Config**
```toml
[desync]
tls-syn-ack-timeout = 50
```

### `tls-skip`

`type: boolean`

If set to `true`, TLS traffic is relayed without any DPI bypass technique (splitting,
fake packets, etc.), as a standard proxy connection. `(default: false)`

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-skip
```

**TOML Config**
```toml
[desync]
tls-skip = true
```

## QUIC

A QUIC flow is a UDP flow whose first datagram is a QUIC version 1 or 2 client Initial,
on any port. QUIC flows use the `quic-*` options; all other UDP flows use the
[`udp-*` options](#udp). HTTP proxy mode carries no UDP, so it is not affected.

### `quic-skip`

`type: boolean`

If set to `true`, QUIC flows are relayed without any DPI bypass technique. It takes
precedence over [`quic-mode`](#quic-mode). `(default: false)`

**Command-Line Flag**
```console
$ spoofdpi --desync-quic-skip
```

**TOML Config**
```toml
[desync]
quic-skip = true
```

### `quic-mode`

`type: string`

Specifies how QUIC flows are handled. `(default: "fake")`

| Value | Effect |
| :--- | :--- |
| `"fake"` | Relay QUIC flows, sending the fake Initials set by [`quic-fake-preflight`](#quic-fake-preflight). |
| `"drop"` | Discard QUIC flows, so that browsers fall back to TCP (HTTP/2 over TLS), where the [`tls-*` options](#tls) apply. |

`"drop"` sends no fake packets, so it needs no root privileges.

**Command-Line Flag**
```console
$ spoofdpi --desync-quic-mode drop
```

**TOML Config**
```toml
[desync]
quic-mode = "drop"
```

### `quic-fake-preflight`

`type: uint8`

Specifies the number of fake QUIC Initials to be sent before the first Initial of a
flow. `(default: 0, min: 0, max: 255)`

Fakes carry the [`safe-sni`](#safe-sni) name and use the
[`fake-ttl-*` options](#fake-ttl). Like other fake packets, they are not sent to a
server on the local link, and need root privileges and packet capture capabilities.

**Command-Line Flag**
```console
$ spoofdpi --desync-quic-fake-preflight 3
```

**TOML Config**
```toml
[desync]
quic-fake-preflight = 3
```

## UDP

The `udp-*` options apply to UDP flows that are not QUIC. For QUIC flows, use the
[`quic-*` options](#quic).

### `udp-skip`

`type: boolean`

If set to `true`, UDP traffic is relayed without any DPI bypass technique (fake packets,
etc.), as a standard UDP proxy connection. `(default: false)`

**Command-Line Flag**
```console
$ spoofdpi --desync-udp-skip
```

**TOML Config**
```toml
[desync]
udp-skip = true
```

### `udp-fake-preflight`

`type: uint8`

Specifies the number of fake packets to be sent before actual UDP packets.
`(default: 0)`

The TTL of fake packets is set by the [`fake-ttl-*` options](#fake-ttl). The local
link, IPv6, VPNs, root and the supported interfaces work as for
[TLS fake packets](#tls-fake-preflight); to turn fakes off for nearby servers, set
`udp-fake-preflight = 0` in a [desync rule](rules.md#desync-rules) for their CIDRs.

**Command-Line Flag**
```console
$ spoofdpi --desync-udp-fake-preflight 5
```

**TOML Config**
```toml
[desync]
udp-fake-preflight = 5
```

### `udp-fake-preflight-data`

`type: byte array`

Customizes the content of the fake packets used by
[`udp-fake-preflight`](#udp-fake-preflight). `(default: 64 bytes of zeros)`

**Command-Line Flag**: a comma-separated string of hexadecimal bytes.
```console
$ spoofdpi --desync-udp-fake-preflight-data "0x00, 0x01, 0x02, 0x03, 0x04"
```

**TOML Config**: an array of integers (bytes).
```toml
[desync]
udp-fake-preflight-data = [0x00, 0x01, 0x02, 0x03, 0x04]
```

## Fake TTL

Fake packets, of every kind, use a TTL (IPv6 hop limit) low enough to expire before the
server: [`fake-ttl-default`](#fake-ttl-default) until the hop count is learned, then
the hop count minus 1 plus [`fake-ttl-offset`](#fake-ttl-offset); either TTL is kept
between [`fake-ttl-min` and `fake-ttl-max`](#fake-ttl-min-fake-ttl-max).

### `fake-ttl-default`

`type: uint8`

The TTL of fake packets until spoofdpi learns the hop count to the server.
`(default: 8, min: 1, max: 255)`

`fake-ttl-offset` is not added to this value, but
[`fake-ttl-min` and `fake-ttl-max`](#fake-ttl-min-fake-ttl-max) still bound it.

**Command-Line Flag**
```console
$ spoofdpi --desync-fake-ttl-default 9
```

**TOML Config**
```toml
[desync]
fake-ttl-default = 9
```

### `fake-ttl-offset`

`type: int8`

Added to a learned hop count minus 1 to give the TTL of fake packets.
`(default: 0, min: -128, max: 127)`

The default of `0` makes fake packets expire at the last router before the server.
Lower it if fake packets reach servers on your network. To check a site, use
[`spoofdpi probe`](probe.md).

**Command-Line Flag**: write a negative value with `=`.
```console
$ spoofdpi --desync-fake-ttl-offset=-3
```

**TOML Config**
```toml
[desync]
fake-ttl-offset = -3
```

### `fake-ttl-min` / `fake-ttl-max`

`type: uint8`

Bounds for the final TTL of fake packets, applied after
[`fake-ttl-offset`](#fake-ttl-offset) is added. `(default: 1 / 255, min: 1, max: 255)`

`fake-ttl-max` caps a TTL that comes from a hop count learned far too high, which would
let fake packets reach the server. `fake-ttl-min` keeps fake packets from expiring
before they reach the DPI. For example, if the DPI is 10 hops away and servers are
farther than 15 hops, `fake-ttl-min = 10` and `fake-ttl-max = 14` keep the TTL of fake
packets between 10 and 14. `fake-ttl-min` must not be greater than `fake-ttl-max`, also
with a rule's values applied.

**Command-Line Flag**
```console
$ spoofdpi --desync-fake-ttl-min 10 --desync-fake-ttl-max 14
```

**TOML Config**
```toml
[desync]
fake-ttl-min = 10
fake-ttl-max = 14
```

## Safe SNI

`type: string`

A server name that is not blocked. Fake packets that must not name the real
destination carry it: the fake QUIC Initials of
[`quic-fake-preflight`](#quic-fake-preflight), and the fake Client Hellos of
[`tls-fake-preflight`](#tls-fake-preflight) when
[`tls-fake-preflight-data`](#tls-fake-preflight-data) is empty.
`(default: www.google.com)`

It must be a host name, not an IP address.

When not set, spoofdpi picks the name at startup, before it changes any network
setting. It connects to the names in its list over TLS and takes the first whose
certificate verifies, so a blocked name is not picked. If none verifies within 5
seconds, it keeps `www.google.com`. The search runs only when a fake would carry the
name, and setting `safe-sni` skips it.

**Command-Line Flag**
```console
$ spoofdpi --desync-safe-sni www.example.com
```

**TOML Config**
```toml
[desync]
safe-sni = "www.example.com"
```

## Rules

[`[[desync.rules]]`](rules.md#desync-rules) entries give domains or IP ranges their own
values of these keys. A rule applies to TLS, QUIC or UDP traffic by the keys it sets;
see [Desync Rules](rules.md#desync-rules).

```toml
[[desync.rules]]
name = "example.com"
match = { domains = ["example.com", "*.example.com"] }
tls-split = "mode=chunk"
tls-split-disorder = true
quic-mode = "drop"
fake-ttl-offset = -1
```
