# TLS Configuration

Settings for manipulating TLS packets (such as HTTPS) to bypass DPI. They belong to the `[desync.tls]` section, a subsection of [`[desync]`](desync.md).

!!! note
    This section was previously named `[https]`, with `--https-*` flags. The old names still work but are deprecated. If both `[https]` and `[desync.tls]` are set, `[https]` is ignored. On the command line, a `--desync-tls-*` flag takes precedence over the same `--https-*` flag.

## `split-mode`

`type: string`

### Description

Specifies the default packet fragmentation strategy to use for the Client Hello packet. `(default: "sni")`

### Allowed Values

- `sni`: Splits the packet right after the SNI extension.
- `random`: Splits the packet at a random position.
- `chunk` or `chunk:N`: Splits the packet into chunks of N bytes (1 to 255). `chunk` alone always uses 35. Try lower values if the default fails to bypass the DPI, but a very small size splits the Client Hello into hundreds of packets, which costs performance (more so with [`fake-stutter`](#fake-stutter)).
- `first-byte`: Splits only the first byte of the packet.
- `custom`: Splits at the positions in [`custom-split`](#custom-split) (TOML only).
- `none`: Disables fragmentation.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-split-mode chunk:10
```

**TOML Config**
```toml
[desync.tls]
split-mode = "chunk:10"
```

!!! note
    The chunk size was previously set with `chunk-size` (`--https-chunk-size`). It is no longer supported and is ignored. Use `split-mode = "chunk:N"` instead.

---

## `disorder`

`type: boolean`

### Description

Specifies whether to disorder fragmented Client Hello packets. `(default: false)`

When enabled, this option varies the TTL of fragmented Client Hello packets, potentially causing them to arrive out of order. This complicates the packet reassembly process for DPI systems.

!!! note
    If split mode is `none`, disordering does not occur.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-disorder
```

**TOML Config**
```toml
[desync.tls]
disorder = true
```

---

## `fake-preflight`

`type: uint8`

### Description

Specifies the number of fake packets to be sent before the actual Client Hello. `(default: 0)`

!!! note
    This option was previously named `fake-count` (`--https-fake-count`). The old name still works but is deprecated. If both are set in the TOML config, `fake-count` is ignored.

Sending fake packets can trick DPI systems into inspecting invalid traffic, allowing the real Client Hello to pass through.
Each fake packet starts at the real Client Hello's sequence number (plus [`fake-seq-offset`](#fake-seq-offset)) and is sent whole, cut at the offsets where the real Client Hello is cut that fall inside it. Its pieces always go out in order: [`disorder`](#disorder) does not apply to them. If [`fake-preflight-data`](#fake-preflight-data) is empty, this option sends nothing.

The TTL of fake packets is set by the [`fake-ttl-*` options](desync.md).

Fake packets are not sent to a server found to be on the local link (0 hops away), since no TTL can stop them before such a server. They are not sent to a link-local or multicast address either, such as `fe80::/10` or `169.254.0.0/16`, without waiting for a hop count to be learned. To turn fake packets off for other servers, such as those on a LAN or a corporate network, use a [rule](rules.md), for example `desync.tls = { fake-preflight = 0, fake-stutter = 0 }` for their CIDRs.

Fake packets, from this option and [`fake-stutter`](#fake-stutter), are sent to IPv6 servers too, in every mode, when [`ipv6`](app.md#ipv6) is enabled and spoofdpi finds an IPv6 route at startup; in TUN mode, they are sent to the IPv6 servers it forwards to (see [IPv6 in TUN Mode](app.md#ipv6-in-tun-mode)). Fake packets are off for IPv6 for one of these reasons, or because the raw socket for IPv6 cannot be opened. They are off for an IP version, IPv4 included, when its packets cannot be captured at startup (see [`syn-ack-timeout`](#syn-ack-timeout)). When fake packets are off for an IP version, they are skipped for its servers, and the Client Hello is still split. In every mode, spoofdpi sends its IPv6 fake packets and opens its own IPv6 connections without a flow label (label 0), so that a fake looks like part of the connection it imitates to a network that tells IPv6 flows apart by their label. On Linux, `sysctl net.ipv6.auto_flowlabels=3` forces a label on every packet and defeats this.

Fake packets go out through a raw IP socket on every OS and follow the system's route to the internet, which needs no gateway: a default route through a point-to-point interface, such as PPP, works. In TUN mode, fake packets are pinned to the interface of the system's route of their IP version found at startup, as spoofdpi's own connections are: on Linux the socket is bound to the interface and marked, on macOS it is bound to the interface, and on FreeBSD it uses the FIB set by [`freebsd-fib`](app.md#freebsd-fib), whose default route of that IP version goes through that interface. In the HTTP and SOCKS5 modes, the system routes them. spoofdpi does not detect VPNs: fake packets that go into a VPN's tunnel do not reach the censor (see [Conflicts with a VPN](app.md#conflicts-with-a-vpn)).

By default, fake packets carry the connection's real TCP sequence and acknowledgment numbers, learned from the server's SYN/ACK, so they overlap the real Client Hello. See [`fake-seq-offset`](#fake-seq-offset), [`fake-ack-offset`](#fake-ack-offset) and [`syn-ack-timeout`](#syn-ack-timeout) to change this.

!!! note
    Fake packets, from this option and [`fake-stutter`](#fake-stutter), require root privileges and packet capture capabilities.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-fake-preflight 7
```

**TOML Config**
```toml
[desync.tls]
fake-preflight = 7
```

---

## `fake-stutter`

`type: uint8`

### Description

Specifies the number of fake copies of each segment of the Client Hello to send with it. `(default: 0)`

For each real segment, as split by [`split-mode`](#split-mode), spoofdpi sends N copies of its exact bytes as fake packets, and the real segment at a random position among the N + 1 packets, chosen anew for each segment. A copy and the real segment carry the same data, so DPI cannot tell which of them is the real one by its content. Copies use the same TTL as other fake packets, so that they expire before the server, and can be combined with [`fake-preflight`](#fake-preflight). [`fake-preflight-data`](#fake-preflight-data) is not used for them. [`disorder`](#disorder) applies to the real segments only.

[`fake-seq-offset`](#fake-seq-offset), [`fake-ack-offset`](#fake-ack-offset) and [`fake-bad-md5sig`](#fake-bad-md5sig) apply to the copies as to other fake packets. With the default `fake-seq-offset` of `0`, a copy carries the same bytes at the same position as its real segment, so a server that it reaches (for example when the hop count is wrong) takes it as the real data or drops it as a duplicate. A non-zero `fake-seq-offset` moves each copy to another position in the stream, which is safe only in the cases described in [`fake-seq-offset`](#fake-seq-offset). `fake-ack-offset` and `fake-bad-md5sig` keep each copy at its position and make a server that it reaches drop it; with this option, they matter only with a non-zero `fake-seq-offset`, or as an extra safeguard.

A copy longer than the connection's MSS is sent in MSS-sized pieces, as the kernel sends the real data, so no fake exceeds the path MTU. With [`fake-bad-md5sig`](#fake-bad-md5sig), the pieces are 20 bytes smaller to leave room for the option.

The number of packets grows to the number of segments times (N + 1), so a [`split-mode`](#split-mode) that makes many segments, such as a small `chunk:N`, sends many packets.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-split-mode chunk:10 --desync-tls-fake-stutter 1
```

**TOML Config**
```toml
[desync.tls]
split-mode = "chunk:10"
fake-stutter = 1
```

---

## `fake-preflight-data`

`type: byte array`

### Description

Customizes the content of the fake packets used by [`fake-preflight`](#fake-preflight). [`fake-stutter`](#fake-stutter) does not use it: its fakes are copies of the real segments. `(default: built-in fake packet)`

!!! note
    This option was previously named `fake-packet` (`--https-fake-packet`). The old name still works but is deprecated. If both are set in the TOML config, `fake-packet` is ignored.

The value should be a sequence of bytes representing a valid (or semi-valid) TLS Client Hello or other protocol data.

### Usage

**Command-Line Flag**
Provide a comma-separated string of hexadecimal bytes (e.g., `0x16, 0x03, 0x01, ...`).

```console
$ spoofdpi --desync-tls-fake-preflight-data "0x16, 0x03, 0x01, 0x00, 0xa1, ..."
```

**TOML Config**
Provide an array of integers (bytes).

```toml
[desync.tls]
fake-preflight-data = [0x16, 0x03, 0x01, 0x00]
```

---

## `fake-seq-offset`

`type: int64`

### Description

Adds an offset (mod 2^32) to the connection's real TCP sequence number in fake packets, both [`fake-preflight`](#fake-preflight) and [`fake-stutter`](#fake-stutter). It may be negative; its absolute value must be less than 2^32. `(default: 0)`

With the default `0`, each [`fake-preflight`](#fake-preflight) fake overlaps the real Client Hello, which works against DPI that tracks the TCP window. If such a fake outlives its TTL and reaches the server, though, the server accepts it as data and the connection breaks.

The server drops a [`fake-preflight`](#fake-preflight) fake that reaches it only if the fake lies entirely before the data it has already received, that is, when the offset is at most minus the length of the [`fake-preflight-data`](#fake-preflight-data). For example, `-10000`. A negative offset smaller than that is not safe: the end of each fake still overlaps the real data. spoofdpi does not check this.

DPI that checks the TCP window strictly may ignore such fakes too. Which offsets a DPI accepts varies by network, so test them on yours. To make fakes safe for the server while keeping the sequence number DPI expects, see [`fake-ack-offset`](#fake-ack-offset).

With [`fake-stutter`](#fake-stutter), keep the default `0` unless the DPI needs otherwise: a copy at `0` carries the same bytes at the same position as the real segment, so a server that it reaches takes it as the real data or drops it as a duplicate. Any other offset puts the real bytes at another position, and the server takes them as data and the connection breaks, unless the offset is at most minus the length of the whole Client Hello (for example, `-10000`). A smaller negative offset is not safe even with [`disorder`](#disorder), since the server may still be waiting for an earlier segment. spoofdpi does not check this.

If the real number cannot be learned (see [`syn-ack-timeout`](#syn-ack-timeout)), a random number chosen once per connection is used in its place.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-fake-preflight 2 --desync-tls-fake-seq-offset -10000
```

**TOML Config**
```toml
[desync.tls]
fake-preflight = 2
fake-seq-offset = -10000
```

---

## `fake-ack-offset`

`type: int64`

### Description

Adds an offset (mod 2^32) to the connection's real TCP acknowledgment number in fake packets, both [`fake-preflight`](#fake-preflight) and [`fake-stutter`](#fake-stutter), with the same range as [`fake-seq-offset`](#fake-seq-offset). This is one way to make fakes safe for the server while they keep their position in the stream; [`fake-bad-md5sig`](#fake-bad-md5sig) is another. For [`fake-stutter`](#fake-stutter), whose copies are safe at the default [`fake-seq-offset`](#fake-seq-offset), it matters only with a non-zero `fake-seq-offset`, or as an extra safeguard. `(default: 0)`

Changing only the acknowledgment number keeps the sequence number DPI expects, while a server that receives the fake should drop it if the number is out of range. Following [RFC 793](https://www.rfc-editor.org/rfc/rfc793) and [RFC 5961](https://www.rfc-editor.org/rfc/rfc5961), as Linux does, a server drops a segment whose acknowledgment number:

- acknowledges data it has not sent yet: an offset from `1` to `2147483647`; or
- is older than any receive window the client can advertise (65535 × 2^14 bytes): an offset from `-1073725441` down to `-2147483647`.

Offsets in between, from `-1073725440` to `0`, may be accepted depending on the window, and offsets beyond ±2^31 wrap around to the other side.

Some DPI ignores fakes that acknowledge data the server has not sent, so the recommended value is `-1073741824` (-2^30).

Services handle such fakes differently, though: some drop them, while others accept them and the connection breaks. So it is recommended to set this option per service with a [rule](rules.md), rather than globally:

```toml
[[rules]]
name = "fake-ack-offset for example.com"
match = { domains = ["example.com", "*.example.com"] }
desync.tls = { fake-ack-offset = -1073741824 }
```

Which offsets a DPI accepts also varies by network, so test them on yours.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-fake-preflight 2 --desync-tls-fake-ack-offset -1073741824
```

**TOML Config**
```toml
[desync.tls]
fake-preflight = 2
fake-ack-offset = -1073741824
```

---

## `fake-bad-md5sig`

`type: boolean`

### Description

If set to `true`, fake packets, both [`fake-preflight`](#fake-preflight) and [`fake-stutter`](#fake-stutter), carry a TCP MD5 signature option ([RFC 2385](https://www.rfc-editor.org/rfc/rfc2385)) with a random digest. `(default: false)`

The option is meant to make a fake that outlives its TTL and reaches the server harmless: a server that has no MD5 key for the connection should drop such a packet before reading its data, while DPI, which usually does not check the option, still sees the fake. Unlike [`fake-ack-offset`](#fake-ack-offset), the sequence and acknowledgment numbers stay exactly as DPI expects.

Services handle the MD5 signature option differently, though: some drop such fakes, while others break the connection entirely. So it is recommended to enable this option per service with a [rule](rules.md), rather than globally:

```toml
[[rules]]
name = "md5sig for example.com"
match = { domains = ["example.com", "*.example.com"] }
desync.tls = { fake-bad-md5sig = true }
```

Fakes normally expire before the server anyway; this option only matters when the hop count is wrong. Also note:

- Some middleboxes drop packets that carry this option. If one sits between you and the DPI, the fakes never reach the DPI.
- The option adds 20 bytes to each fake. Fakes are split so that they still fit the connection's MSS.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-fake-stutter 1 --desync-tls-fake-bad-md5sig
```

**TOML Config**
```toml
[desync.tls]
fake-stutter = 1
fake-bad-md5sig = true
```

---

## `syn-ack-timeout`

`type: uint16`

### Description

The maximum time in milliseconds to wait, before sending fake packets, for the server's SYN/ACK to be captured. `(default: 100)`

The SYN/ACK gives the connection's real sequence numbers and the number of hops to the server, which sets the TTL of fake packets. spoofdpi waits for it on every connection that sends fake packets.

The wait ends as soon as the SYN/ACK is processed. If it is not processed in time, random sequence numbers and [`fake-ttl-default`](desync.md#fake-ttl-default) are used. `0` disables waiting: only numbers already learned are used.

IPv6 servers are learned too when fake packets are sent to them (see [`fake-preflight`](#fake-preflight)).

If the packets of an IP version cannot be captured at startup on the interface of its route, for TLS or for [UDP](udp.md#fake-preflight), its hop counts and sequence numbers cannot be learned, so fake packets are off for that IP version, for TLS and UDP alike, while spoofdpi keeps running and splitting. This includes an interface whose link type spoofdpi cannot capture on (it supports Ethernet, loopback, raw IP, and PPP). When IPv4 and IPv6 share an interface and cannot be captured together, spoofdpi captures IPv4 alone on it, and only IPv6 fake packets are off.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-syn-ack-timeout 50
```

**TOML Config**
```toml
[desync.tls]
syn-ack-timeout = 50
```

---

## `skip`

`type: boolean`

### Description

If set to `true`, TLS traffic will be processed without any DPI bypass techniques (fragmentation, disordering, etc.). It effectively treats the connection as a standard proxy connection.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-tls-skip
```

**TOML Config**
```toml
[desync.tls]
skip = true
```

---

## `custom-split`

`type: array of segment plans`

### Description

Defines the positions at which the Client Hello packet is split, for fine-grained control. This option is only used when `split-mode` is set to `"custom"`.

!!! note
    This option was previously named `custom-segments`. The old name still works but is deprecated. If both are set, `custom-segments` is ignored.

Each segment plan specifies where to split the packet relative to a reference point (`from`) with an offset (`at`).

!!! note
    This option is only available via the TOML config file.

!!! important
    When using `custom` split-mode, the global `disorder` option is **ignored**. Use the `lazy` field in each segment plan to control packet ordering instead.

### Segment Plan Fields

| Field   | Type    | Required | Description |
| :------ | :------ | :------- | :---------- |
| `from`  | String  | Yes      | Reference point: `"head"` (start of packet) or `"sni"` (start of SNI extension). |
| `at`    | Int     | Yes      | Byte offset from the reference point. Negative values count backwards. |
| `lazy`  | Boolean | No       | If `true`, delays sending this segment (equivalent to disorder). `(default: false)` |
| `noise` | Int     | No       | Adds random noise (in bytes) to the split position. `(default: 0)` |

### Usage

**TOML Config**

```toml
[desync.tls]
split-mode = "custom"
custom-split = [
    { from = "head", at = 2 },                    # Split 2 bytes from start
    { from = "sni", at = 0 },                     # Split at SNI start
    { from = "sni", at = -5, lazy = true },       # Split 5 bytes before SNI, delayed
    { from = "head", at = 100, noise = 10 },      # Split at ~100 bytes with ±10 noise
]
```
