# TLS Configuration

Settings for manipulating TLS packets (such as HTTPS) to bypass DPI. They belong to the `[desync.tls]` section, a subsection of [`[desync]`](desync.md).

!!! note
    This section was previously named `[https]`, with `--https-*` flags. The old names still work but are deprecated. If both `[https]` and `[desync.tls]` are set, `[https]` is ignored. On the command line, a `--desync-tls-*` flag takes precedence over the same `--https-*` flag.

## `split-mode`

`type: string`

### Description

Specifies the default packet fragmentation strategy to use for the Client Hello packet. `(default: "sni")`

### Allowed Values

- `sni`: Splits the server name into one packet per byte.
- `random`: Splits the packet at a random position.
- `chunk` or `chunk:N`: Splits the packet into chunks of N bytes (1 to 255). `chunk` alone uses 35. Smaller sizes send more packets.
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

When enabled, this option varies the TTL of fragmented Client Hello packets, so they may arrive out of order.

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

Fake packets are split like the real Client Hello; [`disorder`](#disorder) does not apply to them. Their TTL is set by the [`[desync.fake-ttl]` options](desync.md#fake-ttl).

Fake packets are not sent to servers on the local link. To turn them off for other nearby servers, such as those behind a LAN router or on a corporate network, use a [TLS rule](rules.md#tls-rules) for their CIDRs:

```toml
[[desync.tls.rules]]
name = "no fakes on the LAN"
match = { cidrs = ["10.0.0.0/8"] }
fake-preflight = 0
fake-stutter = 0
```

Fake packets are sent to IPv6 servers too when [`ipv6`](app.md#ipv6) is on. On Linux, do not set `net.ipv6.auto_flowlabels=3`; it breaks IPv6 fakes.

spoofdpi does not detect VPNs. Fake packets sent into a VPN tunnel do not reach the censor (see [Conflicts with a VPN](app.md#conflicts-with-a-vpn)).

!!! note
    Fake packets, from this option and [`fake-stutter`](#fake-stutter), require root privileges and packet capture capabilities. They need an interface spoofdpi can capture on: Ethernet, loopback, raw IP or PPP.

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

For each real segment, as split by [`split-mode`](#split-mode), spoofdpi sends N copies of its bytes as fake packets, with the real segment at a random position among the N + 1 packets. Copies use the same TTL as other fake packets and can be combined with [`fake-preflight`](#fake-preflight). [`fake-preflight-data`](#fake-preflight-data) is not used for them. [`disorder`](#disorder) applies to the real segments only.

[`fake-seq-offset`](#fake-seq-offset), [`fake-ack-offset`](#fake-ack-offset) and [`fake-bad-md5sig`](#fake-bad-md5sig) apply to the copies. Keep `fake-seq-offset` at `0` with this option unless the DPI needs otherwise; then use at most minus the Client Hello length, such as `-10000`.

Each segment becomes N + 1 packets, so a [`split-mode`](#split-mode) that makes many segments, such as a small `chunk:N`, sends many packets.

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

Customizes the content of the fake packets used by [`fake-preflight`](#fake-preflight). [`fake-stutter`](#fake-stutter) does not use it: its fakes are copies of the real segments. `(default: a Client Hello for the safe-sni name, padded to the length of the real one)`

When empty, each fake is a Client Hello for the [`safe-sni`](desync.md#safe-sni) name, padded to the length of the real Client Hello. If the real one is shorter than the smallest fake, the fake is longer. Bytes you set are sent as they are. To turn the fakes off, set [`fake-preflight`](#fake-preflight) to `0`.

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

Adds an offset to the connection's TCP sequence number in fake packets, both [`fake-preflight`](#fake-preflight) and [`fake-stutter`](#fake-stutter). It may be negative; its absolute value must be less than 2^32. `(default: 0)`

With `0`, fakes overlap the real data, which works against DPI that tracks the TCP window. With this option alone, a fake that reaches the server is harmless only with an offset of at most minus the fake's length ([`fake-stutter`](#fake-stutter): minus the Client Hello length), such as `-10000`. To keep the sequence number DPI expects, use [`fake-ack-offset`](#fake-ack-offset) or [`fake-bad-md5sig`](#fake-bad-md5sig) instead. Test values on your network.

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

Adds an offset to the TCP acknowledgment number of fake packets, with the same range as [`fake-seq-offset`](#fake-seq-offset). A suitable offset makes a server drop fakes that reach it. `(default: 0)`

Offsets from `1` to `2147483647`, or from `-1073725441` to `-2147483647`, make a server drop the fake.

Some DPI ignores fakes that acknowledge data the server has not sent, so the recommended value is `-1073741824` (-2^30).

Services handle such fakes differently, though: some drop them, while others accept them and the connection breaks. So it is recommended to set this option per service with a [TLS rule](rules.md#tls-rules), rather than globally:

```toml
[[desync.tls.rules]]
name = "fake-ack-offset for example.com"
match = { domains = ["example.com", "*.example.com"] }
fake-ack-offset = -1073741824
```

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

If set to `true`, fake packets, both [`fake-preflight`](#fake-preflight) and [`fake-stutter`](#fake-stutter), carry a TCP MD5 signature option with a random digest. `(default: false)`

It is meant to make fakes that reach the server harmless, while the sequence and acknowledgment numbers stay exactly as DPI expects.

Services handle the MD5 signature option differently, though: some drop such fakes, while others break the connection entirely. So it is recommended to enable this option per service with a [TLS rule](rules.md#tls-rules), rather than globally:

```toml
[[desync.tls.rules]]
name = "md5sig for example.com"
match = { domains = ["example.com", "*.example.com"] }
fake-bad-md5sig = true
```

!!! warning
    Some middleboxes drop packets that carry this option. If one sits between you and the DPI, the fakes never reach the DPI.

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

The SYN/ACK gives the connection's real sequence numbers and the number of hops to the server, which sets the TTL of fake packets. If it is not captured in time, random sequence numbers and [`default`](desync.md#default) are used. `0` disables waiting: only numbers already learned are used.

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

If set to `true`, TLS traffic will be processed without any DPI bypass techniques (fragmentation, disordering, etc.). It effectively treats the connection as a standard proxy connection. `(default: false)`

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
| `from`  | String  | Yes      | Reference point: `"head"` (start of packet) or `"sni"` (start of the server name). |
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

---

## Rules

`[[desync.tls.rules]]` entries give domains or IP ranges their own TLS settings, `fake-ttl` and `safe-sni`; see [TLS Rules](rules.md#tls-rules).

```toml
[[desync.tls.rules]]
name = "example.com"
match = { domains = ["example.com", "*.example.com"] }
split-mode = "chunk"
disorder = true
fake-ttl = { offset = -1 }
```
