# UDP Configuration

Settings for UDP packet manipulation and bypass techniques. They belong to the `[desync.udp]` section, a subsection of [`[desync]`](desync.md).

QUIC flows, UDP flows whose first datagram is a QUIC Initial, use [`[desync.quic]`](quic.md) instead and get none of the options below.

!!! note
    The `[desync.udp]` fakes used to apply to QUIC flows too. To fake them now, set [`desync.quic.fake-preflight`](quic.md#fake-preflight); to make browsers fall back to TCP, set [`desync.quic.mode = "drop"`](quic.md#mode).

!!! note
    This section was previously named `[udp]`, with `--udp-fake-count`, `--udp-fake-packet` and `--udp-skip` flags. The old names still work but are deprecated. If both `[udp]` and `[desync.udp]` are set, `[udp]` is ignored. On the command line, a `--desync-udp-*` flag takes precedence over the same old flag.

## `skip`

`type: boolean`

### Description

If set to `true`, UDP traffic will be processed without any DPI bypass techniques (fake packets, etc.). It effectively treats the connection as a standard UDP proxy connection. `(default: false)`

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-udp-skip
```

**TOML Config**
```toml
[desync.udp]
skip = true
```

---

## `fake-preflight`

`type: int`

### Description

Specifies the number of fake packets to be sent before actual UDP packets. `(default: 0)`

!!! note
    This option was previously named `fake-count` (`--udp-fake-count`). The old name still works but is deprecated. If both are set in the TOML config, `fake-count` is ignored.

Sending fake packets can trick DPI systems into inspecting invalid traffic, allowing real packets to pass through.

Fake packets are not sent to a server found to be on the local link (0 hops away), since they would reach it no matter their TTL. They are not sent to a link-local or multicast address either, such as `fe80::/10`, `169.254.0.0/16` or `224.0.0.0/4`, from the first flow on. The hop count is learned from the server's replies, so the first flow to a new server still sends them; use a [rule](rules.md) to turn them off for such servers.

If the packets of an IP version cannot be captured at startup on the interface of its route, for UDP or for [TLS](tls.md#fake-preflight), its hop counts cannot be learned, so fake packets are off for that IP version, for UDP and TLS alike, while spoofdpi keeps running (see [`syn-ack-timeout`](tls.md#syn-ack-timeout)). This includes an interface whose link type spoofdpi cannot capture on (it supports Ethernet, loopback, raw IP, and PPP).

Fake packets are sent to IPv6 servers too, in every mode, when [`ipv6`](app.md#ipv6) is enabled and spoofdpi finds an IPv6 route at startup; in TUN mode, they are sent to the IPv6 servers it forwards to (see [IPv6 in TUN Mode](app.md#ipv6-in-tun-mode)). Fake packets are off for IPv6 for one of these reasons, or because the raw socket for IPv6 cannot be opened. They are off for an IP version, IPv4 included, when its packets cannot be captured at startup, as said above. When fake packets are off for an IP version, they are skipped for its servers. In every mode, spoofdpi sends its IPv6 fake packets and opens its own IPv6 connections without a flow label (label 0), so that a fake looks like part of the connection it imitates to a network that tells IPv6 flows apart by their label. On Linux, `sysctl net.ipv6.auto_flowlabels=3` forces a label on every packet and defeats this.

Fake packets go out through a raw IP socket on every OS and follow the system's route to the internet, which needs no gateway: a default route through a point-to-point interface, such as PPP, works. In TUN mode, fake packets are pinned to the interface of the system's route of their IP version found at startup, as spoofdpi's own connections are: on Linux the socket is bound to the interface and marked, on macOS it is bound to the interface, and on FreeBSD it uses the FIB set by [`freebsd-fib`](app.md#freebsd-fib), whose default route of that IP version goes through that interface. In the HTTP and SOCKS5 modes, the system routes them. spoofdpi does not detect VPNs: fake packets that go into a VPN's tunnel do not reach the censor (see [Conflicts with a VPN](app.md#conflicts-with-a-vpn)).

Fake packets share the flow of the real datagrams and rely on their TTL, set by the [`fake-ttl-*` options](desync.md), to expire before the server. If the hop count is overestimated, a fake can reach the server, and the server's reply to it is passed on to the application like any other.

!!! note
    This feature requires root privileges and packet capture capabilities.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-udp-fake-preflight 5
```

**TOML Config**
```toml
[desync.udp]
fake-preflight = 5
```

---

## `fake-preflight-data`

`type: byte array`

### Description

Customizes the content of the fake packets used by [`fake-preflight`](#fake-preflight). `(default: 64 bytes of zeros)`

The value should be a sequence of bytes representing the fake packet data.

!!! note
    This option was previously named `fake-packet` (`--udp-fake-packet`). The old name still works but is deprecated. If both are set in the TOML config, `fake-packet` is ignored.

### Usage

**Command-Line Flag**
Provide a comma-separated string of hexadecimal bytes (e.g., `0x00, 0x01, 0x02, ...`).

```console
$ spoofdpi --desync-udp-fake-preflight-data "0x00, 0x01, 0x02, 0x03, 0x04"
```

**TOML Config**
Provide an array of integers (bytes).

```toml
[desync.udp]
fake-preflight-data = [0x00, 0x01, 0x02, 0x03, 0x04]
```
