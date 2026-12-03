# Desync Configuration

Settings for the fake packets that desynchronize traffic from DPI. The `[desync]` section sets the TTL of fake packets. Its `[desync.tls]` and `[desync.udp]` subsections hold the options for [TLS](tls.md) and [UDP](udp.md).

!!! note
    A config that uses `[desync]` needs this release or later. Older versions ignore the section silently.

Fake packets should pass the DPI but expire before reaching the server, so they are sent with a [Time To Live (TTL)](https://en.wikipedia.org/wiki/Time_to_live), the hop limit over IPv6, that is lower than the number of hops to the server. spoofdpi learns the hop count from the TTL or hop limit left on the server's replies, separately for TCP and UDP. The TTL of a fake packet is set like this:

1. While the hop count to the server is unknown, the TTL is [`fake-ttl-default`](#fake-ttl-default). Fake packets use the hop count learned over their own protocol, or else the one learned over the other protocol.
2. Once it is learned, the TTL is the hop count plus [`fake-ttl-offset`](#fake-ttl-offset).
3. The TTL is then kept between [`fake-ttl-min` and `fake-ttl-max`](#fake-ttl-min-fake-ttl-max).

The defaults make fake packets expire at the last router before the server once the hop count is learned.

## `fake-ttl-default`

`type: uint8`

### Description

The TTL of fake packets until spoofdpi learns the hop count to the server. `(default: 7, min: 1, max: 255)`

`fake-ttl-offset` is not added to this value, but [`fake-ttl-min` and `fake-ttl-max`](#fake-ttl-min-fake-ttl-max) still bound it.

!!! note
    This option was previously named `connection.default-fake-ttl` (`--default-fake-ttl`), which was a hop count. The old name still works but is deprecated. A value `N` is converted to `fake-ttl-default = max(N, 2) - 1`, the TTL it gave. If both are set in the TOML config, `default-fake-ttl` is ignored; on the command line, `--desync-fake-ttl-default` takes precedence over `--default-fake-ttl`.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-fake-ttl-default 9
```

**TOML Config**
```toml
[desync]
fake-ttl-default = 9
```

---

## `fake-ttl-offset`

`type: int8`

### Description

Added to a learned hop count to give the TTL of fake packets. `(default: -1, min: -128, max: 127)`

The default of `-1` makes fake packets expire at the last router before the server.

The hop count is learned by assuming that the server started from a common initial TTL (64, 128 or 255), which is not always true, and the path back from the server can differ from the path to it. A lower offset makes fake packets expire earlier, for networks where the learned hop count tends to be too high and fakes reach the server.

If fake packets reach the server, the server may reject the fake Client Hello. Lower this offset by 1, or check the site with [`spoofdpi probe`](probe.md).

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-fake-ttl-offset=-3
```

**TOML Config**
```toml
[desync]
fake-ttl-offset = -3
```

---

## `fake-ttl-min` / `fake-ttl-max`

`type: uint8`

### Description

Bounds for the final TTL of fake packets, applied after [`fake-ttl-offset`](#fake-ttl-offset) is added. `(default: 1 / 255, min: 1, max: 255)`

`fake-ttl-max` caps a TTL that comes from a hop count learned far too high, which would let fake packets reach the server. `fake-ttl-min` keeps fake packets from expiring before they reach the DPI. For example, if the DPI is 10 hops away and servers are farther than 15 hops, `fake-ttl-min = 10` and `fake-ttl-max = 14` keep the TTL of fake packets between 10 and 14. `fake-ttl-min` must not be greater than `fake-ttl-max`.

### Usage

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

---

## TLS and UDP

The `[desync.tls]` and `[desync.udp]` subsections, and their `--desync-tls-*` and `--desync-udp-*` flags, are described on their own pages:

- [TLS](tls.md): `[desync.tls]`
- [UDP](udp.md): `[desync.udp]`
