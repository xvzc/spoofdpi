# Desync Configuration

Settings for the fake packets that desynchronize traffic from DPI. The `[desync]` section sets the TTL of fake packets. It also sets the [`safe-sni`](#safe-sni) name. Its `[desync.tls]`, `[desync.udp]` and `[desync.quic]` subsections hold the options for [TLS](tls.md), [UDP](udp.md) and [QUIC](quic.md).

!!! note
    A config that uses `[desync]` needs a spoofdpi release newer than v1.6.1. v1.6.1 and earlier ignore the section.

Fake packets use a TTL (IPv6 hop limit) low enough to expire before the server: [`fake-ttl-default`](#fake-ttl-default) until the hop count is learned, then the hop count plus [`fake-ttl-offset`](#fake-ttl-offset); either TTL is kept between [`fake-ttl-min` and `fake-ttl-max`](#fake-ttl-min-fake-ttl-max).

## `fake-ttl-default`

`type: uint8`

### Description

The TTL of fake packets until spoofdpi learns the hop count to the server. `(default: 8, min: 1, max: 255)`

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

Lower it if fake packets reach servers on your network. To check a site, use [`spoofdpi probe`](probe.md).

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

## `safe-sni`

`type: string`

### Description

A server name that is not blocked. Fake packets that must not name the real destination carry it, such as the fake QUIC Initials of [`[desync.quic]`](quic.md). `(default: "www.google.com")`

It must be a host name, not an IP address.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-safe-sni www.example.com
```

**TOML Config**
```toml
[desync]
safe-sni = "www.example.com"
```
