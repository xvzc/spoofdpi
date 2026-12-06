# UDP Configuration

Settings for UDP packet manipulation and bypass techniques. They belong to the `[desync.udp]` section, a subsection of [`[desync]`](desync.md).

QUIC flows use [`[desync.quic]`](quic.md) instead. To keep faking them, set [`desync.quic.fake-preflight`](quic.md#fake-preflight); to make browsers fall back to TCP, set `desync.quic.mode = "drop"`.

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

Fake packets are not sent to servers on the local link. To turn them off for other nearby servers, such as those behind a LAN router or on a corporate network, use a [UDP rule](rules.md#udp-rules), for example `fake-preflight = 0` for their CIDRs.

The TTL of fake packets is set by the [`[desync.fake-ttl]` options](desync.md#fake-ttl). IPv6, VPNs and the supported interfaces work as for [TLS fake packets](tls.md#fake-preflight).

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

---

## Rules

`[[desync.udp.rules]]` entries give domains or IP ranges their own UDP settings and `fake-ttl`; see [UDP Rules](rules.md#udp-rules).

```toml
[[desync.udp.rules]]
name = "skip local"
match = { cidrs = ["192.168.0.0/16"] }
skip = true
```
