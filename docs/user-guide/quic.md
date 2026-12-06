# QUIC Configuration

Settings for QUIC traffic, such as HTTP/3. They belong to the `[desync.quic]` section, a subsection of [`[desync]`](desync.md).

A QUIC flow is a UDP flow whose first datagram is a QUIC version 1 or 2 client Initial, on any port. QUIC flows use `[desync.quic]`; all other UDP flows use [`[desync.udp]`](udp.md). HTTP proxy mode carries no UDP, so it is not affected.

## `skip`

`type: boolean`

### Description

If set to `true`, QUIC flows are relayed without any DPI bypass technique. It takes precedence over [`mode`](#mode). `(default: false)`

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-quic-skip
```

**TOML Config**
```toml
[desync.quic]
skip = true
```

---

## `mode`

`type: string`

### Description

Specifies how QUIC flows are handled. `(default: "fake")`

| Value | Effect |
| :--- | :--- |
| `"fake"` | Relay QUIC flows, sending the fake Initials set by [`fake-preflight`](#fake-preflight). |
| `"drop"` | Discard QUIC flows, so that browsers fall back to TCP (HTTP/2 over TLS), where the [TLS options](tls.md) apply. |

`"drop"` sends no fake packets, so it needs no root privileges.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-quic-mode drop
```

**TOML Config**
```toml
[desync.quic]
mode = "drop"
```

---

## `fake-preflight`

`type: int`

### Description

Specifies the number of fake QUIC Initials to be sent before the first Initial of a flow. `(default: 0, min: 0, max: 255)`

Fakes carry the [`safe-sni`](desync.md#safe-sni) name and use the [`[desync.fake-ttl]` options](desync.md#fake-ttl). Like other fake packets, they are not sent to a server on the local link (see [UDP `fake-preflight`](udp.md#fake-preflight)).

!!! note
    This feature requires root privileges and packet capture capabilities.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --desync-quic-fake-preflight 3
```

**TOML Config**
```toml
[desync.quic]
fake-preflight = 3
```

---

## Rules

`[[desync.quic.rules]]` entries give domains or IP ranges their own QUIC settings, `fake-ttl` and `safe-sni`; see [QUIC Rules](rules.md#quic-rules).

```toml
[[desync.quic.rules]]
name = "example.com"
match = { domains = ["example.com", "*.example.com"] }
mode = "drop"
```
