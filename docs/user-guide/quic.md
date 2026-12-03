# QUIC Configuration

Settings for QUIC traffic, such as HTTP/3. They belong to the `[desync.quic]` section, a subsection of [`[desync]`](desync.md).

A QUIC flow is a UDP flow whose first datagram is a QUIC version 1 or 2 client Initial, on any port. QUIC flows use `[desync.quic]`; all other UDP flows use [`[desync.udp]`](udp.md). HTTP proxy mode carries no UDP, so it is not affected.

A fake QUIC Initial looks like a real Initial for the [`safe-sni`](desync.md#safe-sni) name. It has the QUIC version and size of the flow's first Initial, and is sent only before that first Initial.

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

`0` sends none. The fakes carry the [`safe-sni`](desync.md#safe-sni) name, so a DPI that reads the server name of an Initial sees a name that is not blocked.

The fakes are sent with the TTL set by the [`fake-ttl-*` options](desync.md). Like other fake packets, they are not sent to a server on the local link, and they are off for an IP version whose packets cannot be captured (see [UDP `fake-preflight`](udp.md#fake-preflight)).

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

## Domain rules

In TUN mode, spoofdpi reads the ClientHello of a QUIC flow and selects its [rule](rules.md#rule-selection) by the server name, as for TLS over TCP. The flow may start a moment late, up to about a second, while the first packets of the browser arrive. In SOCKS5 mode, the server name is used only when the client sent the datagram to an IP address; a domain name in the request keeps its own rule. When the server name cannot be read, the rule matched by the address applies.
