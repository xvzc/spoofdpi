# Connection Configuration

Settings for network connections, in the `[conn]` section: timeouts and the IP families
that connections use. The TTL of fake packets is set in [`[desync]`](desync.md).

## `tcp-timeout`

`type: uint32`

### Description

Specifies the timeout (in milliseconds) for TCP connections. `(default: 10000, min: 1, max: 3600000)`

The timeout applies to each address tried.

In HTTP and SOCKS5 mode, it also limits how long the proxy waits for a client's request.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --conn-tcp-timeout 5000
```

**TOML Config**
```toml
[conn]
tcp-timeout = 5000
```

---

## `udp-idle-timeout`

`type: uint32`

### Description

Specifies the idle timeout (in milliseconds) for UDP connections. `(default: 120000, min: 1, max: 3600000)`

A UDP flow closes after this long without traffic.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --conn-udp-idle-timeout 30000
```

**TOML Config**
```toml
[conn]
udp-idle-timeout = 30000
```

---

## `ip-families`

`type: array of strings`

### Description

The IP address families that connections use: `ipv4`, `ipv6`, or both, each at most
once. `(default: ["ipv4", "ipv6"])`

A connection uses only the addresses of these families, and DNS lookups ask for A
records for `ipv4` and AAAA records for `ipv6` (see [Record
Types](dns.md#record-types)). Fake packets are sent to IPv6 servers too when `ipv6` is
in the set. A family the system cannot reach fails when it is dialed.

On an IPv6-only network with NAT64, a set with `ipv6` reaches IPv4 destinations through
NAT64 (see [IPv6-only Networks](app.md#ipv6-only-networks)).

A [`[[conn.rules]]`](rules.md#ip-families) entry can set its own `ip-families`, such as
`["ipv4"]` to keep a site on IPv4. TUN mode follows only this global option (see
[IP Families in TUN Mode](app.md#ip-families-in-tun-mode)).

### Usage

**Command-Line Flag**
```console
$ spoofdpi --conn-ip-families ipv4
```

Separate several families with a comma, as in `--conn-ip-families ipv4,ipv6`.

**TOML Config**
```toml
[conn]
ip-families = ["ipv4"]
```

---

## Rules

`[[conn.rules]]` entries give domains or IP ranges their own connection settings; see
[Connection Rules](rules.md#connection-rules).

```toml
[[conn.rules]]
name = "slow site"
match = { domains = ["*.example.com"] }
tcp-timeout = 30000
```
