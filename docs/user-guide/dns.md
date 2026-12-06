# DNS Configuration

Settings controlling how domain names are resolved.

## `mode`

`type: string`

### Description

Specifies the default resolution mode for domains that do not match any specific rule. `(default: "udp")`

### Allowed Values

- `udp`: Standard DNS over UDP.
- `https`: DNS over HTTPS (DoH).
- `system`: Use the operating system's resolver.

What `system` uses depends on the OS:

- **macOS**: the system resolver.
- **Linux and FreeBSD**: builds without cgo, such as the Linux release binaries, read only `/etc/hosts` and `/etc/resolv.conf` (no NSS modules such as mDNS); builds with cgo, such as FreeBSD packages and the builds in the [installation guide](../getting-started/install.md), may use NSS as `/etc/nsswitch.conf` says.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --dns-mode "https"
```

**TOML Config**
```toml
[dns]
mode = "https"
```

---

## `addr`

`type: <ip:port>`

### Description

Upstream DNS server address for standard UDP queries. `(default: 8.8.8.8:53)`

This is used when `dns-mode` is set to `udp`.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --dns-addr "1.1.1.1:53"
```

**TOML Config**
```toml
[dns]
addr = "1.1.1.1:53"
```

---

## `https-url`

`type: string`

### Description

Endpoint URL for DNS over HTTPS (DoH) queries. `(default: "https://dns.google/dns-query")`

This is used when `dns-mode` is set to `https`.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --dns-https-url "https://1.1.1.1/dns-query"
```

**TOML Config**
```toml
[dns]
https-url = "https://1.1.1.1/dns-query"
```

---

## Record Types

The record types that spoofdpi asks for a name follow the `ipv6` of the [connection rule](rules.md#ipv6) whose `domains` the name matches, or else the global [`ipv6`](app.md#ipv6).

- `ipv6` off: A records only, so names resolve to IPv4 addresses.
- `ipv6` on (the default): A and AAAA records, so names resolve to IPv4 and IPv6 addresses.

When a name has several addresses, spoofdpi tries IPv6 and IPv4 in turn (Happy Eyeballs) and uses the first that connects.

The `qtype` option (`--dns-qtype`, and `qtype` in `[dns]` and in DNS rules) is deprecated. It is ignored. To migrate:

- `qtype = "ipv4"`: set `ipv6 = false` in `[app]` (`--ipv6=false`), or in a [`[[connection.rules]]`](rules.md#connection-rules) entry. Names then resolve to IPv4 addresses only.
- `qtype = "all"` or `qtype = "ipv6"`: remove it; A and AAAA records are the default. AAAA records alone can no longer be asked for.

---

## DNS on IPv6-only Networks

On an [IPv6-only network](app.md#ipv6-only-networks) with NAT64, spoofdpi reaches IPv4-only names through NAT64 in every mode.

---

## Caching

Answers are cached for their TTL, at most one day (30 seconds in `system` mode).

The `cache` option (`--dns-cache`, and `cache` in `[dns]` and in DNS rules) is deprecated. It is ignored.

---

## `timeout`

`type: uint16`

### Description

Specifies the timeout (in milliseconds) for each DNS lookup. `(default: 5000, min: 1, max: 65535)`

### Usage

**Command-Line Flag**
```console
$ spoofdpi --dns-timeout 3000
```

**TOML Config**
```toml
[dns]
timeout = 3000
```

---

## Rules

`[[dns.rules]]` entries give domain names their own DNS settings; see [DNS Rules](rules.md#dns-rules).

```toml
[[dns.rules]]
name = "doh"
match = { domains = ["*.example.org"] }
mode = "https"
```
