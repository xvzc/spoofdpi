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

- **macOS**: the system resolver (`getaddrinfo`), so mDNSResponder's cache, split DNS, VPN resolvers and `/etc/resolver/*` apply.
- **Linux and FreeBSD, builds without cgo** (such as the official Linux release binaries): Go's built-in resolver, which reads `/etc/hosts` and `/etc/resolv.conf` and sends the queries itself. NSS modules, such as mDNS (`.local` names), are not used.
- **Linux and FreeBSD, builds with cgo** (such as a build from source as the [installation guide](../getting-started/install.md) describes): Go may use the system's `getaddrinfo` instead, depending on `/etc/nsswitch.conf`, and NSS modules then apply.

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

This is used when `dns-mode` is set to `udp`. On an [IPv6-only network](app.md#ipv6-only-networks) with NAT64, an IPv4 server, such as the default, is reached at its NAT64 address, such as `[64:ff9b::808:808]:53`; the logs show the address as configured, and a debug `dns server via nat64` line shows the one used.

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

The record types that spoofdpi asks for a name follow the `ipv6` of the [rule](rules.md#rule-fields) whose `domains` the name matches, or else the global [`ipv6`](app.md#ipv6). This is the rule whose `dns` settings the name is looked up with, which is not always the rule that the connection selects in the end (see [Rule Selection](rules.md#rule-selection)).

- `ipv6` off: A records only, so names resolve to IPv4 addresses.
- `ipv6` on (the default): A and AAAA records, so names resolve to IPv4 and IPv6 addresses.

When a name resolves to several addresses, spoofdpi connects with Happy Eyeballs (RFC 8305). It tries the addresses in the order of RFC 6724, alternating between IPv6 and IPv4 when both are present, and starts each attempt 250 ms after the previous one, or as soon as an attempt fails. It uses the first connection that succeeds.

The `qtype` option (`--dns-qtype`, and `qtype` in `[dns]` and in rules) is deprecated. It is ignored with a warning. To migrate:

- `qtype = "ipv4"`: set `ipv6 = false` in `[app]` (`--ipv6=false`), or in the rule. Names then resolve to IPv4 addresses only.
- `qtype = "all"` or `qtype = "ipv6"`: remove it; A and AAAA records are the default. AAAA records alone can no longer be asked for.

---

## DNS on IPv6-only Networks

On an [IPv6-only network](app.md#ipv6-only-networks) with NAT64, spoofdpi connects to the addresses that a DNS64 server would give for the answers of every mode, `udp`, `https` and `system` alike:

- When an answer has IPv6 addresses, only they are connected to, and its IPv4 addresses are not.
- When it has only IPv4 addresses, as with `ipv6 = false`, which asks for A records only, each is replaced by its NAT64 address, such as `64:ff9b::102:304` for `1.2.3.4`. An address that the NAT64 prefix does not translate, such as a private one with the well-known prefix, is dropped, and a name left without addresses fails to resolve.
- Under a rule with `ipv6 = false`, the NAT64 addresses of the A records are connected to, even when the answer has AAAA records too.

[Rules](rules.md#rule-selection) are matched with the whole answer, its A records included. The cache keeps the answers as the servers gave them. The record types asked for do not change. In the `https` mode, a DoH server given by an IPv4 literal, such as `https://1.1.1.1/dns-query`, or whose name has only IPv4 addresses, is reached at its NAT64 address too. On a network with IPv4, answers are used as they are.

---

## Caching

DNS answers are always cached:

- In the `udp` and `https` modes, for the TTL of the records, but at most one day. An answer with a TTL of 0 is not cached. When both A and AAAA records are asked for and one of the two queries fails, the addresses of the other are cached for at most 30 seconds.
- In the `system` mode, for 30 seconds, since the system resolver does not report TTLs.

An answer is cached for the options it was looked up with: `mode`, `addr` or `https-url`, and the [record types](#record-types). A [rule](rules.md#dns-override-dns) with other DNS settings looks the name up again rather than using that answer. Failed lookups are not cached.

The `cache` option (`--dns-cache`, and `cache` in `[dns]` and in rules) is deprecated. It is ignored with a warning.

---

## `timeout`

`type: uint16`

### Description

Specifies the timeout (in milliseconds) for each DNS lookup. `(default: 5000, min: 1, max: 65535)`

A value of `0` is rejected, because a lookup without a timeout can hang forever.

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
