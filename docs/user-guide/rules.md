# Rules

By defining rules, you can granularly control how spoofdpi handles connections to specific domains or IP addresses. You can define per-domain bypass strategies and DNS settings.

!!! note
    Rules are only available via the TOML config file and cannot be set via command-line flags.

## Structure

The top-level `[[rules]]` array contains one table per rule. Each rule consists of matching criteria (`match`) and per-section overrides (`dns`, `desync`, `connection`).

## Rule Fields

| Field      | Type   | Description                                      |
| :--------- | :----- | :----------------------------------------------- |
| `name`     | String | A descriptive name for the rule.                 |
| `priority` | Int    | Order of precedence. Higher numbers take priority.|
| `ipv6`     | Bool   | Overrides the global [`ipv6`](app.md#ipv6) for this rule. Unset, the rule follows the global value. Ignored in [TUN mode](app.md#ipv6-in-tun-mode). See [IPv6](#ipv6). |

!!! note
    The `block` field was removed: spoofdpi bypasses DPI and is not a firewall. A rule that still sets `block` loads, but the field is ignored, and the traffic the rule matches is no longer blocked. To block traffic, use a firewall instead.

### IPv6

A rule's `ipv6`, its own or the global one it follows, decides the [record types](dns.md#record-types) a name is looked up with when the name matches the rule's `domains`: A records only when it is off, A and AAAA records when it is on.

A rule that sets `ipv6 = false` itself also keeps the connections and datagrams that select it on IPv4:

- Only the IPv4 addresses of the destination are connected to. The IPv6 addresses that a name resolves to are dropped.
- A SOCKS5 `UDP ASSOCIATE` datagram whose first resolved address is IPv6 goes to the name's first IPv4 address instead. The rule was selected with all the name's addresses, so a higher-priority rule for that IPv4 address already applies to the datagram.
- A destination with no IPv4 address left is refused. This includes an IPv6 literal: an HTTP host such as `[2001:db8::1]`, a SOCKS5 IPv6 address, and an IPv6 address sent as a SOCKS5 name.
    - The HTTP and HTTPS proxy replies `502 Bad Gateway`.
    - SOCKS5 `CONNECT` replies "connection not allowed by ruleset" (`0x02`).
    - SOCKS5 `UDP ASSOCIATE` drops the datagram.
- An IPv4-mapped address, such as `::ffff:192.0.2.1`, counts as IPv4 and is connected to.

For TCP, and for SOCKS5 UDP datagrams to a name, the rule is selected before the IPv6 addresses are dropped, from all the addresses, so a rule can be selected by an IPv6 address in its `cidrs` that it then does not connect to.

A rule that does not set `ipv6`, and traffic that matches no rule, still connect to IPv6 literals, even when the global `ipv6` is off. With `ipv6` off, names resolve to IPv4 addresses only. To keep a site on IPv4 in every case, set `ipv6 = false` in its rule.

TUN mode ignores the `ipv6` of rules (see [IPv6 in TUN Mode](app.md#ipv6-in-tun-mode)).

## Rule Selection

Each TCP connection, and each UDP datagram, uses exactly one rule. Its address is matched against `cidrs` and, when its domain name is known, the name is matched against `domains`. The higher-priority of the two matches is selected, and the address match wins a tie. All of the selected rule's settings apply: `ipv6`, `desync`, `connection` and `dns`, except for TUN TCP, where the connection to the server is made before the domain name is known (see below). When no rule matches, the global settings apply. A name that is an IP literal is never matched against `domains`, only as an address.

| Traffic                | Address                           | Domain name                                  |
| :--------------------- | :-------------------------------- | :------------------------------------------- |
| SOCKS5 `CONNECT`       | Requested or resolved address     | Requested name, if any and not an IP literal |
| HTTP and HTTPS proxy   | Requested or resolved address     | Requested host, if not an IP literal         |
| TUN TCP                | Destination of the packets        | TLS SNI, if present and not an IP literal    |
| TUN UDP                | Destination of the packets        | None, or the server name of a QUIC flow      |
| SOCKS5 `UDP ASSOCIATE` | Requested or resolved addresses   | Name the datagram is sent to, if any; for an IP address, the server name of a QUIC flow |

In TUN mode, spoofdpi connects to the server before it completes the application's TCP handshake, so that an application whose server cannot be reached sees its connection refused and can try another address. Only the destination address is known then, so the rule matched by the address alone gives the [`tcp-timeout`](connection.md#tcp-timeout) of the connection to the server. The rule selected with the SNI then applies to the Client Hello: its `desync` settings desync the Client Hello. Its `tcp-timeout` does not apply. A Client Hello without an SNI, as a client that connects to an IP address sends, keeps the rule matched by the address. Data that is not a Client Hello is relayed as it is.

When a name resolves to several addresses, an address rule matches if any of them is in its `cidrs`, even one that is never connected to; this holds for a SOCKS5 `UDP ASSOCIATE` datagram sent to a name too, although it goes to one address. A datagram sent to an IP literal is matched by that address. In TUN mode, only the single destination address is matched.

On an [IPv6-only network](app.md#ipv6-only-networks) with NAT64, a NAT64 address, such as `64:ff9b::102:304`, is matched both as itself and as the IPv4 address it embeds, `1.2.3.4`, in every mode, and an IPv4 address both as itself and as its NAT64 address. A name is matched by its whole answer, A and AAAA records alike, even when only the AAAA ones are connected to (see [DNS on IPv6-only Networks](dns.md#dns-on-ipv6-only-networks)). A rule for an IPv4 range in `cidrs` thus applies to a site of that range reached through NAT64, whether it was given as an IPv4 literal or resolved from a name, and so does a rule for the NAT64 prefix itself, such as `64:ff9b::/96`; when both match, the higher-priority one is selected, and with the same priority the rule that matches the NAT64 address itself wins over the one that matches only the IPv4 address in it. Under a rule with `ipv6 = false`, NAT64 addresses count as IPv4 addresses and are kept.

For SOCKS5 `CONNECT` and the HTTP and HTTPS proxy, a requested name is matched before it is resolved, so the domain rule's `dns` settings decide how it is looked up. A rule's `dns` settings apply only when the rule is matched by domain. SOCKS5 `UDP ASSOCIATE` resolves names the same way (see [UDP traffic](#udp-traffic)).

## Match Criteria (`match`)

You can specify a `domains` list or a `cidrs` list.

| Field     | Type   | Description                                                                 |
| :-------- | :----- | :-------------------------------------------------------------------------- |
| `domains` | Array  | List of domain patterns. Supports wildcards (`*`, `**`).                    |
| `cidrs`   | Array  | List of IP ranges in CIDR notation (e.g., `["10.0.0.0/8"]`).               |

An IPv4-mapped IPv6 range, such as `::ffff:10.0.0.0/104`, matches the IPv4 addresses it maps, here `10.0.0.0/8`. Its prefix length must be at least 96. Ranges written differently but covering the same addresses, such as `10.0.0.1/8`, `10.0.0.0/8` and `::ffff:10.0.0.0/104`, are the same range: for it, the rule with the higher priority is kept, and two rules of equal priority are an error.

### File-based match lists

Both `domains` and `cidrs` accept items with a `file:` prefix. The path after the prefix is read line by line, and each non-empty, non-comment line is treated as an additional item.

```toml
[[rules]]
name = "streaming"
match = { domains = ["file:assets/streaming-domains.txt", "*.youtube.com"] }
desync.tls = { fake-preflight = 5 }
```

**Path resolution**

| Prefix / form         | Resolved against            |
| :-------------------- | :-------------------------- |
| Relative path         | Directory of the config file |
| Absolute path (`/…`)  | Used as-is                  |
| `~/…`                 | User home directory          |
| `$VAR/…`              | Environment variable         |

**File format rules**

- Lines beginning with `#` are treated as comments and ignored.
- Blank lines are ignored.
- If the file does not exist, the entry is skipped (the server still starts).
- Any other I/O error (e.g. permission denied) is fatal.

```
# assets/streaming-domains.txt
*.netflix.com
*.nflxvideo.net
# add more below
```

### QUIC flows

A [QUIC flow](quic.md) is matched by its server name too. In TUN mode, spoofdpi reads the ClientHello of the flow and selects the rule with its server name, as for TLS over TCP, so the flow may start up to about a second late. In SOCKS5 mode, the server name is used only for a datagram sent to an IP address; a datagram sent to a domain name keeps the rule of that name. When the server name cannot be read, the rule matched by the address applies. As for TCP, the address match wins a tie.

### UDP traffic

UDP traffic is matched per datagram, by its destination, so one flow of datagrams can use different settings for different destinations. A SOCKS5 client may send each datagram to a domain name instead of an address; the name is resolved like a `CONNECT` name, with the `dns` settings of the domain rule it matches, and the datagram goes to the first address it resolves to. The answer is [cached](dns.md#caching), so a name is not looked up for every datagram.

A SOCKS5 association selects and applies a rule for each datagram, and keeps one flow per client address and destination address and port. Names that resolve to the same address and port share that flow even when they select different rules:

- Fake packets are sent only at the start of a flow, with the `desync` settings of the rule its first datagram selects.
- The flow's `udp-idle-timeout` follows the rule of its latest datagram.

A SOCKS5 association keeps at most 256 flows; opening another closes the one used least recently. All of its flows close when the association ends.

## DNS Override (`dns`)

Customize how domain names are resolved for matched traffic. The available fields mirror the global [DNS Configuration](dns.md).

| Field       | Type   | Description                                      |
| :---------- | :----- | :----------------------------------------------- |
| `mode`      | String | Resolver to use: `"udp"`, `"https"` (DoH), or `"system"`. |
| `addr`      | String | Custom upstream server (e.g., `8.8.8.8:53`).     |
| `https-url` | String | Custom DoH URL (e.g., `https://dns.google/dns-query`). |
| `timeout`   | Int    | Milliseconds to wait for each DNS lookup.        |

The record types follow the rule's [`ipv6`](#rule-fields) (see [Record Types](dns.md#record-types)). The `qtype` field is deprecated and ignored: for `qtype = "ipv4"`, set `ipv6 = false` in the rule instead; A and AAAA records are the default.

## Desync Override (`desync`)

Customize how fake packets and fragmentation are applied to matched traffic. The available fields mirror the global [Desync Configuration](desync.md), with the `tls`, `udp` and `quic` subtables mirroring [TLS](tls.md), [UDP](udp.md) and [QUIC](quic.md). Write them as dotted keys, such as `desync.tls = { … }`, because a rule that sets `desync = { … }` inline cannot add `desync.tls`, `desync.udp` or `desync.quic` later.

| Field                    | Type | Description                                                   |
| :----------------------- | :--- | :------------------------------------------------------------ |
| `desync.fake-ttl-default` | Int  | TTL of fake packets until the hop count to the server is learned. |
| `desync.fake-ttl-offset`  | Int  | Added to a learned hop count to give the TTL of fakes.        |
| `desync.fake-ttl-min`     | Int  | Lower bound of the TTL of fake packets.                       |
| `desync.fake-ttl-max`     | Int  | Upper bound of the TTL of fake packets.                       |
| `desync.safe-sni`         | String | Server name, not blocked, that fakes such as fake QUIC Initials carry. |

### TLS (`desync.tls`)

| Field                 | Type   | Description                                                   |
| :-------------------- | :----- | :------------------------------------------------------------ |
| `disorder`            | Bool   | Send Client Hello packets out of order.                       |
| `fake-preflight`      | Int    | Number of fake packets to send before the Client Hello.       |
| `fake-stutter`        | Int    | Number of fake copies to send with each segment.              |
| `fake-preflight-data` | Array  | List of bytes for the fake packet (e.g., `[0x16]`).           |
| `fake-seq-offset`     | Int    | Offset added to the sequence number of fake packets.          |
| `fake-ack-offset`     | Int    | Offset added to the acknowledgment number of fake packets.    |
| `fake-bad-md5sig`     | Bool   | Add a TCP MD5 signature option with a random digest to fakes. |
| `syn-ack-timeout`     | Int    | Milliseconds to wait for the SYN/ACK before sending fakes.    |
| `split-mode`          | String | Split strategy: `"sni"`, `"chunk:N"`, `"random"`, etc.        |
| `custom-split`        | Array  | Segment plans for `split-mode = "custom"`.                    |
| `skip`                | Bool   | If `true`, bypasses DPI modifications (standard TLS).         |

### UDP (`desync.udp`)

| Field                 | Type  | Description                                                   |
| :-------------------- | :---- | :------------------------------------------------------------ |
| `skip`                | Bool  | If `true`, bypasses DPI modifications (no fake packets).      |
| `fake-preflight`      | Int   | Number of fake packets to send before the real datagrams.     |
| `fake-preflight-data` | Array | List of bytes for the fake packet (e.g., `[0x00, 0x01]`).     |

### QUIC (`desync.quic`)

| Field            | Type   | Description                                                   |
| :--------------- | :----- | :------------------------------------------------------------ |
| `skip`           | Bool   | If `true`, bypasses DPI modifications; it takes precedence over `mode`. |
| `mode`           | String | `"fake"` or `"drop"`.                                          |
| `fake-preflight` | Int    | Number of fake QUIC Initials to send before the first Initial. |

!!! note
    The previous names `https` and `udp`, and `connection.default-fake-ttl`, still work in a rule but are deprecated. They are ignored when the rule sets the new name, `desync.tls`, `desync.udp` or `desync.fake-ttl-default`.

## Connection Override (`connection`)

Customize the connection settings of matching connections. The available fields mirror the global [Connection Configuration](connection.md).

| Field              | Type | Description                                                   |
| :----------------- | :--- | :------------------------------------------------------------ |
| `tcp-timeout`      | Int  | Milliseconds to wait for TCP connections.                     |
| `udp-idle-timeout` | Int  | Milliseconds a UDP connection may stay idle before it closes. |

## Example

```toml
# Example A: Allow YouTube with specific DPI bypass settings
[[rules]]
name = "allow youtube"
priority = 50
match = { domains = ["*.youtube.com"] }
desync.tls = { disorder = true, fake-preflight = 7 }

# Example B: Bypass DPI for local network traffic (Standard Connection)
[[rules]]
name = "skip local"
priority = 51
match = { cidrs = ["192.168.0.0/24"] }
desync.tls = { skip = true }

# Example C: Fake packets that expire earlier, and none over UDP, for one site
[[rules]]
name = "tune fakes"
priority = 52
match = { domains = ["*.example.com"] }
desync.fake-ttl-offset = -2
desync.tls = { fake-preflight = 2 }
desync.udp = { skip = true }
```
