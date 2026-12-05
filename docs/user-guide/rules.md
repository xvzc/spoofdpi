# Rules

Rules give specific domains or IP ranges their own desync, DNS and connection settings.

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
    The `block` field was removed. A rule that still sets `block` loads, but the field is ignored, and the traffic the rule matches is no longer blocked. To block traffic, use a firewall instead.

### IPv6

A rule's `ipv6`, its own or the global one it follows, decides the [record types](dns.md#record-types) a name is looked up with when the name matches the rule's `domains`: A records only when it is off, A and AAAA records when it is on.

A rule that sets `ipv6 = false` also connects only to IPv4 addresses; a destination with none is refused. A rule that does not set `ipv6` still connects to IPv6 literals. To keep a site on IPv4, set `ipv6 = false` in its rule.

## Rule Selection

Each TCP connection, and each UDP datagram, uses exactly one rule. Its address is matched against `cidrs` and, when its domain name is known, the name is matched against `domains`. The higher-priority of the two matches is selected, and the address match wins a tie. All of the selected rule's settings apply: `ipv6`, `desync`, `connection` and `dns`, except for TUN TCP (see below). When no rule matches, the global settings apply. A name that is an IP literal is never matched against `domains`, only as an address. A requested name is matched before it is resolved, so the `dns` settings of the domain rule it matches decide how it is looked up; a rule's `dns` settings apply only when the rule is matched by domain.

| Traffic                | Address                           | Domain name                                  |
| :--------------------- | :-------------------------------- | :------------------------------------------- |
| SOCKS5 `CONNECT`       | Requested or resolved address     | Requested name, if any and not an IP literal |
| HTTP and HTTPS proxy   | Requested or resolved address     | Requested host, if not an IP literal         |
| TUN TCP                | Destination of the packets        | TLS SNI, if present and not an IP literal    |
| TUN UDP                | Destination of the packets        | None, or the server name of a QUIC flow      |
| SOCKS5 `UDP ASSOCIATE` | Requested or resolved addresses   | Name the datagram is sent to, if any; for an IP address, the server name of a QUIC flow |

In TUN mode, `tcp-timeout` comes from the rule matched by address, because the connection is made before the SNI is known.

A name matches an address rule if any of its addresses is in `cidrs`.

With NAT64, a rule for an IPv4 range also matches that range's NAT64 addresses, and the reverse.

## Match Criteria (`match`)

You can specify a `domains` list or a `cidrs` list.

| Field     | Type   | Description                                                                 |
| :-------- | :----- | :-------------------------------------------------------------------------- |
| `domains` | Array  | List of domain patterns. Supports wildcards (`*`, `**`).                    |
| `cidrs`   | Array  | List of IP ranges in CIDR notation (e.g., `["10.0.0.0/8"]`).               |

An IPv4-mapped range such as `::ffff:10.0.0.0/104` matches the IPv4 addresses it maps; its prefix must be at least /96. Ranges covering the same addresses, such as `10.0.0.0/8` and `::ffff:10.0.0.0/104`, are the same range, and two rules of equal priority may not share one.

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
- A file that does not exist is skipped and the server still starts, so check the path.

```
# assets/streaming-domains.txt
*.netflix.com
*.nflxvideo.net
# add more below
```

### QUIC flows

A [QUIC flow](quic.md) is also matched by its server name.

### UDP traffic

UDP traffic is matched per datagram, by its destination; a SOCKS5 datagram sent to a name uses the `dns` settings of the rule that name matches. Fake packets for a UDP flow use the rule of its first datagram.

## DNS Override (`dns`)

The fields mirror the global [DNS Configuration](dns.md).

| Field       | Type   | Description                                      |
| :---------- | :----- | :----------------------------------------------- |
| `mode`      | String | Resolver to use: `"udp"`, `"https"` (DoH), or `"system"`. |
| `addr`      | String | Custom upstream server (e.g., `8.8.8.8:53`).     |
| `https-url` | String | Custom DoH URL (e.g., `https://dns.google/dns-query`). |
| `timeout`   | Int    | Milliseconds to wait for each DNS lookup.        |

The record types follow the rule's [`ipv6`](#rule-fields) (see [Record Types](dns.md#record-types)). The `qtype` field is deprecated and ignored: for `qtype = "ipv4"`, set `ipv6 = false` in the rule instead; A and AAAA records are the default.

## Desync Override (`desync`)

The fields mirror the global [Desync Configuration](desync.md), with the [`fake-ttl`](desync.md#fake-ttl) subtable, and the `tls`, `udp` and `quic` subtables mirror [TLS](tls.md), [UDP](udp.md) and [QUIC](quic.md). Write them as dotted keys, such as `desync.tls = { … }`, because a rule that sets `desync = { … }` inline cannot add `desync.fake-ttl`, `desync.tls`, `desync.udp` or `desync.quic` later.

| Field                    | Type | Description                                                   |
| :----------------------- | :--- | :------------------------------------------------------------ |
| `desync.fake-ttl.default` | Int  | TTL of fake packets until the hop count to the server is learned. |
| `desync.fake-ttl.offset`  | Int  | Added to a learned hop count minus 1 to give the TTL of fakes. |
| `desync.fake-ttl.min`     | Int  | Lower bound of the TTL of fake packets.                       |
| `desync.fake-ttl.max`     | Int  | Upper bound of the TTL of fake packets.                       |
| `desync.safe-sni`         | String | Server name, not blocked, that fakes carry (fake QUIC Initials and TLS fake Client Hellos). |

### TLS (`desync.tls`)

| Field                 | Type   | Description                                                   |
| :-------------------- | :----- | :------------------------------------------------------------ |
| `disorder`            | Bool   | Send Client Hello packets out of order.                       |
| `fake-preflight`      | Int    | Number of fake packets to send before the Client Hello.       |
| `fake-stutter`        | Int    | Number of fake copies to send with each segment.              |
| `fake-preflight-data` | Array  | List of bytes for the fake packet (e.g., `[0x16]`); empty sends a Client Hello for the safe-sni name. |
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
    The previous names `https` and `udp`, and `connection.default-fake-ttl`, still work in a rule but are deprecated. They are ignored when the rule sets the new name, `desync.tls`, `desync.udp` or `desync.fake-ttl.default`.

## Connection Override (`connection`)

The fields mirror the global [Connection Configuration](connection.md).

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
desync.fake-ttl.offset = -1
desync.tls = { fake-preflight = 2 }
desync.udp = { skip = true }
```
