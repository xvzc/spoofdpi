# Rules

Rules give specific domains or IP ranges their own DNS, connection and desync settings. Each section has its own rule array, which overrides that section's settings for the traffic it matches.

!!! note
    Rules are only available via the TOML config file and cannot be set via command-line flags.

## Rule Arrays

| Array                   | `domains` matches                    | `cidrs` matches     | Settings |
| :---------------------- | :----------------------------------- | :------------------ | :------- |
| `[[dns.rules]]`         | Requested name                       | Not allowed         | [DNS](#dns-rules) |
| `[[connection.rules]]`  | Requested name                       | Address             | [Connection](#connection-rules) |
| `[[desync.tls.rules]]`  | TLS SNI, else the requested name     | Address             | [TLS](#tls-rules) |
| `[[desync.quic.rules]]` | QUIC server name, else the requested name | Address        | [QUIC](#quic-rules) |
| `[[desync.udp.rules]]`  | Requested name                       | Address             | [UDP](#udp-rules) |

Each rule has these fields, plus the settings of its array:

| Field      | Type   | Description                                       |
| :--------- | :----- | :------------------------------------------------ |
| `name`     | String | A descriptive name for the rule.                  |
| `priority` | Int    | Order of precedence. Higher numbers take priority. `(default: 0)` |
| `match`    | Table  | The domains and IP ranges the rule applies to. See [Match Criteria](#match-criteria-match). |

A setting that a rule does not set follows the section's global value, except `skip`, which is `false` unless the rule sets it.

```toml
[desync.tls]
fake-preflight = 2

[[desync.tls.rules]]
name = "example.com"
match = { domains = ["example.com", "*.example.com"] }
disorder = true  # fake-preflight stays 2
```

## Match Criteria (`match`)

You can specify a `domains` list, a `cidrs` list, or both.

| Field     | Type   | Description                                                                 |
| :-------- | :----- | :-------------------------------------------------------------------------- |
| `domains` | Array  | List of domain patterns. Supports wildcards (`*`, `**`).                    |
| `cidrs`   | Array  | List of IP ranges in CIDR notation (e.g., `["10.0.0.0/8"]`).               |

### File-based match lists

Both `domains` and `cidrs` accept items with a `file:` prefix. The path after the prefix is read line by line, and each non-empty, non-comment line is treated as an additional item.

```toml
[[desync.tls.rules]]
name = "streaming"
match = { domains = ["file:assets/streaming-domains.txt", "*.youtube.com"] }
fake-preflight = 5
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

```
# assets/streaming-domains.txt
*.netflix.com
*.nflxvideo.net
# add more below
```

## Rule Selection

Each array is matched on its own: traffic can use one DNS rule, one connection rule, one TLS rule, and so on. Within an array, the domain name is matched against `domains` and the address against `cidrs`, and the higher-priority match is selected; the address match wins a tie. When no rule of an array matches, the section's global settings apply.

Two rules of one array may not list the same domain pattern or IP range at the same priority.

A name matches an address rule if any of its addresses is in `cidrs`.

In TUN mode, there is no requested name: rules match the destination address and the TLS or QUIC server name. Some settings are ignored in TUN mode (see [IPv6 in TUN Mode](app.md#ipv6-in-tun-mode)).

## DNS Rules

`[[dns.rules]]` entries take the [DNS](dns.md) settings.

| Field       | Type   | Description                                      |
| :---------- | :----- | :----------------------------------------------- |
| `mode`      | String | Resolver to use: `"udp"`, `"https"` (DoH), or `"system"`. |
| `addr`      | String | Custom upstream server (e.g., `8.8.8.8:53`).     |
| `https-url` | String | Custom DoH URL (e.g., `https://dns.google/dns-query`). |
| `timeout`   | Int    | Milliseconds to wait for each DNS lookup.        |

For the record types, see [IPv6](#ipv6).

## Connection Rules

`[[connection.rules]]` entries take the [Connection](connection.md) settings and `ipv6`.

| Field              | Type | Description                                                   |
| :----------------- | :--- | :------------------------------------------------------------ |
| `tcp-timeout`      | Int  | Milliseconds to wait for TCP connections.                     |
| `udp-idle-timeout` | Int  | Milliseconds a UDP connection may stay idle before it closes. |
| `ipv6`             | Bool | Overrides the global [`ipv6`](app.md#ipv6). See [IPv6](#ipv6). |

### IPv6

A connection rule's `ipv6`, its own or the global one it follows, decides the [record types](dns.md#record-types) a name that matches its `domains` is looked up with: A records only when it is off, A and AAAA records when it is on.

A rule that sets `ipv6 = false` also connects only to IPv4 addresses. To keep a site on IPv4, set `ipv6 = false` in its rule:

```toml
[[connection.rules]]
name = "ipv4 only"
match = { domains = ["example.com", "*.example.com"] }
ipv6 = false
```

## TLS Rules

`[[desync.tls.rules]]` entries take the [TLS](tls.md) settings, such as `split-mode`, `disorder`, `fake-preflight` and `skip`, plus:

| Field      | Type   | Description                                       |
| :--------- | :----- | :------------------------------------------------ |
| `fake-ttl` | Table  | The [`[desync.fake-ttl]`](desync.md#fake-ttl) options `default`, `offset`, `min` and `max`. |
| `safe-sni` | String | The [`safe-sni`](desync.md#safe-sni) name that fake Client Hellos carry. |

## QUIC Rules

`[[desync.quic.rules]]` entries take these settings:

| Field            | Type   | Description                                         |
| :--------------- | :----- | :-------------------------------------------------- |
| `skip`           | Bool   | See [QUIC `skip`](quic.md#skip).                    |
| `mode`           | String | See [QUIC `mode`](quic.md#mode).                    |
| `fake-preflight` | Int    | See [QUIC `fake-preflight`](quic.md#fake-preflight). |
| `fake-ttl`       | Table  | The [`[desync.fake-ttl]`](desync.md#fake-ttl) options. |
| `safe-sni`       | String | The [`safe-sni`](desync.md#safe-sni) name that fake Initials carry. |

## UDP Rules

`[[desync.udp.rules]]` entries take these settings:

| Field                 | Type  | Description                                              |
| :-------------------- | :---- | :------------------------------------------------------- |
| `skip`                | Bool  | See [UDP `skip`](udp.md#skip).                           |
| `fake-preflight`      | Int   | See [UDP `fake-preflight`](udp.md#fake-preflight).       |
| `fake-preflight-data` | Array | See [UDP `fake-preflight-data`](udp.md#fake-preflight-data). |
| `fake-ttl`            | Table | The [`[desync.fake-ttl]`](desync.md#fake-ttl) options.   |

## Example

```toml
# Specific DPI bypass settings for YouTube
[[desync.tls.rules]]
name = "youtube"
priority = 50
match = { domains = ["*.youtube.com"] }
disorder = true
fake-preflight = 7

# No DPI bypass for the local network
[[desync.tls.rules]]
name = "skip local"
priority = 51
match = { cidrs = ["192.168.0.0/24"] }
skip = true

# TLS fakes that expire earlier, and no UDP fakes, for one site
[[desync.tls.rules]]
name = "tune fakes"
priority = 52
match = { domains = ["*.example.com"] }
fake-ttl = { offset = -1 }
fake-preflight = 2

[[desync.udp.rules]]
name = "tune fakes"
priority = 52
match = { domains = ["*.example.com"] }
skip = true

# DNS over HTTPS for one site
[[dns.rules]]
name = "doh"
match = { domains = ["*.example.org"] }
mode = "https"
```

## Migrating from `[[rules]]`

The top-level `[[rules]]` array still works but is deprecated, and will be removed in 2.0.0. Each `[[rules]]` entry applies only the kinds of settings it sets, with its `name`, `priority` and `match`, as if it were written in the new arrays.

To migrate, write the entry once in each array whose settings it sets, keeping its `name`, `priority` and `match`, then remove the `[[rules]]` entry:

| `[[rules]]` key                          | New place |
| :--------------------------------------- | :-------- |
| `dns.mode`, `dns.addr`, `dns.https-url`, `dns.timeout` | `[[dns.rules]]`, with the `domains` of the rule only |
| `connection.tcp-timeout`, `connection.udp-idle-timeout`, `ipv6` | `[[connection.rules]]` |
| `desync.tls` (or `https`)                | `[[desync.tls.rules]]` |
| `desync.quic`                            | `[[desync.quic.rules]]` |
| `desync.udp` (or `udp`)                  | `[[desync.udp.rules]]` |
| `desync.fake-ttl`                        | `fake-ttl` in the TLS, QUIC and UDP rules |
| `connection.default-fake-ttl`            | `fake-ttl.default` in the TLS, QUIC and UDP rules, converted as described in [`default`](desync.md#default) |
| `desync.safe-sni`                        | `safe-sni` in the TLS and QUIC rules |

The keys of `desync.tls`, `desync.quic` and `desync.udp` become the rule's own keys.

Before:

```toml
[[rules]]
name = "example.org"
priority = 10
match = { domains = ["example.org", "*.example.org"] }
ipv6 = false
desync.fake-ttl.offset = 1
desync.tls = { fake-preflight = 2, fake-seq-offset = -4096 }
desync.quic = { fake-preflight = 2 }
```

After:

```toml
[[connection.rules]]
name = "example.org"
priority = 10
match = { domains = ["example.org", "*.example.org"] }
ipv6 = false

[[desync.tls.rules]]
name = "example.org"
priority = 10
match = { domains = ["example.org", "*.example.org"] }
fake-ttl = { offset = 1 }
fake-preflight = 2
fake-seq-offset = -4096

[[desync.quic.rules]]
name = "example.org"
priority = 10
match = { domains = ["example.org", "*.example.org"] }
fake-ttl = { offset = 1 }
fake-preflight = 2

[[desync.udp.rules]]
name = "example.org"
priority = 10
match = { domains = ["example.org", "*.example.org"] }
fake-ttl = { offset = 1 }
```

!!! note
    The `block` field was removed. A `[[rules]]` entry that still sets `block` loads, but the field is ignored, and the traffic the rule matches is no longer blocked. To block traffic, use a firewall instead.

!!! note
    The `qtype` field is deprecated and ignored: for `qtype = "ipv4"`, set `ipv6 = false` in a [connection rule](#ipv6) instead; A and AAAA records are the default.
