# Per-Site Rules

Rules give specific domains or IP ranges their own DNS, connection and desync settings.
Each of these sections has its own rule array, whose rules override the section's
settings for the traffic they match. Rules are written in the config file, or given on
the [command line](#rules-on-the-command-line).

## Rule Arrays

| Array | Flag | `domains` matches | `cidrs` matches | Settings |
| :--- | :--- | :--- | :--- | :--- |
| `[[dns.rules]]` | `--dns-rule` | Requested name | Not allowed | [DNS](#dns-rules) |
| `[[conn.rules]]` | `--conn-rule` | Requested name | Address | [Connection](#connection-rules) |
| `[[desync.rules]]` | `--desync-rule` | TLS or QUIC server name, else the requested name | Address | [Desync](#desync-rules) |

Each rule has these fields, plus the settings of its array:

| Field | Type | Description |
| :--- | :--- | :--- |
| `name` | String | A descriptive name for the rule. Optional. |
| `match` | Table | The domains and IP ranges the rule applies to. Required. See [Match Criteria](#match-criteria-match). |

A setting that no matching rule sets follows the section's global value.

```toml
[desync]
tls-fake-preflight = 2

[[desync.rules]]
name = "example.com"
match = { domains = ["example.com", "*.example.com"] }
tls-split-disorder = true  # tls-fake-preflight stays 2
```

## Rules on the Command Line

`--desync-rule`, `--dns-rule` and `--conn-rule` each add one rule to their array. The
value is the inside of a TOML inline table, on one line: the rule's keys, separated by
commas, with `match` as a dotted key or an inline table. Repeat the flag to add more
rules.

```console
$ spoofdpi \
    --desync-rule 'name="example", match.domains=["*.example.com"], tls-fake-preflight=2' \
    --conn-rule 'match.cidrs=["10.0.0.0/8"], ip-families=["ipv4"]'
```

The rules of the flags come after the rules of the config file.

## Match Criteria (`match`)

You can specify a `domains` list, a `cidrs` list, or both; at least one is required.

| Field     | Type   | Description                                                                 |
| :-------- | :----- | :-------------------------------------------------------------------------- |
| `domains` | Array  | List of domain patterns, such as `["example.com", "*.example.com"]`.        |
| `cidrs`   | Array  | List of IP ranges in CIDR notation (e.g., `["10.0.0.0/8"]`).               |

A domain pattern is a domain name whose labels may be `*`, which matches one label, or
`**`, which matches any number of labels, none included. A leftmost `*` also matches no
label, so `*.example.com` matches `example.com` too. Labels may hold letters, digits,
`-` and `_`.

A name matches a `cidrs` rule if any of its addresses is in `cidrs`. A destination given
as an IP address has no requested name: `domains` match it only through the server name
of its TLS or QUIC handshake, for desync rules.

On an IPv6-only network with NAT64, a NAT64 address, such as one in `64:ff9b::/96`, is
matched by the IPv4 address it embeds: write the IPv4 range in `cidrs`, such as
`0.0.0.0/0` for every destination reached through NAT64.

### File-based match lists

Both `domains` and `cidrs` accept items with a `file:` prefix. The path after the prefix is read line by line, and each non-empty, non-comment line is treated as an additional item.

```toml
[[desync.rules]]
name = "streaming"
match = { domains = ["file:assets/streaming-domains.txt", "*.youtube.com"] }
tls-fake-preflight = 5
```

**Path resolution**

| Prefix / form         | Resolved against            |
| :-------------------- | :-------------------------- |
| Relative path         | Directory of the config file; the working directory for a rule of a flag |
| Absolute path (`/…`)  | Used as-is                  |
| `~/…`                 | User home directory          |
| `$VAR/…`              | Environment variable         |

**File format rules**

- Lines beginning with `#` are treated as comments and ignored.
- Blank lines are ignored.

```text
# assets/streaming-domains.txt
*.netflix.com
*.nflxvideo.net
# add more below
```

## Rule Selection

Each array is matched on its own. Within an array, every rule that matches the traffic
applies, option by option: an option that several matching rules set takes the value
of the most specific of them. Specificity is decided by the pattern that matched:

- Any domain pattern is more specific than any CIDR.
- Domain patterns are compared label by label from the right. At the first label where
  they differ, a literal label is more specific than the end of the pattern, which is
  more specific than `*`, which is more specific than `**`. So `www.example.com` is
  more specific than `example.com`, which is more specific than `*.example.com`, which
  is more specific than `**.example.com`.
- A CIDR with a longer prefix is more specific. An IPv4 `/N` counts as an IPv6
  `/(N+96)`.

Of equally specific rules, the later one wins. The rules of the
[command-line flags](#rules-on-the-command-line) come after those of the config file,
so a flag's rule wins over an equally specific rule of the file, but not over a more
specific one.

```toml
[[desync.rules]]
name = "every example.com site"
match = { domains = ["*.example.com"] }
tls-fake-preflight = 2
tls-split = "mode=chunk"

[[desync.rules]]
name = "www"
match = { domains = ["www.example.com"] }
tls-fake-preflight = 0  # tls-split stays "mode=chunk" for www.example.com
```

When no rule of an array matches, the section's global settings apply.

In TUN mode, there is no requested name: rules match the destination address and the
TLS or QUIC server name. Some settings are ignored in TUN mode (see
[IP Families in TUN Mode](app.md#ip-families-in-tun-mode)).

## DNS Rules

`[[dns.rules]]` entries take the [DNS](dns.md) settings.

| Field       | Type   | Description                                      |
| :---------- | :----- | :----------------------------------------------- |
| `mode`      | String | Resolver to use: `"udp"`, `"https"` (DoH), or `"system"`. |
| `addr`      | String | Custom upstream server (e.g., `8.8.8.8:53`).     |
| `https-url` | String | Custom DoH URL (e.g., `https://dns.google/dns-query`). |
| `timeout`   | Int    | Milliseconds to wait for each DNS lookup.        |

For the record types, see [IP Families](#ip-families).

## Connection Rules

`[[conn.rules]]` entries take the [Connection](connection.md) settings.

| Field              | Type  | Description                                                   |
| :----------------- | :---- | :------------------------------------------------------------ |
| `tcp-timeout`      | Int   | Milliseconds to wait for TCP connections.                     |
| `udp-idle-timeout` | Int   | Milliseconds a UDP connection may stay idle before it closes. |
| `ip-families`      | Array | Overrides the global [`ip-families`](connection.md#ip-families). See [IP Families](#ip-families). |

### IP Families

A connection rule's `ip-families`, its own or the global one it follows, decides the
[record types](dns.md#record-types) that a name matching its `domains` is looked up
with, and the addresses that connections use. To keep a site on IPv4, set
`ip-families = ["ipv4"]` in its rule:

```toml
[[conn.rules]]
name = "ipv4 only"
match = { domains = ["example.com", "*.example.com"] }
ip-families = ["ipv4"]
```

## Desync Rules

`[[desync.rules]]` entries take the keys of [`[desync]`](desync.md): `safe-sni`, the
`fake-ttl-*` keys, and the `tls-*`, `quic-*` and `udp-*` keys. A rule must set at least
one of them.

A rule applies to the kinds of traffic whose keys it sets:

| Traffic | Rules that apply | Keys that apply |
| :--- | :--- | :--- |
| TLS | Those that set a `tls-*` key, a `fake-ttl-*` key or `safe-sni` | `tls-*`, `fake-ttl-*`, `safe-sni` |
| QUIC | Those that set a `quic-*` key, a `fake-ttl-*` key or `safe-sni` | `quic-*`, `fake-ttl-*`, `safe-sni` |
| Other UDP | Those that set a `udp-*` key or a `fake-ttl-*` key | `udp-*`, `fake-ttl-*` |

So a rule's `fake-ttl-*` keys apply to its TLS, QUIC and UDP traffic alike.

For each kind, the skip option (`tls-skip`, `quic-skip`, `udp-skip`) is `false` when a
matching rule sets another key of that kind and no matching rule sets the skip. With a
global `tls-skip = true`, for example, rules that set `tls-*` keys turn the bypass on
for the sites they match only.

## Example

```toml
# Specific DPI bypass settings for YouTube
[[desync.rules]]
name = "youtube"
match = { domains = ["*.youtube.com"] }
tls-split-disorder = true
tls-fake-preflight = 7

# No DPI bypass for the local network
[[desync.rules]]
name = "skip local"
match = { cidrs = ["192.168.0.0/24"] }
tls-skip = true
udp-skip = true
quic-skip = true

# Fakes that expire earlier, and no UDP bypass, for one site
[[desync.rules]]
name = "tune fakes"
match = { domains = ["*.example.com"] }
fake-ttl-offset = -1
tls-fake-preflight = 2
udp-skip = true

# DNS over HTTPS for one site
[[dns.rules]]
name = "doh"
match = { domains = ["*.example.org"] }
mode = "https"
```
