# Probe Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--host` | - | Site to probe, as `[https://\|quic://]host[:port]`: a host name or IPv4 address, with port `443` by default. See [Targets](#targets). Repeatable; at least one is required. |
| `--max-ttl` | `32` | Highest TTL to try, from 1 to 255. |
| `--timeout` | `2s` | Timeout of each connection attempt, each wait for a UDP answer, and each wait for an answer in the DPI checks. |
| `--safe-sni` | picked at start | A server name that is not blocked, carried by the fake QUIC Initials and fake ClientHellos. Without it, probe picks one as [spoofdpi does](desync.md#safe-sni) and prints it after the `dns` line. |
| `--try-recommended` | off | After the report, run [`spoofdpi livetest`](livetest.md) with the [recommended rules](probe.md#recommended-cases), each against the sites that recommended it, with livetest's defaults and the same safe-sni name. |
| `--dns-addr` | - | As for the server. See [DNS](dns.md). |
| `--dns-mode` | - | As for the server. |
| `--dns-https-url` | - | As for the server. |
| `--dns-timeout` | - | As for the server. |

## Targets

`--host` is a host name or IPv4 address, with an optional port, such as `example.org:8443`. The port is `443` by default, and every check of the target uses it, over TCP and UDP. Only IPv4 is probed. Targets are probed in parallel, except those that share an address.

A scheme chooses which checks a target gets. Both hop counts are measured for every target.

| `--host` | Checks |
| :--- | :--- |
| `HOST[:PORT]` | The TLS checks of the `https` section and the QUIC checks of the `quic` section. |
| `https://HOST[:PORT]` | The TLS checks only. The `quic` section shows only `hops(udp)`. |
| `quic://HOST[:PORT]` | The QUIC checks only. The `https` section shows only `hops(tcp)`. |

Giving a site as both `https://HOST` and `quic://HOST` makes one target with both, as `HOST` does.

## DNS

Host names are resolved with the `--dns-*` options, with the same defaults as for the server.

- The config file is not read. Use the `--dns-*` options, or an IP address in `--host`, to probe the address a rule resolves to.
- The first IPv4 address of a host is probed and shown next to the host.
