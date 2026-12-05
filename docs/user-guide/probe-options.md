# Probe Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--url` | - | Site to probe: a host name or IPv4 address, without scheme, port or path. Repeatable; at least one is required. |
| `--max-ttl` | `32` | Highest TTL to try, from 1 to 255. |
| `--timeout` | `2s` | Timeout of each connection attempt, each wait for a UDP answer, and each wait for an answer in the DPI checks. |
| `--config` | - | spoofdpi config file to read the `[dns]` section from. Also read from `$SPOOFDPI_CONFIG`. |
| `--clean` | `false` | Reads no config file. |
| `--dns-addr` | - | As for the server. See [DNS](dns.md). |
| `--dns-mode` | - | As for the server. |
| `--dns-https-url` | - | As for the server. |
| `--dns-timeout` | - | As for the server. |

## Targets

`--url` is a host name or IPv4 address, without scheme, port or path. Only IPv4 is probed. Targets are probed in parallel, except those that share an address.

## DNS

Host names are resolved with the `[dns]` section of the config file `spoofdpi serve` would load: the file given with `--config` or `$SPOOFDPI_CONFIG`, or otherwise the first file found in the [default locations](overview.md#config-file-path). `--clean` reads no config file. The `--dns-*` options override the file.

- The rest of the config file, including `[[rules]]`, is not read, so DNS settings of a rule do not apply. Use the `--dns-*` options, or an IP address in `--url`, to probe the address a rule resolves to.
- The first IPv4 address of a host is probed and shown next to the URL.
