# Overview

Configure spoofdpi with a TOML file, command-line flags, or both.

## Commands

| Command | Description |
| :--- | :--- |
| `spoofdpi serve` | Runs the server. See [Serve](serve.md). |
| `spoofdpi livetest` | Tests DPI bypass options against real sites. See [Live Test](livetest.md). |
| `spoofdpi probe` | Measures hop counts to sites, how a DPI blocks them and whether fake packets fool it, and how the servers handle fake packets. See [Probe](probe.md). |

Without a command, spoofdpi runs `serve`, so `spoofdpi --desync-tls-split-disorder` and
`spoofdpi serve --desync-tls-split-disorder` are equivalent. `spoofdpi --help` lists the
commands, and `spoofdpi <command> --help` shows the options of a command.

## Configuration Priority

Command-line flags override the config file, for example
`--listen-addr 127.0.0.1:9090` overrides `listen-addr` in the file. Rules given with
`--desync-rule`, `--dns-rule` and `--conn-rule` are added after the rules of the file
(see [Per-Site Rules](rules.md)).

## Config File Path

If a specific path is not provided via a `--config` flag, spoofdpi will search for `spoofdpi.toml` in the following locations in order, applying only the first file found:

- `$SPOOFDPI_CONFIG` environment variable
- `/etc/spoofdpi.toml`
- `$XDG_CONFIG_HOME/spoofdpi/spoofdpi.toml`
- `$HOME/.config/spoofdpi/spoofdpi.toml`

## Options

Options by section:

| Category | Description |
| :--- | :--- |
| **[App](app.md)** | Application-level options (mode, address, logging, etc.) (`[app]`). |
| **[Connection](connection.md)** | Timeouts and IP families (`[conn]`). |
| **[DNS](dns.md)** | DNS resolution options (`[dns]`). |
| **[Desync](desync.md)** | TLS, QUIC and UDP packet manipulation, fake TTL and `safe-sni` (`[desync]`). |
| **[Per-Site Rules](rules.md)** | Per-domain and per-IP-range settings (`[[dns.rules]]`, `[[conn.rules]]`, `[[desync.rules]]`). |

## Example

These are equivalent:

### Method 1: Using Command-Line Flags

```console
$ spoofdpi --app-mode socks5 --dns-mode https --desync-tls-split-disorder
```

### Method 2: Using a TOML Config File

Place the settings in your `spoofdpi.toml` file:

```toml
[app]
mode = "socks5"

[dns]
mode = "https"

[desync]
tls-split-disorder = true
```

Then run `spoofdpi`.

```console
$ spoofdpi
```
