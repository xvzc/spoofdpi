# Overview

Configure spoofdpi with a TOML file, command-line flags, or both.

## Commands

| Command | Description |
| :--- | :--- |
| `spoofdpi serve` | Runs the server. See [Serve](serve.md). |
| `spoofdpi livetest` | Tests DPI bypass options against real sites. See [Live Test](livetest.md). |
| `spoofdpi probe` | Measures hop counts to sites, how a DPI blocks them and whether fake packets fool it, and how the servers handle fake packets. See [Probe](probe.md). |

Without a command, spoofdpi runs `serve`, so `spoofdpi --desync-tls-disorder` and `spoofdpi serve --desync-tls-disorder` are equivalent. `spoofdpi --help` lists the commands, and `spoofdpi <command> --help` shows the options of a command.

## Configuration Priority

Command-line flags override the config file, for example `--listen-addr :9090` overrides `listen-addr` in the file.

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
| **[App](app.md)** | Application-level options (mode, address, logging, etc.). |
| **[Connection](connection.md)** | Connection timeout settings. |
| **[DNS](dns.md)** | DNS resolution options. |
| **[Desync](desync.md)** | TTL of fake packets. |
| **[TLS](tls.md)** | TLS packet manipulation options (`[desync.tls]`). |
| **[UDP](udp.md)** | UDP packet manipulation options (`[desync.udp]`). |
| **[QUIC](quic.md)** | QUIC packet manipulation options (`[desync.quic]`). |
| **[Rules](rules.md)** | Per-domain and per-IP-range settings (`[[dns.rules]]`, `[[connection.rules]]`, `[[desync.*.rules]]`). |

## Example

These are equivalent:

### Method 1: Using Command-Line Flags

```console
$ spoofdpi --app-mode socks5 --dns-mode https --desync-tls-disorder
```

### Method 2: Using a TOML Config File

Place the settings in your `spoofdpi.toml` file:

```toml
[app]
mode = "socks5"

[dns]
mode = "https"

[desync.tls]
disorder = true
```

Then run `spoofdpi`.

```console
$ spoofdpi
```
