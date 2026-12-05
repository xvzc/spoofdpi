# App Configuration

Application-level settings including mode, logging, and system integration.

## `app-mode`

`type: string`

### Description

Specifies the proxy mode. `(default: "http")`

### Allowed Values

- `http`: HTTP proxy mode
- `socks5`: SOCKS5 proxy mode
- `tun`: TUN interface mode (transparent proxy)

!!! warning
    **SOCKS5** and **TUN** modes are currently Experimental. You might encounter unexpected behaviors or bugs. Feedback and bug reports are highly appreciated!

### IPv6 in TUN Mode

With `ipv6` on and an IPv6 route to the internet, TUN mode also captures global IPv6 (`2000::/3`) and, on a DNS64/NAT64 network, the NAT64 prefix. Otherwise IPv6 bypasses spoofdpi. When the system has an IPv6 route to the internet, keep `ipv6` on, or disable IPv6 on the system, so that no traffic bypasses spoofdpi.

In TUN mode, the operating system and the applications resolve names and choose the IP version, so the [`ipv6`](rules.md#rule-fields) of rules and all [DNS settings](dns.md), global and in rules, are ignored.

### TUN Mode Routing on Linux

On Linux, TUN mode needs Linux 4.17 or later with policy routing (`CONFIG_IP_MULTIPLE_TABLES`). It leaves the main routing table alone. Traffic another program marks, such as a VPN's tunnel packets, is not captured. A VPN started after spoofdpi that only replaces the default route stops traffic; see [Conflicts with a VPN](#conflicts-with-a-vpn).

### IPv6 Link-Local Destinations

To reach a link-local address, include its zone: in HTTP mode `[fe80::1%25en0]`; in SOCKS5 mode send `fe80::1%en0` as a domain name.

### Egress Interface

Fake packets and TUN mode use the system's route to the internet, over IPv4 or IPv6, and need one to start. To use another interface, change the system's routes. The route needs no gateway: a default route through a point-to-point interface, such as PPP, works.

### IPv6-only Networks

On an IPv6-only network, spoofdpi works in every mode; with DNS64/NAT64 it reaches IPv4-only sites through NAT64, without it they are unreachable. Keep [`ipv6`](#ipv6) on. Without NAT64 and with [`dns-mode`](dns.md#mode) `udp`, set an IPv6 DNS server, such as `--dns-addr [2001:4860:4860::8888]:53`, or use `--dns-mode system`. Restart spoofdpi after changing networks.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --app-mode socks5
```

**TOML Config**
```toml
[app]
mode = "socks5"
```

---

## `listen-addr`

`type: <ip:port>`

### Description

Specifies the IP address and port to listen on. `(default: 127.0.0.1:8080 for http, 127.0.0.1:1080 for socks5)`

If you want to run spoofdpi remotely (e.g., on a physically separated machine), set the IP part to `0.0.0.0`. Otherwise, it is recommended to leave this option as default for security.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --listen-addr "0.0.0.0:8080"
```

**TOML Config**
```toml
[app]
listen-addr = "0.0.0.0:8080"
```

---

## `ipv6`

`type: boolean`

### Description

Uses IPv6 when the system has an IPv6 route to the internet. `(default: true)`

With IPv6 on, DNS lookups ask for A and AAAA records; without it, for A records only (see [Record Types](dns.md#record-types)). Fake packets are sent to IPv6 servers too.

A [rule](rules.md#rule-fields) can set its own `ipv6`; a rule that does not set it follows this option. TUN mode follows only this global option (see [IPv6 in TUN Mode](#ipv6-in-tun-mode)).

With this option off, an IPv6 literal requested through the HTTP or SOCKS5 proxy, such as `[2001:db8::1]`, is still connected to. To keep a site on IPv4, set `ipv6 = false` in its rule (see [IPv6](rules.md#ipv6)).

If no IPv6 route to the internet is found at startup, spoofdpi uses IPv4 only.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --ipv6=false
```

Write `--ipv6=false` with the `=`. Plain `--ipv6` sets it to `true`.

**TOML Config**
```toml
[app]
ipv6 = false
```

---

## `log-level`

`type: string`

### Description

Specifies the logging verbosity.

Available values are `debug`, `trace`, `info`, `warn`, `error`, and `disabled`. `(default: "info")`

### Usage

**Command-Line Flag**
```console
$ spoofdpi --log-level trace
```

**TOML Config**
```toml
[app]
log-level = "trace"
```

---

## `no-tui`

`type: boolean`

### Description

Disables the TUI and runs in headless mode. When set, the ASCII art banner is also suppressed. `(default: false)`

### Usage

**Command-Line Flag**
```console
$ spoofdpi --no-tui
```

**TOML Config**
```toml
[app]
no-tui = true
```

---

## `auto-configure-network`

`type: boolean`

### Description

Specifies whether to automatically set up the system-wide proxy configuration. `(default: false)`

The system proxy points at the address in [`listen-addr`](#listen-addr). When that address is `0.0.0.0` or `[::]`, it points at `127.0.0.1` instead, on the same port.

TUN mode requires this option: without it, no traffic reaches the TUN interface.

spoofdpi undoes its changes when it exits. Old `/tmp/spoofdpi.*.state` files are no longer used; delete them.

!!! important
    In `http` and `socks5` modes, setting the system proxy is currently only supported on **macOS**. In `tun` mode, this option sets up the routing into the TUN interface on Linux, macOS and FreeBSD.

On macOS, the system proxy is a proxy auto-configuration (PAC) URL that spoofdpi serves at `/spoofdpi.pac` on `127.0.0.1`.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --auto-configure-network
```

**TOML Config**
```toml
[app]
auto-configure-network = true
```

---

## `config`

`type: string`

### Description

Specifies the path to a custom `TOML` config file. `(default: none)`

If this option is set, spoofdpi will not search the default directories.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --config ~/spoofdpi.toml
```

**TOML Config**
```toml
# This option is not available in TOML config
```

---

## `clean`

`type: boolean`

### Description

Specifies whether to ignore all configuration files and run with default settings. `(default: false)`

### Usage

**Command-Line Flag**
```console
$ spoofdpi --clean
```

**TOML Config**
```toml
# This option is not available in TOML config
```

---

## `gateway`

The `gateway` option (`--gateway`, and `gateway` in `[app]`) is deprecated and ignored. spoofdpi uses the system's route to the internet (see [Egress Interface](#egress-interface)).

---

## `freebsd-fib`

`type: integer`

### Description

Specifies the FIB (Forwarding Information Base) that spoofdpi's own traffic uses. `(default: none)`

It is **required** in TUN mode on **FreeBSD**, and has no effect in other modes or on other operating systems. Valid values are 1 to `net.fibs` minus 1, and at most 15.

Use a FIB that only spoofdpi uses, with no default route and no static route to the subnet of the physical interface. With [`ipv6`](#ipv6) on, the FIB must have no IPv6 default route either. IPv6 is captured only when the IPv6 default gateway is link-local, or there is none.

A system with one FIB (`net.fibs=1`) has none to give. Add FIBs with `sysctl net.fibs=2`, or set `net.fibs="2"` in `/boot/loader.conf` to keep them across reboots. In a VNET jail, set `net.fibs` inside the jail.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --freebsd-fib 3
```

**TOML Config**
```toml
[app]
freebsd-fib = 3
```

---

## Leftovers After a Crash

If spoofdpi does not exit cleanly, for example after a crash or `kill -9`, it can leave routes, rules or a system proxy behind. At its next start, spoofdpi removes the ones it tagged as its own. Remove anything else by hand, as root:

- **macOS**: turn off a leftover system proxy with `networksetup -setautoproxystate "<service>" off`, and remove a leftover route with `route -n delete -ifscope <interface> default <gateway>`.
- **Linux**: delete a leftover `tun-spoofdpi` interface with `ip link delete tun-spoofdpi`, then start spoofdpi once.
- **FreeBSD**: start spoofdpi once with the FIB in [`freebsd-fib`](#freebsd-fib), or run `route -n delete default <gateway> -fib <N>` and `ifconfig tun-spoofdpi destroy`.

spoofdpi v1.6.0 and earlier left source routing rules (`from <IP> lookup <table>`, with a table from 200 to 250) and routes on Linux. Remove them by hand, for example:

```console
$ ip rule del pref <pref> from <IP> lookup <table>
$ ip route del default via <gateway> table <table> proto 3
$ ip route del <gateway>/32 table main proto 3
```

### Conflicts with a VPN

spoofdpi does not detect VPNs. Running both can misroute fake packets and TUN traffic.

If the routing gets into a bad state while both run:

1. Stop spoofdpi. It removes the routes and rules it added. If it did not exit cleanly, start and stop it once: it removes what it left at every start.
2. Turn the VPN off and on again, so it sets up its routes again.
3. Start spoofdpi again if you need it, with the VPN off.

---

## `version`

`type: boolean`

### Description

Prints the version string and exits. `(default: false)`

### Usage

**Command-Line Flag**
```console
$ spoofdpi --version
```

**TOML Config**
```toml
# This option is not available in TOML config
```
