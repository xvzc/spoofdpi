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

What happens to IPv6 traffic in TUN mode depends on the global [`ipv6`](#ipv6) option only.

With `ipv6` off (`ipv6 = false` or `--ipv6=false`), spoofdpi routes no IPv6 traffic into the TUN interface. IPv6 traffic keeps the system's routes and bypasses spoofdpi. When the system has an IPv6 route to the internet, spoofdpi logs a warning at startup: enable `ipv6`, or disable IPv6 on the system, so that no traffic bypasses it.

With `ipv6` on but IPv6 disabled at startup, because no usable IPv6 route was found (see [`ipv6`](#ipv6)), spoofdpi runs as with `ipv6` off. When the system still has an IPv6 route to the internet, spoofdpi logs a warning that IPv6 was disabled and that IPv6 traffic bypasses spoofdpi.

With `ipv6` on, when [`auto-configure-network`](#auto-configure-network) sets up the TUN routes and the system has an IPv6 route to the internet, spoofdpi forwards IPv6 through the TUN interface: it routes global IPv6 addresses (`2000::/3`) into it and connects to the servers on the application's behalf, as it does for IPv4. spoofdpi logs a warning at startup when it starts routing IPv6 into the TUN interface.

On a network with DNS64 and NAT64, such as some mobile networks, applications get a synthesized IPv6 address, such as `64:ff9b::c000:221`, for a site that has only IPv4. At startup, spoofdpi looks up `ipv4only.arpa` through the system's resolver (RFC 7050); when the answer reveals the network's NAT64 prefix, spoofdpi logs it in a `nat64` line and routes that prefix into the TUN interface too, so such sites also go through spoofdpi, which connects to the same address through the network's NAT64. Without DNS64, nothing changes. spoofdpi reads the prefix once, at startup; restart spoofdpi after moving to another network.

The TUN interface gets its own IPv6 address, `fd53:7064::1/128`, on every operating system. Applications choose it as their source address for internet IPv6, while spoofdpi's own connections leave from the address of the physical interface. On Linux, the TUN interface has no link-local address.

With `ipv6` on:

- Applications that support both IP versions, such as browsers and curl, try the addresses of a server with Happy Eyeballs. spoofdpi connects to the server before it completes the application's TCP handshake; when the connection fails, it resets the application's connection, so the application tries its next address.
- Only global IPv6 addresses and those of the NAT64 prefix are forwarded. Link-local, unique local (`fc00::/7`) and multicast addresses keep their normal routes, and spoofdpi drops any that reach the TUN interface.
- Pings to global IPv6 addresses get replies, but spoofdpi sends them itself; a reply does not mean IPv6 works.
- A VPN or overlay network that uses its own IPv6 range, such as a Tailscale tailnet (`fd7a:115c:a1e0::/48`), keeps using its interface (checked on macOS; an exit node is not).
- When the system has no IPv6 route to the internet, spoofdpi adds no IPv6 route. On Linux it also adds none when IPv6 is disabled on the TUN interface. The system has one when it picks a source address for a global IPv6 destination that is not link-local; a unique local address (`fc00::/7`) counts, as on a network that gives hosts only unique local addresses behind NAT66.
- If another interface already uses `fd53:7064::/48`, or a prefix of the egress interface overlaps it, or an IPv6 forwarding prerequisite fails (see below), spoofdpi refuses IPv6 and logs a warning at startup: IPv6 traffic then keeps the system's routes and bypasses spoofdpi.
- If the system refuses the IPv6 route or, on Linux, one of the IPv6 policy rules, or spoofdpi cannot list the IPv6 policy rules or find room for its own, spoofdpi logs a warning and keeps running with IPv4 only; IPv6 traffic then keeps the system's routes and bypasses spoofdpi.
- IPv4 never depends on IPv6. On an IPv6-only network, the IPv6 jobs are required instead (see [IPv6-only Networks](#ipv6-only-networks)).
- Fake packets are sent to IPv6 servers too, through the interface of the IPv6 route (see [`fake-preflight`](tls.md#fake-preflight)).

Per operating system:

- **Linux**: spoofdpi adds IPv6 policy rules and a route to its table, described in [TUN Mode Routing on Linux](#tun-mode-routing-on-linux). It reads the IPv6 prefixes of the egress interface once, at startup. If the uplink is renumbered while spoofdpi runs, restart spoofdpi.
- **FreeBSD**: the FIB set by [`freebsd-fib`](#freebsd-fib) also gets an IPv6 default route, through the physical interface's link-local gateway or, without a gateway, through the interface itself. FIB 0 gets `2000::/3` and the NAT64 prefix into the TUN interface. spoofdpi refuses IPv6 when that FIB already has an IPv6 default route, or when the IPv6 gateway is a global address instead of a link-local one. In a VNET jail, `net.fibs` is per jail: raise it inside the jail; the error message says how.
- **macOS**: spoofdpi gives the utun interface its address and routes `2000::/3` and the NAT64 prefix into it. It adds no IPv6 scoped default route (IPv4 still adds one when it is missing).

TUN mode needs no gateway when the default route goes through a point-to-point interface such as PPP: spoofdpi then routes its own traffic out of that interface directly (see [Egress Interface](#egress-interface)).

In TUN mode, the operating system and the applications resolve names and choose the IP version, so the [`ipv6`](rules.md#rule-fields) of rules and all [DNS settings](dns.md), global and in rules, are ignored. spoofdpi logs this at startup when a rule sets `ipv6` or the DNS settings differ from the defaults.

### TUN Mode Routing on Linux

On Linux, TUN mode leaves the main routing table untouched. It adds its routes to a table of its own, which leads into the TUN interface, and policy rules that send only unmarked traffic into the TUN. spoofdpi sets them up through netlink and runs no `ip` command.

- Traffic that another program marks, such as the tunnel packets of a VPN like `wg-quick`, is not captured and follows the system's rules, so spoofdpi does not circumvent it; this includes any traffic that a firewall or container runtime, such as Docker, marks.
- spoofdpi binds its own sockets to the interface of the route it found at startup and marks them for the same reason, so its traffic follows the main table's routes.
- Traffic from that interface's address also follows the main table's routes, so strict reverse-path filtering, such as NixOS's firewall, keeps accepting the replies to spoofdpi's own connections. With `ipv6` on, this holds for each IPv6 prefix of that interface, link-local excluded, which spoofdpi reads once at startup; restart spoofdpi after the uplink gets a new prefix.
- This relies on the main table keeping its route through that interface: if a VPN or a network manager replaces it while spoofdpi runs, traffic through the TUN stops.
- Routes in the main table more specific than the default route, such as those of the local network, keep working.

- Policy rules that other programs installed before spoofdpi started take precedence. spoofdpi places its rules after the existing ones; when there is no room, it places them before or among them and logs a warning naming those rules.
- A VPN started after spoofdpi takes precedence when it adds policy rules, or routes in the main table more specific than the default route, such as `0.0.0.0/1` and `128.0.0.0/1`. A VPN that only replaces the main table's default route does not: its traffic is still routed into the TUN, where it stops, as described above.
- It needs Linux 4.17 or later and policy routing (`CONFIG_IP_MULTIPLE_TABLES`). It does not need iproute2. On an older kernel, or one without policy routing, spoofdpi fails to start in TUN mode.
- Its rules carry `protocol 213` and its routes `proto 213`, and its table ID is in the range `0x53504400` to `0x535044ff` (1397769216 to 1397769471), which spoofdpi alone uses. The capture rule is `fwmark 0/0xffffffff lookup <table>`: it matches only unmarked traffic.
- With `ipv6` on, the IPv6 capture rule `fwmark 0/0xffffffff lookup <table>` has further `protocol 213` rules at the preferences right below it, so they are evaluated before it: `lookup main suppress_prefixlength 0` at the next lower preference, then one `from <prefix> lookup main` for each IPv6 prefix of the egress interface, link-local excluded, below that. The table holds the route `2000::/3 dev tun-spoofdpi proto 213` and, on a network with NAT64, one for its prefix, such as `64:ff9b::/96 dev tun-spoofdpi proto 213`.

### IPv6 Link-Local Destinations

A link-local IPv6 address (`fe80::/10`) is reachable only through the interface its zone names, as in `fe80::1%en0`.

- In HTTP mode, write the zone in the request target with `%25` for `%` (RFC 6874), for example `CONNECT [fe80::1%25en0]:443`.
- In SOCKS5 mode, an IPv6 address has no zone. Send a zoned address as a domain name instead, for example `fe80::1%en0`. A `CONNECT` to a link-local address without a zone gets the reply "address type not supported" (`0x08`).
- SOCKS5 `UDP ASSOCIATE` drops datagrams to a link-local address, and to any address sent with a zone.

### Egress Interface

When fake packets or TUN mode is enabled, spoofdpi looks up at startup the interface that the system routes the internet through, and logs it in an `egress` line with its address and gateway. spoofdpi always uses the system's route; to send its traffic out of another interface, change the system's routes. The route needs no gateway: a default route through a point-to-point interface, such as PPP, works. If the system has no IPv4 route to the internet but has an IPv6 one, spoofdpi runs on it as an IPv6-only network (see [IPv6-only Networks](#ipv6-only-networks)). If it has neither, fake packets and TUN mode fail to start with the error `no IPv4 or IPv6 route to the internet`, which tells to disable fake packets and use HTTP or SOCKS5 mode to run without them.

spoofdpi does not detect VPNs: it uses the route it finds, whatever the interface is. See [Conflicts with a VPN](#conflicts-with-a-vpn).

### IPv6-only Networks

A network without an IPv4 default route but with an IPv6 one, typically with DNS64 and NAT64, is IPv6-only. spoofdpi detects it at startup, in every mode, and logs a `network` line with `kind=ipv6-only` and the IPv6 egress interface in `egress6`.

- Fake packets and TUN mode work. Fake packets go to IPv6 servers, NAT64 addresses included, and are off for IPv4: the `fake packets` line shows `v4` as `off: no IPv4 route (IPv6-only network)`, and the pinning of the IPv6 egress in `pinned`.
- The IPv6 fake packet sender must open: when it fails, spoofdpi fails to start, as it does for the IPv4 one on a network with IPv4. When the IPv6 packets cannot be captured, spoofdpi logs an error and runs with fake packets off for IPv6, as it does for any IP version on any network (see [`syn-ack-timeout`](tls.md#syn-ack-timeout)).
- In TUN mode, spoofdpi adds no IPv4 address, route or rule. The TUN interface is only brought up. The IPv6 setup of [IPv6 in TUN Mode](#ipv6-in-tun-mode) is required, except that on Linux the TUN may keep its link-local address: when a step fails, or IPv6 would be refused, spoofdpi fails to start instead of running with IPv4 only.
- At startup, spoofdpi looks up `ipv4only.arpa` (RFC 7050) to find the network's NAT64 prefix, and logs it in a `nat64` line, such as `prefix=64:ff9b::/96 source=ipv4only.arpa`. The `nat64` lines list the prefixes used for translation and rules; TUN mode routes into the TUN interface only those that do not overlap its unique local address range. Without one, it warns `no NAT64 prefix found (ipv4only.arpa); IPv4-only destinations are unreachable`, and, when the [`dns-addr`](dns.md#addr) of the `udp` mode is an IPv4 address, tells to set `--dns-addr [2001:4860:4860::8888]:53` or `--dns-mode system`. spoofdpi reads the prefix once, at startup; restart spoofdpi after moving to another network.
- In `http` and `socks5` mode, with a NAT64 prefix, spoofdpi reaches IPv4-only sites through NAT64 with any [`dns-mode`](dns.md#mode): it synthesizes the NAT64 addresses of names that have only IPv4 addresses (see [DNS on IPv6-only Networks](dns.md#dns-on-ipv6-only-networks)), and connects to an IPv4 literal, such as `CONNECT 1.2.3.4:443`, a SOCKS5 IPv4 address or a SOCKS5 `UDP ASSOCIATE` datagram to `8.8.8.8:53`, at its NAT64 address, such as `64:ff9b::102:304`. A SOCKS5 client gets its replies from the IPv4 address it sent to. With the well-known prefix `64:ff9b::/96`, only global IPv4 addresses are translated (RFC 6052): private, shared (`100.64.0.0/10`), documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), benchmarking (`198.18.0.0/15`), loopback, link-local and other reserved addresses are connected to as they are, and names that resolve only to them fail. A network-specific prefix translates all but loopback, link-local, multicast, broadcast and unspecified addresses.
- On an IPv6-only network, a rule for an IPv4 range in its `cidrs` also matches the NAT64 addresses of that range (see [Rule Selection](rules.md#rule-selection)), and a rule with `ipv6 = false` keeps NAT64 addresses, as they stand for IPv4 ones.
- Applications that only speak IPv4, or connect to IPv4 literals without going through the proxy, fail as they do without spoofdpi unless the operating system translates their traffic itself, with a CLAT (464XLAT). In TUN mode, spoofdpi adds no IPv4 address, route or rule, so such connections fail at the system for want of an IPv4 route, as they do without spoofdpi.
- spoofdpi needs IPv6 here. With `ipv6 = false` or `--ipv6=false`, fake packets and TUN mode fail to start with the error `IPv6-only network detected (no IPv4 default route); spoofdpi needs IPv6 here: remove ipv6 = false / --ipv6=false`. The `http` and `socks5` modes without fake packets run with a warning: names resolve to IPv4 addresses only, which are reached through NAT64 when a NAT64 prefix was found, else not at all.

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

Set `ipv6 = false` to not use IPv6.

With IPv6 on, DNS lookups ask for both A and AAAA records; without it, for A records only (see [Record Types](dns.md#record-types)).

A [rule](rules.md#rule-fields) can set its own `ipv6`; a rule that does not set it follows this option. TUN mode follows this option only (see [IPv6 in TUN Mode](#ipv6-in-tun-mode)).

With this option off, only DNS and the IPv6 handling are off: an IPv6 literal requested through the HTTP or SOCKS5 proxy, such as `[2001:db8::1]`, is still connected to. To keep a site on IPv4, set `ipv6 = false` in its rule (see [IPv6](rules.md#ipv6)).

When IPv6 is enabled, by this option or, outside TUN mode, by a rule that sets `ipv6 = true`, spoofdpi looks up the IPv6 route to the internet at startup, in every mode, and logs its interface. The route needs no gateway. Fake packets are then sent to IPv6 servers too, in every mode; in TUN mode, to the IPv6 servers it forwards to (see [`fake-preflight`](tls.md#fake-preflight)).

When spoofdpi finds no usable IPv6 route (the system has none, or the routing table cannot be read), it logs a warning and runs with IPv4 only, as if this option and every rule's `ipv6` were off, even though the option is on by default: DNS lookups ask for A records only, TUN mode routes no IPv6 into the TUN interface, and `ipv6 = true` in a rule has no effect. A rule with `ipv6 = false` still keeps its site on IPv4.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --ipv6=false
```

Write `--ipv6=false` with the `=`: `--ipv6 false` does not turn it off. Plain `--ipv6` sets it to `true`.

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

In `tun` mode, spoofdpi exits with an error when it fails to set up the network config, since no traffic reaches the TUN interface without it. In `http` and `socks5` modes, it logs the error and keeps running.

spoofdpi undoes what it set up when it shuts down. It keeps no state file for this: the old `/tmp/spoofdpi.*.state` files are never read. If one is still there, spoofdpi warns at startup that it is no longer used; delete it and do not run the commands in it. If spoofdpi does not exit cleanly, the next start removes what it left (see [Leftovers After a Crash](#leftovers-after-a-crash)).

!!! important
    In `http` and `socks5` modes, setting the system proxy is currently only supported on **macOS**. In `tun` mode, this option sets up the routing into the TUN interface on Linux, macOS and FreeBSD.

On macOS, the system proxy is a proxy auto-configuration (PAC) URL that spoofdpi serves at `/spoofdpi.pac` on `127.0.0.1`. spoofdpi does not turn on automatic proxy discovery (WPAD).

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

The `gateway` option (`--gateway`, and `gateway` in `[app]`) is deprecated. It is ignored with a warning: spoofdpi uses the system's route to the internet (see [Egress Interface](#egress-interface)). To send spoofdpi's traffic out of another interface, change the system's routes instead.

---

## `freebsd-fib`

`type: integer`

### Description

Specifies the FIB (Forwarding Information Base) that spoofdpi's own traffic uses. `(default: none)`

This option is only applicable on **FreeBSD** systems when using TUN mode, and it is **required** there: spoofdpi does not start without it. Valid range is 1 to `net.fibs` minus 1, and at most 15.

Use a FIB that only spoofdpi uses, not one that jails or services started with `setfib` use. spoofdpi fails to start when the FIB has an IPv4 default route, or a static route to the subnet of the physical interface; on an IPv6-only network it adds no IPv4 route and checks neither. With [`ipv6`](#ipv6) on, spoofdpi also adds an IPv6 default route to this FIB (see [IPv6 in TUN Mode](#ipv6-in-tun-mode)), and refuses IPv6 when the FIB already has one.

It has no effect in other modes or on other operating systems; there it is only checked to be in the range 1 to 15. A config that omitted it on FreeBSD now fails at startup with `'freebsd-fib' is required in tun mode on FreeBSD`: add the option.

A system with one FIB (`net.fibs=1`) has none to give. Add FIBs with `sysctl net.fibs=2`, or set `net.fibs="2"` in `/boot/loader.conf` to keep them across reboots.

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

spoofdpi undoes its network configuration from memory when it shuts down. When a run does not exit cleanly, for example after a crash or `kill -9`, it can leave routes, rules or a system proxy behind. At every start, in every mode, spoofdpi removes what such a run left, and only the items that it tagged and that have the exact shape it adds. Anything else that looks like its own, it reports with a warning. The command to remove it by hand is in the `manual_command` field of the warning. Cleanup never stops spoofdpi from starting.

spoofdpi does not remove what a running spoofdpi uses: in TUN mode it checks for the running instance's TUN interface or routes, and on macOS it probes the PAC server of the system proxy.

The commands below need root.

**Linux**

- spoofdpi removes the tagged capture rule, the rules of its block, and the tagged routes of its table. It removes nothing while `tun-spoofdpi` exists.
- It warns about a persistent `tun-spoofdpi` interface, which outlives the process that made it.
- It only reports rules without a tag that older builds added, and the source routing rules (`from <IP> lookup N`, N within 200-250) that v1.6.0 and earlier added, as they can be your own. Remove them by hand.

spoofdpi's own items are removed with commands of this form:

```console
$ ip rule del pref <N> fwmark 0/0xffffffff lookup <T> protocol 213
$ ip route del default table <T> proto 213
$ ip -6 route del 2000::/3 table <T> proto 213
$ ip -6 route del 64:ff9b::/96 table <T> proto 213
$ ip -6 rule del pref <N> fwmark 0/0xffffffff lookup <T> protocol 213
$ ip -6 rule del pref <N> lookup main suppress_prefixlength 0 protocol 213
$ ip -6 rule del pref <N> from <prefix> lookup main protocol 213
```

For v1.6.0 and earlier, the commands are plain, for example the following, where the last one removes the host route to the gateway in the main table:

```console
$ ip rule del pref <pref> from <IP> lookup <table>
$ ip route del default via <gateway> table <table> proto 3
$ ip route del <gateway>/32 table main proto 3
```

**FreeBSD**

- spoofdpi removes the tagged routes of the FIB set by [`freebsd-fib`](#freebsd-fib), and a closed `tun-spoofdpi` interface with its tagged routes in the main FIB.
- Tagged routes in other FIBs are only reported, with the hint to start spoofdpi once with that FIB in `freebsd-fib`.
- FIBs above 15 cannot be set in `freebsd-fib`, so clean them by hand.
- Remove what it reports by hand, for example:

```console
$ route -n delete default <gateway> -fib <N>
$ route -n delete -inet6 default fe80::1%<interface> -fib <N>
$ route -n delete -inet6 2000::/3
$ route -n delete -inet6 64:ff9b::/96
$ ifconfig tun-spoofdpi destroy
```

**macOS**

- The utun interface of TUN mode, with its IPv6 address and routes, goes away with the process; there is nothing to remove.
- spoofdpi removes a tagged scoped default route that an earlier run left, only when it is the only scoped default route of its interface. At shutdown, it removes its own scoped default route only while it is still spoofdpi's. It adds none when the egress interface already has one.
- After a crash in `http` or `socks5` mode, it turns off an enabled spoofdpi PAC URL (also the older `/proxy.pac`) only when the server at that URL refuses connections. A live spoofdpi PAC server is left alone and logged at INFO. It warns only when the state is unclear: another server answers on the port, the server does not answer in time, or the answer has no spoofdpi marker. Remove what it reports by hand, for example:

```console
$ route -n delete -ifscope <interface> default <gateway>
$ networksetup -setautoproxystate "<service>" off
```

### Conflicts with a VPN

spoofdpi does not detect VPNs. Running it together with a VPN may not work as expected: fake packets that go into the VPN's tunnel do not reach the censor and may break connections, and in TUN mode the VPN and spoofdpi both change the routing, so traffic may bypass the TUN or stop, and TUN mode may fail to start, for example with "file exists".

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
