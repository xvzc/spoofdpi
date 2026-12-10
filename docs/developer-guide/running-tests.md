# Running Tests

This document describes how to run the tests in spoofdpi, from the unit tests to the root-privileged and end-to-end tests. For how to write tests, see [Writing Test Code](writing-tests.md).

## Make Targets

| Target | Runs | Needs root |
| --- | --- | --- |
| `make test` | Unit and network tests, as in CI (same as `make test-network`) | no |
| `make test-unit` | Tests without a build tag | no |
| `make test-network` | Unit tests and the tests tagged `network` | no |
| `make test-root` | [Root-privileged tests](#root-privileged-tests) | yes |
| `make test-e2e` | Builds spoofdpi, then runs the [end-to-end tests](#end-to-end-tests) | yes |
| `make test-e2e-proxy` | Builds spoofdpi, then runs the [proxy mode test](#proxy-mode-test) alone | no |
| `make test-all` | `test`, `test-root`, and `test-e2e`, in that order | yes |

Pass extra `go test` flags with `ARGS`, such as `make test ARGS="-run TestFoo"`, and end-to-end flags with `E2E_ARGS`, such as `make test-e2e E2E_ARGS="-url https://example.org/"`, and spoofdpi options for every end-to-end run with `APP_ARGS`, such as `make test-e2e APP_ARGS="--desync-fake-ttl-offset=-2"`. The sections below show the commands each target runs, without `-app-args`, which `make` adds to every end-to-end command.

## Common Commands

To run the tests without a build tag, use the standard `go test` command from the root directory:

```console
$ go test ./...
```

To run all tests, including tests that require network access, pass the `network` build tag:

```console
$ go test -tags network ./...
```

To run all tests with verbose output (showing all test names):

```console
$ go test -v -tags network ./...
```

To run a specific test function (e.g., `TestCreateCommand_Flags`):

```console
$ go test -v -run TestCreateCommand_Flags ./internal/config/
```

## Test Kinds

| Kind | Where | Runs in CI |
| --- | --- | --- |
| Unit tests | `_test.go` files without a build tag | yes |
| Network tests | files tagged `network`; they read the host's routing table | yes |
| Root-privileged tests | `network` tests whose name ends in `RequireRoot` | no (they skip) |
| End-to-end tests | `test/e2e/`, tagged `e2e`; they run the built binary | no |

Root-privileged and end-to-end tests cover what the others cannot: fake packets sent from raw sockets, the interface they leave through, TUN routes, and the reset after shutdown. They need root and real network access, so they run by hand. Run them after a change to fake packet sending, capture, route lookup, or TUN setup, on every OS the change touches (macOS, Linux, and FreeBSD).

A test that needs root calls `testutil.RequireRoot(t)` and ends its name in `RequireRoot`. Without root it skips; `-run RequireRoot` selects it.

## Root-Privileged Tests

Run them with `make test-root`. It runs the command below: Go builds the tests as your user and runs only the test binaries through `sudo`.

```console
$ sudo -v
$ go test -exec sudo -tags network -count=1 -p 1 -v -run RequireRoot ./internal/...
```

Keep `-p 1`: it runs one package at a time. The TUN tests of several packages share `/dev/tun`, and on FreeBSD two packages that create a TUN at the same moment make one of them fail and can leave a stale `/dev/tun0` behind.

Running `sudo -v` first caches your credentials, so the test binaries don't each ask for the password. Without a terminal, such as over a non-interactive SSH session, sudo may not cache them; then set `SUDO_ASKPASS` to a program that prints the password and use `-exec "sudo -A"` instead of `-exec sudo`, or pass `SUDO="sudo -A"` to the make targets, such as `make test-root SUDO="sudo -A"`. Keep `-run RequireRoot`: without it, every test in `./internal/...` runs as root.

## End-to-End Tests

The end-to-end tests run a spoofdpi binary in HTTP proxy mode and in TUN mode with `--desync-tls-fake-preflight 1`. They capture the fake packets, those to port 443 with an IPv4 TTL or IPv6 hop limit below the default of 64, with libpcap on the physical interfaces and on the TUN, fetch a few sites through spoofdpi, stop it with SIGINT, and compare the routes, rules, and interfaces with a snapshot taken before the start. The [proxy mode test](#proxy-mode-test) runs the HTTP and SOCKS5 modes without fake packets and without root.

Run them with `make test-e2e`, which builds spoofdpi first and then runs the commands below. The tests never build spoofdpi themselves, because the Go toolchain is usually not on root's `PATH` under `sudo`. When you run the commands by hand, build it first, and again after every source change:

```console
$ mkdir -p out/e2e
$ go build -o out/e2e/spoofdpi ./cmd/spoofdpi
```

Startup without root must fail with a message that names the remedy; the same command runs the proxy mode test:

```console
$ go test -tags e2e -count=1 -timeout 30m -v -run NonRoot ./test/e2e/ -args -bin="$PWD/out/e2e/spoofdpi"
```

Proxy mode and TUN mode, as root:

```console
$ sudo -v
$ go test -exec sudo -tags e2e -count=1 -v -run RequireRoot ./test/e2e/ -args -bin="$PWD/out/e2e/spoofdpi"
```

The tests run on IPv4-only, dual-stack, and IPv6-only hosts. The physical interfaces come from the OS's own commands, not from spoofdpi's route code: on macOS and FreeBSD, the interface of `route -n get default` for IPv4 and of `route -n get -inet6 2001:4860:4860::8888` for IPv6; on Linux, the `dev` of `ip -4 route get 1.1.1.1` and of `ip -6 route get 2001:4860:4860::8888`. The IPv6 interface follows spoofdpi in each mode: proxy mode sends IPv6 fakes through any IPv6 route, whatever its source address, while TUN mode uses IPv6 only when the kernel picks a source address of global scope for a global destination, a unique local one (`fc00::/7`) included, so in TUN mode a host with link-local IPv6 addresses only counts as IPv4-only. The test logs the interfaces in a `physical interfaces: ipv4=<if> ipv6=<if>` line, with `-` for a family without one, and captures on each of them once:

| Network kind | Physical interfaces | Requirements |
| --- | --- | --- |
| IPv4-only | the IPv4 one | an IPv4 default route |
| Dual-stack, one interface | that interface, captured once | both routes |
| Dual-stack, two interfaces | both; `fakes-on-physical` counts the fakes across them, and fails on IPv4 fakes on the IPv6 interface or IPv6 fakes on the IPv4 one | both routes |
| IPv6-only | the IPv6 one | an IPv6 route, with a source address of global scope (unique local included) in TUN mode; spoofdpi logs `network; egress6=<if> kind=ipv6-only` |

Both root tests skip on a host with neither route. On an IPv6-only host, the TUN test also skips when spoofdpi exits at startup with one of its errors that refuse the host's IPv6 setup, which start with `IPv6-only network: interface` (an interface with an address in the TUN's unique local range, macOS), `IPv6-only network: the TUN cannot forward IPv6` (FreeBSD and Linux), or `IPv6-only network: IPv6 is disabled on` (Linux); the skip quotes the error. Other early exits fail the test.

On FreeBSD, TUN mode runs with `--freebsd-fib` set to the last FIB (`net.fibs` minus 1), or to FIB 15 when there are more. The TUN test skips on a host with one FIB; add a FIB with `sysctl net.fibs=2` if needed. With an IPv4 route, that FIB must have no IPv4 default route, and the test skips when it has one. With an IPv6 route, spoofdpi refuses IPv6 in TUN mode when that FIB has an IPv6 default route or the host's IPv6 gateway is not link-local: on an IPv6-only host, where TUN mode needs IPv6, the test then skips; on a dual-stack host, it logs that the run checks IPv4 only. These checks mirror only part of spoofdpi's: the conflict with the TUN's unique local range is left to the skip on spoofdpi's own error above. That FIB must not be used by jails or by services started with `setfib`: the test adds and removes its routes. The IPv6 TUN test (`TestIPv6Jobs_RequireRoot`) also needs `net.fibs` of at least 2 and an IPv6 egress with a link-local gateway or no gateway, and skips otherwise; while it runs, it adds an IPv6 default route (`::/0`) to the last FIB.

TUN mode routes the host's traffic into the TUN for a few seconds. On a remote host, make sure the session survives that, or run it from the console.

Options, passed after `-args`:

| Option | Default | Meaning |
| --- | --- | --- |
| `-bin` | `out/e2e/spoofdpi` | The spoofdpi binary to run. |
| `-url` | `https://www.youtube.com/`, `https://discord.com/`, `https://www.pornhub.com/` | Sites to fetch; repeatable or comma-separated. |
| `-port` | `18089` | The proxy port in HTTP proxy mode. |
| `-proxy-modes-port` | `18090` | The proxy port of the [proxy mode test](#proxy-mode-test). It differs from `-port`: after a run as root, macOS refuses the port to another user while the root run's connections are in `TIME_WAIT`, for about 30 seconds. |
| `-start-timeout` | `20s` | How long to wait for spoofdpi to start. |
| `-out` | `out/e2e/fake-egress-<time>` | Where the artifacts of all tests go. |
| `-app-args` | none | spoofdpi options added to every spoofdpi run of the end-to-end tests, after the test's own, split on white space. `TestFakeEgress_NonRoot`, which checks how spoofdpi refuses to start without root, does not get them. `make` passes `APP_ARGS` here. An option that a test sets itself, such as `--app-mode`, breaks that test. |

Each check is a subtest, such as `TestFakeEgress_TUN_RequireRoot/fakes-on-tun`, and logs its evidence (counts, interfaces, TTLs or hop limits). spoofdpi runs with `--log-level trace`. Each mode keeps `spoofdpi.log`, `before.txt`, `after.txt`, and on a failed reset `reset.diff` in its artifacts directory.

| Check | Passes when |
| --- | --- |
| `no-state-file`, `no-state-file-after-exit` | spoofdpi wrote no `/tmp/spoofdpi*.state` file since the snapshot, while running and after exit. |
| `fetch/<host>` | The site answers through spoofdpi with an HTTP response, whatever its status. |
| `fakes-on-physical` | Low-TTL or low-hop-limit fakes, over IPv4 or IPv6, leave through the physical interfaces: at least one in all, and none of a family on the other family's interface. It logs the IPv4 and IPv6 counts of each interface. |
| `fakes-ttl-above-1` | No captured fake has a TTL or hop limit of 1 or less, which expires at the first hop. |
| `fake-log` | The log shows `sent fake packets`. |
| `bad-checksums` | No captured fake, IPv4 or IPv6, has a wrong TCP checksum. |
| `fakes-on-tun` | TUN mode only: no fake loops into the TUN. |
| `graceful-exit` | TUN mode only: spoofdpi exits 0 within 15 s of SIGINT. |
| `reset-diff` | TUN mode only: routes, rules, and interfaces match the snapshot. It holds the IPv4 and IPv6 routes, on FreeBSD those of every FIB, and on Linux the IPv4 and IPv6 rules too. |
| `tun-removed` | TUN mode only: the TUN interface is gone. |

`TestFakeEgress_NonRoot` passes when startup without root exits non-zero and names the root requirement and the remedy.

The [TUN IP families test](#tun-ip-families-test) runs in the same step as root.

Some failures come from the network, not from spoofdpi:

- `reset-diff` fails when a VPN, DHCP, or another tool changes routes during the run. Read `reset.diff`, and rerun once if the change is unrelated.
- `fetch/<host>` can fail when a fake reaches the server, for example when the learned hop count is off by one. Check the TTLs in the log, and rerun once. To find the connection that taught a hop count, search `spoofdpi.log` for the SYN/ACK's `dst=<ip>:<port>` in a `ttl(tcp)` line, then for `local=<ip>:<port>` in a `new remote conn` line.

## Proxy Mode Test

`TestProxyModes_NonRoot` checks the HTTP and SOCKS5 modes on whatever network the host is on: IPv4-only, dual-stack, or IPv6-only with NAT64 (see [IPv6-only Networks](../user-guide/app.md#ipv6-only-networks)). Its expectations follow the network kind that spoofdpi logs at startup, so it needs no setting per network. It reaches real sites and DNS servers: github.com, www.google.com, example.org, www.cloudflare.com, 1.1.1.1, 8.8.8.8, dns.google, and the system resolver; a site that is down, or whose addresses no longer fit its case, fails it (see the end of this section). It needs no root: fake packets are off (`--desync-tls-fake-preflight 0 --desync-udp-fake-preflight 0`). On a dual-stack macOS host, a run took about 40 seconds.

Run it with `make test-e2e-proxy`, which builds spoofdpi first, or by hand after building it:

```console
$ go test -tags e2e -count=1 -timeout 30m -v -run '^TestProxyModes_NonRoot$' ./test/e2e/ -args -bin="$PWD/out/e2e/spoofdpi"
```

`make test-e2e` runs it too, in its `-run NonRoot` step. Both targets pass `-timeout 30m`: when every request times out, the test takes about 22 minutes, more than the default `-timeout` of 10 minutes. Before each run, the test fails if less time is left than the run may take, so that `go test` does not end the test binary without its cleanups. On Linux and FreeBSD, spoofdpi also gets SIGINT when the test binary dies; on macOS, check with `pgrep -lx spoofdpi` after a killed run. To run a part of the matrix, narrow `-run`, such as `-run 'TestProxyModes_NonRoot/socks5/udp/'` or `-run 'TestProxyModes_NonRoot/.*/.*/ip-families-ipv4'`.

The test runs spoofdpi once for each combination of the mode (`http`, `socks5`), the DNS mode (`udp`, `https`, `system`), and `ip-families` (`ip-families-default`, `ip-families-ipv4` for `--conn-ip-families ipv4`), with `--log-level trace` and the config file `proxy-modes/spoofdpi.toml` in the artifacts directory, passed with `--config`. It holds two rules: `e2e-cidrs` for the `cidrs` `104.16.0.0/12` and `1.0.0.0/24`, and `e2e-domain` for the `domains` `example.org`. At the trace level, spoofdpi logs a `match` line for each request that selects a rule, with the rule's `name` in its `summary`. An explicit `--config` loads that file alone, so the user's own config files are not read. Each run makes these requests, each a subtest such as `TestProxyModes_NonRoot/http/udp/ip-families-default/fetch-ipv4-only-site`:

| Case | Request | Passes when |
| --- | --- | --- |
| `fetch-ipv4-only-site` | `https://github.com/`, a site without IPv6 | It answers with an HTTP response. |
| `fetch-dual-stack-site` | `https://www.google.com/` | It answers with an HTTP response. |
| `fetch-ipv4-literal` | `https://1.1.1.1/`: `CONNECT 1.1.1.1:443`, or SOCKS5 ATYP 1 | It answers with an HTTP response. |
| `rule-domain` | `https://example.org/`, which selects `e2e-domain` whatever it resolves to | It answers with an HTTP response. |
| `rule-cidr-name` | `https://www.cloudflare.com/`, which selects `e2e-cidrs` through its A records, although its AAAA records are outside it | It answers with an HTTP response. |
| `rule-ipv4-literal` | `https://1.0.0.1/`, which selects `e2e-cidrs` | It answers with an HTTP response. |
| `udp-dns-ipv4-literal` | SOCKS5 only: a DNS query for `example.com` A to `8.8.8.8:53` through `UDP ASSOCIATE` | A reply with answers arrives, headed with ATYP 1 and `8.8.8.8:53`. |
| `udp-dns-name` | SOCKS5 only: the same query to `dns.google:53`, sent as a name | A reply with answers arrives from port 53 of an address the network kind allows (see below). |

In SOCKS5 mode, names are sent as names (ATYP 3) and IP literals as addresses. For `rule-domain` and `rule-cidr-name`, the test logs the addresses the name resolves to on the host, since spoofdpi logs only how many it got.

After the requests, spoofdpi is stopped with SIGINT, and these checks read its log. The `log/<case>/...` checks read the lines of that case's requests, found by their trace ID:

| Check | Passes when |
| --- | --- |
| `graceful-exit` | spoofdpi exits 0 within 15 s of SIGINT. |
| `log/no-errors` | The log has no `ERR`, `FTL`, or `PNC` line. |
| `log/<case>/remote` | Every case has a `new remote conn` line, and its addresses fit the network kind (see below). A UDP reply to a name comes from the address dialed. |
| `log/<case>/rule` | A `rule-*` case has a `match` line, and every `match` line of a case names the rule the case selects; the other cases have none. |
| `log/no-nat64` | On a network with IPv4, and on an IPv6-only network with `--conn-ip-families ipv4`, where spoofdpi has no NAT64 translator: no `nat64`, `via nat64`, or `no NAT64 prefix found (ipv4only.arpa)` line. |
| `log/nat64-prefix` | IPv6-only, without `--conn-ip-families ipv4`: a `nat64` line for each prefix, none twice, each with `source=ipv4only.arpa`; or, without a prefix, one `no NAT64 prefix found (ipv4only.arpa)` warning and no `nat64` line. |
| `log/no-ipv6-warning` | With `--conn-ip-families ipv4`: no warning `no usable IPv6 route was found`, as spoofdpi warns about a missing route only for a family that some connection uses. |
| `log/<case>/dial-via-nat64` | IPv6-only with a NAT64 prefix, without `--conn-ip-families ipv4`: a `dial via nat64` line with a `via` in the prefix for each case dialed through NAT64: with `dst=` for an IPv4 literal, and with `name=` for the IPv4-only site. A name that a DNS64 resolver, such as the system one, already answered with NAT64 addresses has no line; then every address it was dialed at must be in the prefix. Other names have no such line. |
| `log/dns-server-via-nat64` | IPv6-only with a NAT64 prefix and the `udp` DNS mode: a `dns server via nat64` line for `8.8.8.8:53` with a `via` in the prefix. |

The network kind comes from the startup log:

| Kind | Startup log | Expectations |
| --- | --- | --- |
| IPv6-only | `network; kind=ipv6-only`, with IPv6 on or off | Every remote address is IPv6. For the IPv4-only site and the IPv4 literals, it is in the NAT64 prefix; otherwise it is not. `udp-dns-name` replies from a native IPv6 address. With `--conn-ip-families ipv4`, every case fails (see below). |
| Dual-stack | `egress` lines for `family=ipv4` and `family=ipv6` | No NAT64 line. An IP literal is dialed as itself. Names, and `udp-dns-name`, may use either family: a DNS64 resolver, such as a phone's hotspot, gives NAT64 addresses for IPv4-only names, which the network reaches by itself. |
| IPv4-only | `egress; family=ipv4` and the warning `no usable IPv6 route was found` | No NAT64 line. Every remote address is IPv4, and so is the reply of `udp-dns-name`. |
| IPv4, IPv6 off | `egress; family=ipv4` in a `--conn-ip-families ipv4` run, which the test does not tell apart as dual-stack or IPv4-only | As IPv4-only. |

When the startup log tells no kind, the run fails.

On an IPv6-only network, a `--conn-ip-families ipv4` run checks that no case reaches its destination: spoofdpi synthesizes NAT64 addresses only for an `ip-families` with `ipv6`, so it dials the IPv4 addresses as they are, and they fail at connect time. Its startup log has a `network; kind=ipv6-only` line and no NAT64 line, as spoofdpi then looks for no NAT64 prefix. Each case passes when its fetch gets no HTTP response, or its UDP query no reply. Of the log checks, it runs `log/no-ipv6-warning`, `log/no-nat64`, and, for each case, `log/<case>/no-remote`, which passes when the case has no `new remote conn` line; the others do not apply, as the failed requests log errors.

Some cases skip with a reason:

- On an IPv6-only network without a NAT64 prefix, without `--conn-ip-families ipv4`, the cases that need IPv4: the IPv4 destinations, and every name with the `udp` DNS mode (its server, `8.8.8.8`, is IPv4).
- On an IPv6-only macOS host with the `system` DNS mode, `rule-cidr-name`: the system resolver may give no A records there, which its rule needs. `rule-domain` still checks rule matching.

Options, passed after `-args`, besides `-bin`, `-proxy-modes-port`, `-start-timeout`, and `-out` above. The sites must differ from each other and from the other hosts of the cases, as the log checks find a case by its host; the test fails otherwise. They must also select no rule of the config, or their `log/<case>/rule` check fails.

| Option | Default | Meaning |
| --- | --- | --- |
| `-ipv4-site` | `github.com` | A site with IPv4 addresses only, for `fetch-ipv4-only-site`. |
| `-dual-stack-site` | `www.google.com` | A site with IPv4 and IPv6 addresses, for `fetch-dual-stack-site`. |
| `-fetch-timeout` | `10s` | Timeout of each fetch and SOCKS5 UDP query. |

Each run keeps `spoofdpi.log` in `proxy-modes/<mode>/<dns mode>/<ip-families>` of the artifacts directory.

A fetch or a UDP query can fail because of the network, not spoofdpi: a site that is down or changed its addresses, such as an IPv4-only site that gained IPv6 or www.cloudflare.com leaving `104.16.0.0/12`, or a DNS server that is not reachable. The test does not retry. Check the error and the run's `spoofdpi.log`, try the request without spoofdpi, and rerun once; keep both results. If a site no longer fits its case, pass another one with `-ipv4-site` or `-dual-stack-site`.

## TUN IP Families Test

`TestTUNIPFamilies_RequireRoot` runs TUN mode twice, with `--conn-ip-families ipv6` and with `--conn-ip-families ipv4`, without fake packets, and checks that TUN mode routes only the family in use into the TUN. Each run is a subtest, `ip-families-ipv6` and `ip-families-ipv4`, and skips on a host without a route of its family that TUN mode can use (see the physical interfaces in [End-to-End Tests](#end-to-end-tests)). On FreeBSD it takes `--freebsd-fib` as the TUN test does, checking the FIB for the family in use only. The `ip-families-ipv6` run also skips when spoofdpi has exited, at startup or after it created the TUN, with an error that refuses the host's IPv6 setup: on a host with IPv4, one that starts with `TUN mode captures IPv6 only (ip-families has no ipv4): ` and ends as one of those of the TUN test; on an IPv6-only host, one of those of the TUN test. The skip quotes the error. Any other exit before the snapshot fails the run.

`make test-e2e` runs it with the other root tests. To run it alone, build spoofdpi first:

```console
$ sudo -v
$ go test -exec sudo -tags e2e -count=1 -v -run '^TestTUNIPFamilies_RequireRoot$' ./test/e2e/ -args -bin="$PWD/out/e2e/spoofdpi"
```

Each run takes snapshots of the routes, and on Linux the rules, before the start, while spoofdpi runs, and after it exits, kept as `before.txt`, `during.txt`, and `after.txt` in `tun-ip-families/<family>` of the artifacts directory, with `spoofdpi.log`.

| Check | Passes when |
| --- | --- |
| `ipv4-untouched`, `ipv6-untouched` | The routes of the family left out, and on Linux its rules, are as before while spoofdpi runs. The IPv6 link-local and multicast routes that the kernel adds to the TUN when it comes up do not count. |
| `ipv6-captured`, `ipv4-captured` | The prefixes that TUN mode captures for the family in use lead into the TUN while spoofdpi runs: for IPv4, `0.0.0.0/1` and `128.0.0.0/1` (`0/1` and `128.0/1` in the output of macOS), or the default route of the capture table on Linux; for IPv6, `2000::/3` and each prefix of a `nat64` line in the log, which spoofdpi logs for each usable NAT64 prefix, except those that overlap the TUN's unique local range `fd53:7064::/48`, which TUN mode does not route into the TUN. Other routes into the TUN, such as that of its own subnet, do not count. |
| `graceful-exit` | spoofdpi exits 0 within 15 s of SIGINT. |
| `reset-diff` | The snapshot after exit matches the one before the start; the differences are kept in `reset.diff`. |
| `tun-removed` | The TUN interface is gone. |

`ipv4-untouched`, `ipv6-untouched`, and `reset-diff` can fail when a VPN, DHCP, or another tool changes routes during the run. Read the snapshots, and rerun once if the change is unrelated.

## Rules for Root-Privileged and End-to-End Runs

- Do not change routes, rules, FIBs, or interfaces by hand, and do not edit a test to make a check pass. If a check fails, stop and keep the evidence; rerun once only for the network-caused failures above, and keep both results.
- Never drop `-run RequireRoot` from a command that uses `-exec sudo`.
- When a TUN run does not reset, keep `reset.diff`, and report it before anyone touches the routes.
- Leave nothing running: check with `pgrep -lx spoofdpi` at the end.
