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
| `make test-e2e-proxy` | Builds spoofdpi, then runs the proxy mode test alone | no |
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

Root-privileged and end-to-end tests cover what the others cannot: fake packets sent from raw sockets, the interface they leave through, TUN routes, and the reset after shutdown. They need root and real network access, so they run by hand. Run them after a change to fake packet sending, capture, route lookup, or TUN setup, on every OS the change touches (macOS, Linux, and FreeBSD), and run the end-to-end tests on Windows too after a change to the HTTP or SOCKS5 mode or to startup and shutdown.

A test that needs root calls `testutil.RequireRoot(t)` and ends its name in `RequireRoot`. Without root it skips; `-run RequireRoot` selects it. On Windows, root means an elevated Administrator shell, and the end-to-end tests have no root tests there.

## Root-Privileged Tests

Run them with `make test-root`. It runs the command below: Go builds the tests as your user and runs only the test binaries through `sudo`.

```console
$ sudo -v
$ go test -exec sudo -tags network -count=1 -p 1 -v -run RequireRoot ./internal/...
```

Keep `-p 1`: it runs one package at a time. The TUN tests of several packages share `/dev/tun`, and on FreeBSD two packages that create a TUN at the same moment make one of them fail and can leave a stale `/dev/tun0` behind.

Running `sudo -v` first caches your credentials, so the test binaries don't each ask for the password. Without a terminal, such as over a non-interactive SSH session, sudo may not cache them; then set `SUDO_ASKPASS` to a program that prints the password and use `-exec "sudo -A"` instead of `-exec sudo`, or pass `SUDO="sudo -A"` to the make targets, such as `make test-root SUDO="sudo -A"`. Keep `-run RequireRoot`: without it, every test in `./internal/...` runs as root.

On FreeBSD, `TestIPv6Jobs_RequireRoot` needs `net.fibs` of at least 2 and an IPv6 egress with a link-local gateway or no gateway, and skips otherwise. While it runs, it adds an IPv6 default route (`::/0`) to the last FIB.

## End-to-End Tests

The end-to-end tests run a spoofdpi binary in HTTP proxy mode and in TUN mode with `--desync-tls-fake-preflight 1` and fetch a few sites through it. They check that the fake packets leave through the physical interfaces and never through the TUN, and that TUN mode puts the routes, rules, and interfaces back after SIGINT. The proxy mode test runs the HTTP and SOCKS5 modes without fake packets and without root.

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

The tests run on IPv4-only, dual-stack, and IPv6-only hosts, and need an IPv4 default route, an IPv6 route to the internet, or both. In TUN mode, IPv6 counts only when the host has an IPv6 address of global scope, a unique local one (`fc00::/7`) included; a host with link-local IPv6 addresses only counts as IPv4-only there.

On FreeBSD, TUN mode needs a FIB of its own: the test passes the last FIB (`net.fibs` minus 1, at most 15) as `--freebsd-fib`. Set `net.fibs` to at least 2, such as with `sysctl net.fibs=2`. That FIB must have no default route of a family the host uses, and in TUN mode spoofdpi uses IPv6 only when the host's IPv6 route has a link-local gateway or none. That FIB must not be used by jails or by services started with `setfib`: the test adds and removes its routes.

TUN mode routes the host's traffic into the TUN for a few seconds. On a remote host, make sure the session survives that, or run it from the console.

Options, passed after `-args`:

| Option | Default | Meaning |
| --- | --- | --- |
| `-bin` | `out/e2e/spoofdpi`, `out\e2e\spoofdpi.exe` on Windows | The spoofdpi binary to run. |
| `-url` | `https://www.youtube.com/`, `https://discord.com/`, `https://www.pornhub.com/` | Sites to fetch; repeatable or comma-separated. |
| `-port` | `18089` | The proxy port in HTTP proxy mode. Not on Windows. |
| `-proxy-modes-port` | `18090` | The proxy port of the proxy mode test; keep it different from `-port`. |
| `-start-timeout` | `20s` | How long to wait for spoofdpi to start. |
| `-out` | `out/e2e/fake-egress-<time>` | Where the artifacts of all tests go. |
| `-app-args` | none | spoofdpi options added to the tests' runs, split on white space; `make` passes `APP_ARGS` here. Do not repeat an option that a test sets, such as `--app-mode`. |

Each check is a subtest, such as `TestFakeEgress_TUN_RequireRoot/fakes-on-tun`, and logs its evidence (counts, interfaces, TTLs or hop limits). spoofdpi runs with `--log-level trace`. Each mode keeps `spoofdpi.log` and `before.txt` in its artifacts directory, and TUN mode also `after.txt` and, on a failed reset, `reset.diff`.

Skip conditions and each check are described in the comments of `test/e2e/fake_egress_test.go`, and how the physical interfaces are found in those of `test/e2e/physical_iface_test.go`.

`make test-e2e` also runs the proxy mode test, `TestProxyModes_NonRoot`, in its `-run NonRoot` step, and `TestTUNIPFamilies_RequireRoot` with the other root tests. Their details are in the comments of `test/e2e/proxy_modes_test.go` and `test/e2e/tun_ip_families_test.go`.

Some failures come from the network, not from spoofdpi:

- `reset-diff` fails when a VPN, DHCP, or another tool changes routes during the run. Read `reset.diff`, and rerun once if the change is unrelated.
- `fetch/<host>` can fail when a fake reaches the server, for example when the learned hop count is off by one. Check the TTLs in the log, and rerun once. To find the connection that taught a hop count, search `spoofdpi.log` for the SYN/ACK's `dst=<ip>:<port>` in a `ttl(tcp)` line, then for `local=<ip>:<port>` in a `new remote conn` line.

### On Windows

On Windows, only the proxy mode test and the tests of the harness itself run: fake packets and TUN mode are not supported there yet, so their tests are left out. Run them from PowerShell in a console window, without elevation; the tests stop spoofdpi with a `CTRL_BREAK_EVENT`, which reaches it only through the console it shares with them. `make` is not needed:

```powershell
New-Item -ItemType Directory -Force out\e2e
go build -o out\e2e\spoofdpi.exe .\cmd\spoofdpi
go test -tags e2e -count=1 -timeout 30m -v -run NonRoot ./test/e2e/ -args -bin "$PWD\out\e2e\spoofdpi.exe"
```

Each spoofdpi that the tests start ends with the test binary, also when the run is interrupted. After an interrupted run, check that none is left with `Get-Process spoofdpi`, and stop one with `Stop-Process -Name spoofdpi`.
