# Live Test

Whether a DPI bypass option works depends on the network it runs on. `spoofdpi livetest` runs spoofdpi with different options on your network and prints how many requests through each succeed, one block per case as soon as it finishes:

```console
$ sudo spoofdpi livetest --repeat 10 --host example.com --host example.org \
    --add "--desync-tls-fake-preflight 2" \
    --add "--desync-tls-split-mode chunk:8"
case default  warn 3
  example.com  https   0/10  RST(10)
  example.org  https  10/10
               quic   10/10

case 1: --desync-tls-fake-preflight 2
  example.com  https  10/10
  example.org  https  10/10
               quic   10/10

case 2: --desync-tls-split-mode chunk:8  warn 1
  example.com  https   8/10  RST(2)
  example.org  https  10/10
               quic   10/10

best
  example.com  https  case 1        10/10
  example.org  https  case default  10/10
               quic   case default  10/10
```

!!! warning
    Stop any other running spoofdpi before you start a livetest run, so that its traffic and network settings do not mix with the results.

For its options, see [Live Test Options](livetest-options.md).

## How It Works

Each case starts spoofdpi as a separate process with its own options, in `socks5` mode on a free port of `127.0.0.1`, sends `--repeat` requests to each `--host` through it, then stops it. Cases run one after another, in the order they are given. Within a case, the hosts are requested at the same time.

Each case runs spoofdpi with `--clean`, so no config file is loaded: only the [server options](livetest-options.md#server-options) given to livetest and the options of the case apply.

Each request is for `https://HOST/` on the host's port and uses a new connection. Redirects are not followed: any HTTP response counts as success. `warn` and `err` in a case's header count the warnings and errors spoofdpi logged while the requests ran, across all hosts.

Before the cases run, livetest checks directly, not through spoofdpi, whether the server of each host speaks QUIC, by sending a QUIC version 1 Initial for `example.com` to each of its addresses on the host's port over UDP. The host is looked up through the `--dns-addr` server when that server option is given with the `udp` DNS mode, and through the system's resolver otherwise. This takes up to twice `--timeout`. Every case, the baseline included, then also checks those hosts over QUIC: it sends `--repeat` QUIC Initials for the host, to its port, through spoofdpi's SOCKS5 proxy, each with a new UDP association and its own `--timeout`.

With `--quic-host`, livetest skips that check and checks only the hosts given with `--quic-host` over QUIC.

Run it as root, for example with `sudo`, so that spoofdpi can send fake packets.

## Cases

### Adding Cases

Each `--host` adds a site that every case requests, as `host` or `host:port`, such as `example.org:8443`. The port is `443` by default. An IPv6 address goes in brackets, as in `[2001:db8::1]` or `[2001:db8::1]:8443`. At least one `--host` is required.

Each `--add` adds a case: the spoofdpi options of the case, split on white space. Quotes are not interpreted, and commas, such as in `0x16,0x03,0x01`, are kept. At least one `--add` is required.

```console
$ sudo spoofdpi livetest --host example.com --host example.org:8443 \
    --add "--desync-tls-fake-stutter 1 --desync-tls-split-mode chunk:10" \
    --add "--desync-tls-fake-preflight-data 0x16,0x03,0x01 --desync-tls-fake-preflight 1"
```

Every case, the baseline included, runs against every `--host`. The cases are numbered `1`, `2` … in the order of the `--add` options. The number is the case's name in the results.

### Baseline

The baseline case, `default`, runs first. It runs spoofdpi with its default settings, and the server options given to livetest.

## Results

Each case prints a block when it finishes, headed by its name and options: `case default`, which also lists the server options given to livetest, or `case N: OPTIONS`. The header ends with `warn` and `err` counts when they are not zero. A host has a row for `https`, and one for `quic` if it is checked over QUIC, with `PASSED/MADE`, the requests that ended in `OK` out of those made, then the other outcomes as `CODE(N)`. A case that could not run shows its error under the header.

| Code | HTTPS | QUIC |
| :--- | :--- | :--- |
| `OK` | An HTTP response arrived. | The server answered over QUIC version 1. |
| `RST` | The connection was reset. | - |
| `EOF` | The connection was closed. | - |
| `TLE` | Nothing arrived within `--timeout`. | No answer arrived within `--timeout`. |
| `BRK` | The TLS handshake failed: a TLS alert, or an answer that is not TLS. | - |
| `CRT` | The server's certificate did not verify. | - |
| `UNK` | Any other failure. | Any other answer or failure. |

Under `best`, each host lists its best case over HTTPS and, for a host checked over QUIC, over QUIC: the case with the most requests passed, or of those, the one that ran first, so the baseline wins a tie. `none` means no request passed in any case.

## Exit Status

`spoofdpi livetest` exits with `1` on an invalid option, and with `0` once it has run, whatever the results. Ctrl+C stops it and prints the results so far.
