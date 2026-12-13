# Live Test

Whether a DPI bypass option works depends on the network it runs on. `spoofdpi livetest`
runs spoofdpi with different desync rules on your network and prints how many requests
through each succeed, one block per case as soon as it finishes:

```console
$ sudo spoofdpi livetest --repeat 10 --host example.com --host example.org \
    --desync-rule 'match.domains=["**"], tls-fake-preflight=2' \
    --desync-rule 'name="chunk", match.domains=["**"], tls-split="mode=chunk:size=8"'
case default  warn 3
  example.com  https   0/10  RST(10)
  example.org  https  10/10
               quic   10/10

case 1: match.domains=["**"], tls-fake-preflight=2
  example.com  https  10/10
  example.org  https  10/10
               quic   10/10

case 2 (chunk): name="chunk", match.domains=["**"], tls-split="mode=chunk:size=8"  warn 1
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

Each case starts spoofdpi as a separate process with its own desync rule, in `socks5`
mode on a free port of `127.0.0.1`, sends `--repeat` requests to each `--host` through
it, then stops it. Cases run one after another, in the order they are given. Within a
case, the hosts are requested at the same time.

No config file is loaded: only the [server options](livetest-options.md#server-options)
given to livetest and the rule of the case apply.

Each request is for `https://HOST/` on the host's port and uses a new connection. Redirects are not followed: any HTTP response counts as success. `warn` and `err` in a case's header count the warnings and errors spoofdpi logged while the requests ran, across all hosts.

A QUIC check sends a QUIC Initial for the host, to its port, through spoofdpi's SOCKS5
proxy, with a new UDP association and its own `--timeout`. Each case makes `--repeat`
QUIC checks of each host it checks over QUIC.

Run it as root, for example with `sudo`, so that spoofdpi can send fake packets.

## Hosts

Each `--host` adds a site that every case requests, as `host` or `host:port`, such as
`example.org:8443`. The port is `443` by default. An IPv6 address goes in brackets, as
in `[2001:db8::1]` or `[2001:db8::1]:8443`. At least one `--host` is required.

A scheme chooses how a site is checked:

| `--host` | Checked over |
| :--- | :--- |
| `https://HOST[:PORT]` | HTTPS only. |
| `quic://HOST[:PORT]` | QUIC only, whether or not its server speaks QUIC. |
| `HOST[:PORT]` | HTTPS, and QUIC when its server speaks QUIC. |

Before the cases run, livetest checks directly, not through spoofdpi, whether the server
of each host without a scheme speaks QUIC, by sending a QUIC version 1 Initial for
`example.com` to each of its addresses on the host's port over UDP. The host is looked
up through the `--dns-addr` server when that server option is given with the `udp` DNS
mode, and through the system's resolver otherwise. This takes up to twice `--timeout`.
To check a site over both without this check, give it twice, as `https://HOST` and
`quic://HOST`.

## Cases

Each `--desync-rule` adds a case: a [desync rule](rules.md#desync-rules) that the case's
spoofdpi runs with, written as for
[`spoofdpi serve`](rules.md#rules-on-the-command-line). It needs a `match`.
`match.domains=["**"]` matches every host name; for a host given as an IP address, add
`match.cidrs=["0.0.0.0/0", "::/0"]`.

```console
$ sudo spoofdpi livetest --host example.com --host https://203.0.113.10 \
    --desync-rule 'match.domains=["**"], match.cidrs=["0.0.0.0/0", "::/0"], tls-fake-stutter=1, tls-split="mode=chunk:size=10"' \
    --desync-rule 'match.domains=["example.com"], tls-fake-preflight-data=[0x16, 0x03, 0x01], tls-fake-preflight=1'
```

Every case, the baseline included, runs against every `--host`. The cases are numbered
`1`, `2` … in the order of the `--desync-rule` options. The number, and the rule's
`name` when it has one, name the case in the results.

### Baseline

The baseline case, `default`, runs first. It runs spoofdpi with its default settings and
the server options given to livetest. Without `--desync-rule`, it is the only case.

## Results

Each case prints a block when it finishes, headed by its name: `case default`, followed
by the server options given to livetest, or `case N: RULE`, or `case N (NAME): RULE`
for a rule with a `name`. The header ends with `warn` and `err` counts when they are
not zero. A host has a row for `https` and one for `quic`, for the protocols it is
checked over, with `PASSED/MADE`, the requests that ended in `OK` out of those made,
then the other outcomes as `CODE(N)`. A case that could not run shows its error under
the header.

| Code | HTTPS | QUIC |
| :--- | :--- | :--- |
| `OK` | An HTTP response arrived. | The server answered over QUIC version 1. |
| `RST` | The connection was reset. | - |
| `EOF` | The connection was closed. | - |
| `TLE` | Nothing arrived within `--timeout`. | No answer arrived within `--timeout`. |
| `BRK` | The TLS handshake failed: a TLS alert, or an answer that is not TLS. | - |
| `CRT` | The server's certificate did not verify. | - |
| `UNK` | Any other failure. | Any other answer or failure. |

Under `best`, each host lists its best case over HTTPS and over QUIC, for the protocols
it is checked over: the case with the most requests passed, or of those, the one that
ran first, so the baseline wins a tie. `none` means no request passed in any case.

## Exit Status

`spoofdpi livetest` exits with `1` on an invalid option, and with `0` once it has run, whatever the results. Ctrl+C stops it and prints the results so far.
