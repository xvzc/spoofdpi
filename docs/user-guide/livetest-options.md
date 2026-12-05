# Live Test Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--host` | - | Site every case requests, as `host` or `host:port`, with port `443` by default. An IPv6 address goes in brackets, as in `[2001:db8::1]:8443`. Repeatable; at least one is required. |
| `--quic-host` | - | `--host` to check over QUIC, as `host` or `host:port`. When given, only these hosts are checked over QUIC, and livetest does not check which servers speak QUIC. Repeatable. |
| `--add` | - | Case to test: the spoofdpi options of the case, as in `"--desync-tls-split-mode chunk:8"`. Repeatable; at least one is required. |
| `--repeat` | `10` | Number of requests, or QUIC checks, per host and case. |
| `--timeout` | `6s` | Timeout of each request or QUIC check. |
| `--user-agent` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36` | `User-Agent` header of each request. It must not be empty. |
| `--out` | - | Directory to write each case's spoofdpi log to, as `DIR/<case>.log`, such as `DIR/default.log` and `DIR/1.log`. Without it, no logs are written. |

## Server Options

`spoofdpi livetest` also takes the options of [`spoofdpi serve`](serve.md), such as `--dns-mode` or `--desync-fake-ttl-offset`, except those in [Options a Case Cannot Set](#options-a-case-cannot-set). They apply to every case, the baseline included. An option that a case sets replaces the common one: in the example below, the second case runs with `--desync-fake-ttl-offset=1`.

```console
$ sudo spoofdpi livetest --host example.com --dns-mode https --desync-fake-ttl-offset -1 \
    --add "--desync-tls-fake-preflight 2" \
    --add "--desync-tls-fake-preflight 2 --desync-fake-ttl-offset=1"
```

## Options a Case Cannot Set

`spoofdpi livetest` sets these itself, so neither a case nor a server option can: `--app-mode` (every case runs in `socks5` mode), `--listen-addr` (spoofdpi listens on a free port of `127.0.0.1`), `--config` and `--clean` (every case runs with `--clean`), `--log-level`, `--no-tui`, `--auto-configure-network` and `--freebsd-fib`. In a case, give an option's value as the next argument, as in `--desync-tls-fake-seq-offset -10`, and an on/off option's value with `=`, as in `--desync-tls-disorder=false`.

See [Live Test](livetest.md#adding-cases) for how to add cases.
