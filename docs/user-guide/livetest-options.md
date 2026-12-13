# Live Test Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--host` | - | Site every case requests, as `[https://\|quic://]host[:port]`, with port `443` by default. An IPv6 address goes in brackets, as in `[2001:db8::1]:8443`. See [Hosts](livetest.md#hosts). Repeatable; at least one is required. |
| `--desync-rule` | - | Desync rule of a case, as the inside of a TOML inline table, with a `match`, as in `'match.domains=["**"], tls-split="mode=chunk:size=8"'`. Repeatable; one case each. See [Cases](livetest.md#cases). |
| `--repeat` | `10` | Number of requests, or QUIC checks, per host and case. |
| `--timeout` | `6s` | Timeout of each request or QUIC check. |
| `--user-agent` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36` | `User-Agent` header of each request. It must not be empty. |
| `--out` | - | Directory to write each case's spoofdpi log to, as `DIR/<case>.log`, such as `DIR/default.log` and `DIR/1.log`. Without it, no logs are written. |

## Server Options

`spoofdpi livetest` also takes the options of [`spoofdpi serve`](serve.md), such as
`--dns-mode`, `--desync-fake-ttl-offset` or `--conn-rule`, except those in
[Options Livetest Sets](#options-livetest-sets). They apply to every case, the baseline
included. A case's rule overrides them for the traffic it matches: in the example
below, the second case runs with a `fake-ttl-offset` of `1` for `example.com`.

```console
$ sudo spoofdpi livetest --host example.com --dns-mode https --desync-fake-ttl-offset=-1 \
    --desync-rule 'match.domains=["**"], tls-fake-preflight=2' \
    --desync-rule 'match.domains=["**"], tls-fake-preflight=2, fake-ttl-offset=1'
```

## Options Livetest Sets

`spoofdpi livetest` sets these itself, so it does not take them: `--app-mode` (every
case runs in `socks5` mode), `--listen-addr` (spoofdpi listens on a free port of
`127.0.0.1`), `--config` and `--clean` (no config file is loaded), `--log-level`,
`--no-tui`, `--auto-configure-network` and `--freebsd-fib`.
