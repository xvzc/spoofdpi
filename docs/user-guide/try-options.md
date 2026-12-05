# Try Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--url` | - | `http` or `https` URL with a host, to request through spoofdpi. Repeatable; at least one is required. |
| `--add` | - | Case to test. Repeatable. |
| `--tries` | `10` | Number of requests per URL and case. |
| `--timeout` | `10s` | Timeout of each request. |
| `--start-timeout` | `1m` | Time to wait for spoofdpi to start. |
| `--mode` | `http` | Proxy mode spoofdpi runs in: `http` or `socks5`. `tun` is not supported. |
| `--listen` | `127.0.0.1:18080` | `ip:port` address spoofdpi listens on. |
| `--config` | - | spoofdpi config file for every case. It must be an existing file. |
| `--user-agent` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36` | `User-Agent` header of each request. It must not be empty. |
| `--out` | - | Directory to write each case's spoofdpi log to, as `DIR/<label>.log`. Without it, no logs are written. |
| `--no-baseline` | `false` | Skips the baseline case. |

## Options a Case Cannot Set

`spoofdpi try` sets these itself, so a case cannot: `--app-mode` (use `--mode`), `--listen-addr` (use `--listen`), `--config` and `--clean` (use `--config`), `--log-level`, `--no-tui` and `--auto-configure-network`. Give an option's value as the next argument, as in `--desync-tls-fake-seq-offset -10`, and an on/off option's value with `=`, as in `--desync-tls-disorder=false`.

See [Try](try.md#adding-cases) for how to add cases.
