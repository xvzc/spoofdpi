# Try

Whether a DPI bypass option works depends on the network it runs on. `spoofdpi try` runs spoofdpi with different options on your network and reports how many requests through each succeed:

```console
$ sudo spoofdpi try --tries 10 \
    --url https://example.com/ \
    --add "label:preflight, --desync-tls-fake-preflight 2" \
    --add "label:stutter, --desync-tls-fake-stutter 1 --desync-tls-split-mode chunk:10"
baseline config: /home/user/.config/spoofdpi/spoofdpi.toml

CASE       URL                   OK     OUTCOMES  WARN  ERR
config     https://example.com/  10/10  200x10    0     0
preflight  https://example.com/  10/10  200x10    0     0
stutter    https://example.com/  10/10  200x10    0     0
```

!!! warning
    Stop any other running spoofdpi before you start a try run, so that its traffic and network settings do not mix with the results.

For its options, see [Try Options](try-options.md).

## How It Works

Each case starts spoofdpi as a separate process with its own options, sends `--tries` requests to every `--url` through it, then stops it. Cases run one after another, in the order they are given.

Each request uses a new connection. Redirects are not followed: any HTTP response counts as success, and `OUTCOMES` shows the status codes. `WARN` and `ERR` count the warnings and errors spoofdpi logged while the requests ran.

Run it as root, for example with `sudo`, so that spoofdpi can send fake packets.

## Cases

### Baseline

The baseline case, labeled `config`, runs first. It runs spoofdpi with no extra options and loads your config file the same way `spoofdpi serve` does: the file given with `--config`, or otherwise the first file found in the [default locations](overview.md#config-file-path).

`--no-baseline` skips the baseline case. At least one `--add` is then required.

### Adding Cases

Each `--add` adds a case, in the form `"label:NAME, ARGS"` or `"ARGS"`:

```console
$ sudo spoofdpi try --url https://example.com/ \
    --add "label:hello-world, --desync-tls-fake-stutter 1 --desync-tls-split-mode chunk:10" \
    --add "--desync-tls-fake-preflight-data 0x16,0x03,0x01 --desync-tls-fake-preflight 1"
```

- `ARGS` are spoofdpi options, split on white space. Quotes are not interpreted.
- With `label:`, the label ends at the first comma, and everything after that comma is `ARGS`. Commas inside `ARGS`, such as in `0x16,0x03,0x01`, are kept.
- Without `label:`, the case is labeled `add-N`, where `N` is the position of the `--add` among all `--add` options. In the example above, the second case is labeled `add-2`.
- A label may contain letters, digits, `.`, `_` and `-`. Labels must be unique and may not be `config`.

Cases added with `--add` run with `--clean`, so no config file is loaded, unless `--config` is given. With `--config FILE`, every case loads `FILE` and its own options override it.

## Exit Status

`spoofdpi try` exits with `1` on an invalid option, and with `0` once it has run, whatever the results. Ctrl+C stops it and prints the results so far.
