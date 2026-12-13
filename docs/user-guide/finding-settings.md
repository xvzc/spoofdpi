# Finding Settings That Work

Which settings get a site through depends on how the DPI on your network blocks it. Find that out with `spoofdpi probe` before you change any options.

## 1. Probe a Blocked Site

Probe a site that is blocked, and one that works for comparison:

```console
$ sudo spoofdpi probe --try-recommended --host example.org --host www.example.com
```

With `--try-recommended`, probe also runs the rules it recommends with livetest once the
report is done (step 3).

Root is needed for the learned hop counts and the fake and server checks. See [Root and Packet Capture](probe.md#root-and-packet-capture).

For what each line means, see [Probe](probe.md). The examples on this page use the results for `example.org` shown there.

## 2. Pick Settings From the Results

The [`recommended`](probe.md#recommended-cases) section of each censored site already
lists rules built from the table below. Use the table to understand them, or to build
rules of your own.

| Where | Probe result | Setting to try |
| :--- | :--- | :--- |
| `https`, `quic` | `status clear` | Nothing: the site is not blocked that way. |
| `dpi` | `chunks not reassembled` | [`tls-split`](desync.md#tls-split) `mode=chunk` |
| - | `chunks reassembled, passes at N bytes or less` | [`tls-split`](desync.md#tls-split) `mode=chunk:size=N`, or a smaller size |
| - | `disorder ok` | [`tls-split-disorder`](desync.md#tls-split-disorder) with [`tls-split`](desync.md#tls-split) `mode=chunk` |
| `fake` | `ttl ok` | [`tls-fake-preflight`](desync.md#tls-fake-preflight) of `1` or more, such as `2` |
| `fake` and `server` | `seq_offset` or `ack_offset` `ok up to -M`, and the same line under `server` `drops at -N or below` or `drops at every offset` | [`tls-fake-seq-offset`](desync.md#tls-fake-seq-offset) or [`tls-fake-ack-offset`](desync.md#tls-fake-ack-offset) inside both ranges. See [Offset Search](probe.md#offset-search). |
| `fake` and `server` | `bad_md5 ok`, and `bad_md5 drops` under `server` | [`tls-fake-bad-md5sig`](desync.md#tls-fake-bad-md5sig) |
| `hops(tcp)`, `hops(udp)` | `gap G` | [`fake-ttl-offset`](desync.md#fake-ttl-offset) of `-G`, such as `1` for `gap -1` |
| `quic` | `status censored` and `fake ok` | [`quic-fake-preflight`](desync.md#quic-fake-preflight) (SOCKS5 and TUN modes) |
| - | `status censored` and `fake x` | [`quic-mode = "drop"`](desync.md#quic-mode), so browsers fall back to TCP (SOCKS5 and TUN modes) |

The `fake` and `server` rows change the fakes that `tls-fake-preflight` sends; use them
with it.

## 3. Check With Live Test

With `--try-recommended`, probe has already run the recommended rules with
[`spoofdpi livetest`](livetest.md). Otherwise, try the recommended rules, or rules of
your own, one case each:

```console
$ sudo spoofdpi livetest --repeat 10 --host example.org \
    --desync-rule 'match.domains=["example.org"], tls-split="mode=chunk:size=8"' \
    --desync-rule 'match.domains=["example.org"], tls-split="mode=chunk", tls-split-disorder=true' \
    --desync-rule 'match.domains=["example.org"], tls-fake-preflight=2, tls-fake-seq-offset=-4096, fake-ttl-offset=1'
```

Compare how many requests passed in each case. The `best` block shows the winning case for each site; keep its settings.

## 4. Put Them in Your Config

If one set of settings works for every site, put it in the global sections of your
[config file](overview.md#config-file-path):

```toml
[desync]
tls-split = "mode=chunk"
tls-split-disorder = true
```

If sites need different settings, give each its own [rule](rules.md):

```toml
[[desync.rules]]
name = "example.org"
match = { domains = ["example.org", "*.example.org"] }
fake-ttl-offset = 1
tls-fake-preflight = 2
tls-fake-seq-offset = -4096
quic-fake-preflight = 2
```

A recommended line works as it is with `--desync-rule`, such as
`spoofdpi --desync-rule 'match.domains=["example.org"], tls-split="mode=chunk:size=8"'`.
