# Finding Settings That Work

Which settings get a site through depends on how the DPI on your network blocks it. Find that out with `spoofdpi probe` before you change any options.

## 1. Probe a Blocked Site

Probe a site that is blocked, and one that works for comparison:

```console
$ sudo spoofdpi probe --try-recommended --host example.org --host www.example.com
```

With `--try-recommended`, probe also runs the cases it recommends with livetest once the report is done (step 3).

Root is needed for the learned hop counts and the fake and server checks. See [Root and Packet Capture](probe.md#root-and-packet-capture).

For what each line means, see [Probe](probe.md). The examples on this page use the results for `example.org` shown there.

## 2. Pick Settings From the Results

The [`recommended`](probe.md#recommended-cases) section of each censored site already lists the options of cases built from the table below. Use the table to understand them, or to build cases of your own.

| Where | Probe result | Setting to try |
| :--- | :--- | :--- |
| `https`, `quic` | `status clear` | Nothing: the site is not blocked that way. |
| `dpi` | `chunks not reassembled` | [`split-mode`](tls.md#split-mode) `chunk` |
| - | `chunks reassembled, passes at N bytes or less` | [`split-mode`](tls.md#split-mode) `chunk:N`, or a smaller size |
| - | `disorder ok` | [`disorder`](tls.md#disorder) with [`split-mode`](tls.md#split-mode) `chunk` |
| `fake` | `ttl ok` | [`fake-preflight`](tls.md#fake-preflight) of `1` or more, such as `2` |
| `fake` and `server` | `seq_offset` or `ack_offset` `ok up to -M`, and the same line under `server` `drops at -N or below` or `drops at every offset` | [`fake-seq-offset`](tls.md#fake-seq-offset) or [`fake-ack-offset`](tls.md#fake-ack-offset) inside both ranges. See [Offset Search](probe.md#offset-search). |
| `fake` and `server` | `bad_md5 ok`, and `bad_md5 drops` under `server` | [`fake-bad-md5sig`](tls.md#fake-bad-md5sig) |
| `hops(tcp)`, `hops(udp)` | `gap G` | [`offset`](desync.md#offset) of `[desync.fake-ttl]` of `-G`, such as `1` for `gap -1` |
| `quic` | `status censored` and `fake ok` | [`[desync.quic] fake-preflight`](quic.md#fake-preflight) (SOCKS5 and TUN modes) |
| - | `status censored` and `fake x` | [`[desync.quic] mode = "drop"`](quic.md#mode), so browsers fall back to TCP (SOCKS5 and TUN modes) |

The `fake` and `server` rows change the fakes that `fake-preflight` sends; use them with it.

## 3. Check With Live Test

With `--try-recommended`, probe has already run the recommended cases with [`spoofdpi livetest`](livetest.md). Otherwise, try the recommended options, or settings of your own, one case each:

```console
$ sudo spoofdpi livetest --repeat 10 --host example.org \
    --add "--desync-tls-split-mode chunk:8" \
    --add "--desync-tls-split-mode chunk --desync-tls-disorder" \
    --add "--desync-tls-fake-preflight 2 --desync-tls-fake-seq-offset -4096 --desync-fake-ttl-offset 1"
```

Compare how many requests passed in each case. The `best` block shows the winning case for each site; keep its settings.

## 4. Put Them in Your Config

If one set of settings works for every site, put it in the global sections of your [config file](overview.md#config-file-path):

```toml
[desync.tls]
split-mode = "chunk"
disorder = true
```

If sites need different settings, give each its own [rules](rules.md), one for each section:

```toml
[[desync.tls.rules]]
name = "example.org"
match = { domains = ["example.org", "*.example.org"] }
fake-ttl = { offset = 1 }
fake-preflight = 2
fake-seq-offset = -4096

[[desync.quic.rules]]
name = "example.org"
match = { domains = ["example.org", "*.example.org"] }
fake-ttl = { offset = 1 }
fake-preflight = 2
```
