# Probe

`spoofdpi probe` measures hop counts to sites, checks how a DPI blocks them over TLS and QUIC and whether fake packets fool it, and checks how the servers handle fake packets that reach them:

```console
$ sudo spoofdpi probe --host www.example.com --host example.org --host blocked.example
probe: dns: udp (8.8.8.8:53)
probe: safe-sni: www.example.net
www.example.com (203.0.113.10)
  https
    status      clear
    hops(tcp)   11 actual / 11 learned
    server
      bad_sni      answers
      seq_offset   drops at -1024 or below; breaks (alert 50) at -512
      ack_offset   drops at -32768 or below; breaks (bad sni) at -16384
      bad_md5      drops
  quic
    status      clear
    hops(udp)   11 actual / 11 learned
    server      ok

example.org (203.0.113.20)
  https
    status      censored
    hops(tcp)   10 actual / 9 learned (gap -1)
    dpi
      type      RST
      chunks    reassembled, passes at 8 bytes or less
      disorder  ok
      position  4
      fake
        ttl          ok
        seq_offset   ok up to -8192 (x at -16384)
        ack_offset   ok up to -65536 (x at -131072)
        bad_md5      x
    server
      bad_sni      answers
      seq_offset   drops at every offset
      ack_offset   drops at -131072 or below; breaks (reset) at -65536
      bad_md5      drops
  quic
    status      censored
    hops(udp)   10 actual / 9 learned (gap -1)
    dpi
      fake      ok
    server      ok
  recommended
    match.domains=["example.org"], tls-split="mode=chunk:size=8"
    match.domains=["example.org"], tls-split="mode=chunk:size=11", tls-split-disorder=true
    match.domains=["example.org"], tls-fake-preflight=2, fake-ttl-offset=1
    match.domains=["example.org"], tls-fake-preflight=2, tls-fake-seq-offset=-64, fake-ttl-offset=1
    match.domains=["example.org"], quic-fake-preflight=2, fake-ttl-offset=1

blocked.example (198.51.100.40)
  https
    status      unreachable
  quic
    status      unknown (no reply)
    hops(udp)   no reply
```

!!! warning
    Stop spoofdpi before you probe if it runs in TUN mode. A spoofdpi in TUN mode routes the probe's own packets, so the probe measures spoofdpi instead of the network. A spoofdpi in HTTP or SOCKS5 mode does not affect the probe.

For its options, see [Probe Options](probe-options.md).

## What It Measures

`actual` is the measured number of routers to the server. `learned` is the hop count
spoofdpi would learn from the server's replies, before [`fake-ttl-offset`,
`fake-ttl-min` and `fake-ttl-max`](desync.md#fake-ttl-offset) apply. A gap between them
means spoofdpi's fake packets get a wrong TTL. A transparent or SYN proxy on the path
makes both TCP values, and the DPI checks, refer to the proxy.

## QUIC Status

The `status` line of the `quic` section tells whether a DPI on the path blocks the site over QUIC. probe sends a QUIC Initial for `example.com`, a name the DPI is not expected to block, then one for the site, and compares the answers.

| Value | Meaning |
| :--- | :--- |
| `clear` | The server answered the site's Initial. |
| `censored` | The server answered the `example.com` Initial, but not the site's: no answer came back, or an ICMP error did. |
| `unreachable` | Both Initials got an ICMP host or network unreachable. |
| `unknown (no QUIC v1)` | The server does not speak QUIC v1. |
| `unknown (no QUIC)` | Nothing listens on the target's UDP port on the server. |
| `unknown (no reply)` | The server answered neither Initial. |
| `unknown (local error <ERRNO>)` | Sending an Initial failed on this host, for example `local error EMFILE`. |
| `?` | A [residual block](#residual-block) from an earlier target at the same address did not clear. The `note` line says why. |

A `note` line under `status` holds notes about the check, separated by `; `.

### QUIC Caveats

- probe's ClientHello fits in one Initial packet. Browsers split theirs over two Initial packets, which some DPI systems do not reassemble, so a `censored` site may still work in a browser.
- The `hops(udp)` probe is not a QUIC v1 packet. A network that blocks all QUIC v1 traffic therefore gives `unknown (no reply)` while `hops(udp)` is still measured.
- A server that ignores Initials for names it does not serve gives `unknown (no reply)`.

### QUIC Fake and Server Checks

probe sends a fake Initial for the safe-sni name (see [`--safe-sni`](probe-options.md)) before the real one. `fake` (censored sites only) tells whether the DPI is fooled. `server` tells whether a fake that reaches the server is harmless.

| Line | Value | Meaning |
| :--- | :--- | :--- |
| `fake` | `ok` | The DPI took the fake for the flow's Initial. spoofdpi's QUIC fakes, with a TTL like this one, should get through. |
| - | `x` | The site's Initial was blocked as without the fake. |
| `server` | `ok` | A fake that reaches the server is harmless. |
| - | `breaks (<what happened>)` | The real Initial got no answer after the fake: `no reply`, `unreachable` or `port unreachable`. |
| `fake`, `server` | `unknown (<reason>)`, `?` | The check could not run, or a [residual block](#residual-block) kept it from running. The result is not known. |

Where the safe-sni name is itself blocked, the DPI may block the flow because of the fake: `fake` can then show `x`, and `server` `breaks`, whatever the site and the server do.

## DPI Checks

probe checks how a DPI on the path treats the site's TLS ClientHello on the target's TCP port. The checks run in this order, and stop when there is nothing more to learn:

1. block: whether the ClientHello in one piece gets through. If it does, the site is `clear` and the other DPI checks do not run.
2. `chunks`: the largest `tls-split = "mode=chunk"` size that gets through.
3. `disorder`: whether `tls-split-disorder` gets through.
4. `position`: the hop the DPI is at. For a DPI that drops silently, this needs root.
5. `fake`: for a `censored` site, whether fakes fool the DPI and which offsets work. This needs root.

The [server check](#server-check) runs after them for every `clear` or `censored` site.

### Lines

The `dpi` subsection is there only when the status is `censored`.

| Line | Value | Meaning |
| :--- | :--- | :--- |
| `status` | `clear` | The ClientHello got through. |
| - | `censored` | The ClientHello was blocked. The `dpi` subsection says how. |
| - | `unreachable` | No connection to the server completed. |
| - | `unknown (connect failed)` | No connection completed, although one of the TCP hop count measurement did. |
| - | `unknown (<reason>)` | The check failed on this host, for example `local error EMFILE`. |
| - | `?` | A [residual block](#residual-block) kept the checks from running. The `note` line says why. |
| `type` | `RST` | The connection was reset. |
| - | `silent` | Nothing came back within `--timeout`. |
| - | `other (<detail>)` | Another answer, such as `TLS alert 40`, `closed` for a FIN, or `unexpected reply` for an injected page. |
| `chunks` | `not reassembled` | 35-byte chunks already get through: the DPI looks at single segments. |
| - | `reassembled, passes at N bytes or less` | The DPI reassembles larger chunks, but not chunks of `N` bytes. spoofdpi's `tls-split = "mode=chunk:size=N"`, or a smaller size, should get through. |
| - | `reassembled` | Even 2-byte chunks are blocked. |
| `disorder` | `ok` | The disordered chunks got through. |
| - | `x (DPI reorders segments)` | Blocked, although the DPI also reassembles chunks sent in order: it reorders segments too. |
| - | `x (blocked on out-of-order segments)` | Blocked, although chunks sent in order are not reassembled: the DPI blocks the disorder itself. |
| `position` | `N` | The DPI is `N` hops away. |
| - | `unknown` | A DPI that resets sent no RST at any TTL up to the hop count. |
| `fake` | - | A subsection with one line per fake tried: `ttl`, `seq_offset`, `ack_offset` and `bad_md5`. Only `ttl` is shown when it is not `ok`. |
| `ttl`, `bad_md5` | `ok` | The DPI took the fake for the connection's ClientHello. spoofdpi with this fake, and a TTL like this one, should get through. |
| - | `x` | The site's ClientHello was blocked as without the fake. |
| `seq_offset`, `ack_offset` | `ok up to -M (x at -F)` | spoofdpi with an offset from `-1` to `-M` should get through. |
| - | `ok at every offset` | Every offset tried, down to `-2147483648` (-2^31), fooled the DPI. |
| - | `x` | The offsets `-1` and `-2` did not fool the DPI. |
| - | `UNSTABLE` | See [Offset Search](#offset-search). |
| `position`, `fake` | `unknown (needs root)` | Packet capture is unavailable. See [Root and Packet Capture](#root-and-packet-capture). |
| `fake` | `unknown (fake packets unavailable)` | Fake packets cannot be sent on this interface, by spoofdpi either. |
| Any other line | `unknown (<reason>)` | The check could not run or failed on this host. The result is not known. |
| `chunks`, `disorder`, `position`, `fake` | `?` | A [residual block](#residual-block) spoiled the check or kept it from running. The note says why. |
| `note` | - | Notes about the checks, separated by `; `. |

### Residual Block

Many DPI systems keep blocking a server for a while after a blocked connection. probe detects this with a ClientHello for `example.com`. When a block remains, the affected lines show `?` and the `note` line says why. Targets at the same address run one after another, and a later one waits up to 60 seconds for an earlier block to clear.

### Server Check

Shows whether a fake that reaches the server, for example with a wrong hop count, breaks the connection. A fake the server drops is safe to use. The check runs for every `clear` or `censored` site and needs root.

For a censored site this needs `bad_sni` to be `answers`; otherwise the subsection is `unknown (server rejects unknown SNI)`. The `bad_sni` line shows how the server answers a ClientHello for a name it does not host; for a `clear` site it is for reference only.

| Line | Value | Meaning |
| :--- | :--- | :--- |
| `bad_sni` | `answers` | The server answers a ClientHello for a name it does not host with a ServerHello. |
| - | `alert N (<name>)` | It answers with a TLS alert, such as `alert 112 (unrecognized_name)`. |
| - | `closed`, `reset`, `silent` | It closes the connection, resets it, or does not answer within `--timeout`. |
| `bad_md5` | `drops` | The server dropped the fake. |
| - | `breaks (<what happened>)` | The fake broke the connection: `reset`, `alert N`, `timeout`, `closed`, `unexpected reply`, or `bad sni` when the server answered the fake's own ClientHello. |
| `seq_offset`, `ack_offset` | `drops at -N or below; breaks (<what happened>) at -B` | The server drops fakes at offsets `-N` and below, and takes them (with this result) at `-B`. |
| - | `drops at every offset` | The server dropped the fakes at `-1` and `-2`. |
| - | `breaks at every offset (<what happened>)` | The server took the fakes at every offset tried, down to `-2147483648` (-2^31). |
| - | `UNSTABLE` | See [Offset Search](#offset-search). |
| `server` | `unknown (<reason>)`, `?` | The check could not run, or a [residual block](#residual-block) kept it from running. For `needs root` and `fake packets unavailable`, see [Lines](#lines). |
| Any other line | `unknown (<reason>)` | The fake could not be tried on this host. The result is not known. |

### Offset Search

The `fake` and server checks try `tls-fake-seq-offset` and `tls-fake-ack-offset` at
`-1`, `-2`, `-4` … `-2^31` and report where the outcome changes. The true boundary lies
between the two values shown. `UNSTABLE` means the outcome flipped back.

A server typically drops a fake whose `seq_offset` is at least the fake's length in
magnitude. The fake is as long as the real ClientHello (see
[Fake Packets](#fake-packets)).

An offset inside both ranges, that is, one from `-1` to `-M` in the `fake` check and at
`-N` or below in the server check, fools the DPI and is safe even when the fake reaches
the server, for example because the hop count is wrong. In the example above, the server
of `example.org` drops the `seq_offset` fakes at every offset, so any
`tls-fake-seq-offset` from `-1` to `-8192` is both. Its `ack_offset` ranges do not meet:
the DPI is fooled down to `-65536`, and the server drops the fakes from `-131072` down.
Whether an offset between them is both is not known, so test one there, such as
`-100000`, before relying on it.

### Fake Packets

The fake is spoofdpi's default fake ClientHello: one for the safe-sni name, padded to the length of the real ClientHello.

### Caveats

- The ClientHello is Go's own, with ALPN `h2` and `http/1.1` and a post-quantum key share, about 1.3 to 1.8 KB. A DPI that tells clients apart by their ClientHello fingerprint may treat a browser's differently.
- An IP address in `--host` sends a ClientHello with no SNI, as browsers do.
- On macOS, the disordered chunks may be retransmitted only after a retransmission timeout of a second or more. With a short `--timeout`, `disorder` may show `x` for a DPI that lets them through.
- The TTL of the `fake` check comes from the actual TCP hop count, not from the learned one: `ok` says that spoofdpi gets through with a fake TTL like it, which needs a learned hop count without a gap.
- Probing a blocked site sends many connections and is visible to the network operator.

## Report

One block per target, headed by the host, with its port when that is not `443`, and its address, with an `https` and a `quic` section, and a [`recommended`](#recommended-cases) section for a censored site. For a target given as `https://` or `quic://`, the section of the checks it does not get shows only its hop counts (see [Targets](probe-options.md#targets)).

A hop line is `ACTUAL / LEARNED`, followed by notes in parentheses:

| Part | Meaning |
| :--- | :--- |
| `N actual` | The actual hop count. |
| `over N actual` | Nothing got through within `--max-ttl`: the actual hop count is more than `N`. |
| `N learned` | The learned hop count. |
| `-` | There is no learned hop count: packet capture is unavailable, the reply was not captured, or there was no reply to learn from. |

| Note | Meaning |
| :--- | :--- |
| `gap -1`, `gap +2` | The learned hop count minus the actual one, with its sign. A negative gap means spoofdpi would learn fewer hops than there are, so its fake packets may expire before they reach the DPI. A positive gap means it would learn more, so its fake packets may reach the server. |
| `path varies` | Some TTL above the actual hop count did not get through. The path probably differs between connections, for example under load balancing, so spoofdpi's own connections may take a longer path. |
| `learned varies 11,12` | The server's replies give different learned values. |

## Recommended Cases

The `recommended` section lists, one per line, the desync rules built from the results
of a site that is `censored` over TLS or QUIC: candidates to confirm with
[`spoofdpi livetest`](livetest.md), not settings known to work. Each line is a
[`--desync-rule`](rules.md#rules-on-the-command-line) value whose `match` is the site:
its host name, or its IPv4 address as a `/32` CIDR. The fake rules send `2` fakes, and
add `fake-ttl-offset` to make up for a gap in the hop counts. The section is left out
when no result suggests a setting. For how each result maps to a setting, see
[Finding Settings That Work](finding-settings.md).

With `--try-recommended`, probe runs the recommended rules with livetest itself. Each
rule is one case, once, with a `match` of every site that recommended it, and requests
only those sites: over HTTPS for a rule of `tls-*` options, and over QUIC for a rule of
`quic-*` options. `default` runs against every site of the cases, so sites without a
recommended rule are not requested. The `--dns-*` options given to probe go to livetest
as [server options](livetest-options.md#server-options), and so does the safe-sni name.
probe runs the cases after waiting up to 60 seconds for any
[residual block](#residual-block) at the censored sites to clear; a site whose block
does not clear is left out.

## Root and Packet Capture

The learned hop counts, the `position` of a silent DPI, and the `fake` and server checks need packet capture, usually root. Without it, they show `-` or `unknown (needs root)` and the rest still runs. Capture uses the default-route interface, so servers reached through another interface, such as a split VPN, are not learned.

## Timing

With the defaults, the hop counts of a site take about 10 seconds on macOS and FreeBSD, less on Linux; with root, the server check adds 5 to 30 seconds. A blocked site can take several minutes, and a target that shares an address with an earlier blocked one may wait up to a minute for each residual block to clear. Lower `--timeout` to make a run shorter.

## Exit Status

probe exits with `1` on an invalid option, and with `0` once it has run, whatever the results. Ctrl+C stops it and prints the results so far. Once `--try-recommended` has started livetest, probe exits as [livetest](livetest.md) does.
