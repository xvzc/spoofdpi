# AGENTS.md

## Project

spoofdpi is a proxy that bypasses Deep Packet Inspection (DPI), the technique many
censorship systems use to inspect and block traffic. It fragments and desynchronizes
TLS handshakes, and can send low-TTL fake packets, so DPI middleboxes misparse the
connection while the server handles it normally. It runs as an HTTP proxy, a SOCKS5
proxy, or a TUN device, on macOS, Linux, and FreeBSD.

## Developer Guide

How to build, test, lint, commit, and update the docs is in
`docs/developer-guide/`. Read it before you change code, and follow it.

## Test Files

Put each test in the test file of the source file that holds the code it tests. Do not
create test files named after a topic or a feature.

| Source | Tests | Build constraint |
| --- | --- | --- |
| `foo.go` | `foo_test.go` | none |
| `foo.go` | `foo_network_test.go` | `//go:build network` |
| `foo_linux.go` | `foo_linux_test.go` | implied by the name |
| `foo_linux.go` | `foo_linux_network_test.go` | `//go:build network && linux` |

- The `network` suffix sets no constraint by itself: the `//go:build` line must carry
  `network`, and the OS too when the file is OS-specific.
- A test that needs root ends its name in `RequireRoot` and calls
  `testutil.RequireRoot(t)`. It stays in the file of the code it tests.
- Exceptions:
  - A multi-OS source, such as `foo_bsd.go`, may have per-OS or per-arch test files,
    such as `foo_freebsd_amd64_test.go`, when the test data differs between them.
  - Tests that span the whole package go in `<package>_test.go`.
