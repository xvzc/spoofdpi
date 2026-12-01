# AGENTS.md

## Project

spoofdpi is a proxy that bypasses Deep Packet Inspection (DPI), the technique many
censorship systems use to inspect and block traffic. It fragments and desynchronizes
TLS handshakes, and can send low-TTL fake packets, so DPI middleboxes misparse the
connection while the server handles it normally. It runs as an HTTP proxy, a SOCKS5
proxy, or a TUN device, on macOS, Linux, and FreeBSD.

## Documents

Read the document for a task before you start it, and follow it.

| Document | What it covers | Read it when you |
| --- | --- | --- |
| `docs/developer-guide/build-and-run.md` | Prerequisites, running from source, building | build or run spoofdpi |
| `docs/developer-guide/code-quality.md` | Formatting and linting with golangci-lint | finish a code change |
| `docs/developer-guide/writing-tests.md` | Test conventions, including which file a test goes in | add, change or move a test |
| `docs/developer-guide/running-tests.md` | Make targets, test kinds, root and end-to-end runs | run tests, above all as root |
| `docs/developer-guide/commit-messages.md` | Conventional commit format | write a commit message |
| `docs/developer-guide/documentation.md` | MkDocs setup, when the docs must change | change behaviour, options or logs |
| `docs/user-guide/` | User-facing behaviour, one page per area | change what users see |

Do not change `docs/developer-guide/` unless the user asks for it. When you think it
needs a change, ask the user first.
