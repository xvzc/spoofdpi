# AGENTS.md

## Project Description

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
| `docs/developer-guide/code-quality.md` | Formatting and linting with golangci-lint, coding conventions, package and file layout | start or finish a code change, or add a package or file |
| `docs/developer-guide/writing-tests.md` | Test conventions, including which file a test goes in | add, change or move a test |
| `docs/developer-guide/running-tests.md` | Make targets, test kinds, root and end-to-end runs | run tests, above all as root |
| `docs/developer-guide/commit-messages.md` | Conventional commit format | write a commit message |
| `docs/developer-guide/documentation.md` | MkDocs setup, when the docs must change | change behaviour or options |
| `docs/user-guide/` | User-facing behaviour, one page per area | change what users see |

Do not change `docs/developer-guide/` unless the user asks for it. When you think it
needs a change, ask the user first.

### Writing the User Guide

Write `docs/user-guide/` for people who run spoofdpi, concisely and clearly.
Cover what users need to use it: each option's default, effect and
requirements, and how to move from a deprecated name.

Leave out:

- How the code works. Explain it in a code comment instead.
- What spoofdpi prints, such as logs, warnings and error messages.
- How spoofdpi handles mistakes, invalid input and edge cases, and why. Show
  the correct usage instead.
