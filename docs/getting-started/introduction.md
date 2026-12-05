![Image title](../static/banner.jpg)

# Introduction

**spoofdpi** is a proxy that bypasses *[Deep Packet Inspection (DPI)](https://en.wikipedia.org/wiki/Deep_packet_inspection)* by manipulating TLS and QUIC packets. It runs on macOS, Linux and FreeBSD.

## Features

- **High Performance**: Low latency achieved through the Go runtime and cache
- **Built-in DNS Resolver**: Use built-in DNS resolvers without a need to change system settings
- **Flexible Rules**: Per-domain and per-CIDR rules to skip or tune the bypass
- **Easy Configuration**: Simple setup via a [TOML](https://toml.io/en/) file

