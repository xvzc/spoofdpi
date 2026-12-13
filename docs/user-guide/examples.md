# Configuration Examples

Example configurations.

## Basic Setup

A minimal configuration that uses DNS over HTTPS (DoH), with the default DPI bypass.

```toml
[dns]
mode = "https"
https-url = "https://dns.google/dns-query"
```

## Aggressive Bypass

If the default settings are not enough, you can try more aggressive settings. This configuration uses multiple fake packets and disorders the Client Hello.

```toml
[desync]
tls-fake-preflight = 5
tls-fake-preflight-data = [0x16, 0x03, 0x01] # Simple fake Client Hello prefix
tls-split-disorder = true
tls-split = "mode=chunk:size=1"
```

## Rule-Based Routing

Route traffic differently based on the domain or IP address.

```toml
# Bypass DPI for specific blocked site
[[desync.rules]]
name = "unblock site"
match = { domains = ["blocked-site.com"] }
tls-fake-preflight = 2
tls-split-disorder = true

# Use local network directly (no processing)
[[desync.rules]]
name = "local bypass"
match = { cidrs = ["192.168.0.0/16"] }
tls-skip = true
```
