# Connection Configuration

Settings for network connection timeouts.

## `tcp-timeout`

`type: uint32`

### Description

Specifies the timeout (in milliseconds) for TCP connections. `(default: 10000, min: 1, max: 3600000)`

The timeout applies to each connection attempt. When a name resolves to several addresses, the attempts to further addresses start 250 ms apart (see [Record Types](dns.md#record-types)), so connecting can take longer than the timeout in total.

In TUN mode, a TCP connection uses the `tcp-timeout` of the rule matched by its destination address; a rule matched only by the SNI does not change it (see [Rule Selection](rules.md#rule-selection)).

In HTTP and SOCKS5 mode, it also bounds how long the proxy waits for a client's request after the client connects. A client that sends no request in time, or speaks another protocol, is disconnected.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --tcp-timeout 5000
```

**TOML Config**
```toml
[connection]
tcp-timeout = 5000
```

---

## `udp-idle-timeout`

`type: uint32`

### Description

Specifies the idle timeout (in milliseconds) for UDP connections. `(default: 120000, min: 1, max: 3600000)`

The connection will be closed if there is no read/write activity for this duration. Each read or write operation resets the timeout.

The default follows RFC 4787, which requires a UDP mapping idle timeout of at least 2 minutes, so quiet flows such as games or VoIP keep their mapping.

### Usage

**Command-Line Flag**
```console
$ spoofdpi --udp-idle-timeout 30000
```

**TOML Config**
```toml
[connection]
udp-idle-timeout = 30000
```

The TTL of fake packets is set in the [`[desync]` section](desync.md#fake-ttl-default).
