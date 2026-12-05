# Connection Configuration

Settings for network connection timeouts. The TTL of fake packets is set in the [`[desync]` section](desync.md#fake-ttl-default).

## `tcp-timeout`

`type: uint32`

### Description

Specifies the timeout (in milliseconds) for TCP connections. `(default: 10000, min: 1, max: 3600000)`

The timeout applies to each address tried.

In TUN mode, a TCP connection uses the `tcp-timeout` of the rule matched by its destination address; a rule matched only by the SNI does not change it (see [Rule Selection](rules.md#rule-selection)).

In HTTP and SOCKS5 mode, it also limits how long the proxy waits for a client's request.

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

A UDP flow closes after this long without traffic.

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
