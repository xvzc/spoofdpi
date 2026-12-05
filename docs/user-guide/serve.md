# Serve

`spoofdpi serve` runs the server. spoofdpi runs it when no command is given, so `spoofdpi` and `spoofdpi serve` are equivalent:

```console
$ spoofdpi serve --desync-tls-disorder
```

Its options are set in the config file or with command-line flags; see [Overview](overview.md) and the Options pages:

- [App](app.md): proxy mode, listen address, system proxy and TUN mode.
- [Connection](connection.md): timeouts.
- [DNS](dns.md): how names are resolved.
- [Desync](desync.md), [TLS](tls.md), [UDP](udp.md) and [QUIC](quic.md): how traffic is changed to get past a DPI.
- [Rules](rules.md): settings for specific domains and addresses.

For sample config files, see [Examples](examples.md).

`spoofdpi serve --help` lists every option.
