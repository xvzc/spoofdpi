# Serve

`spoofdpi serve` runs the server. spoofdpi runs it when no command is given, so `spoofdpi` and `spoofdpi serve` are equivalent:

```console
$ spoofdpi serve --desync-tls-split-disorder
```

Its options are set in the config file or with command-line flags; see [Overview](overview.md) and the Options pages:

- [App](app.md): proxy mode, listen address, system proxy and TUN mode.
- [Connection](connection.md): timeouts and IP families.
- [DNS](dns.md): how names are resolved.
- [Desync](desync.md): how TLS, QUIC and UDP traffic is changed to get past a DPI.
- [Per-Site Rules](rules.md): settings for specific domains and addresses.

For sample config files, see [Configuration Examples](examples.md).

`spoofdpi serve --help` lists every option.
