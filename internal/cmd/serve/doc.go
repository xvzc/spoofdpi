// Package serve implements the server command, which runs when spoofdpi is
// started without a subcommand or as "spoofdpi serve". It loads the
// configuration, prepares the network, starts the HTTP, SOCKS5, TUN or
// intercept proxy of the app mode with its DNS client and desyncers, shows
// the terminal UI, and on shutdown restores the network configuration. It is
// the only package that changes the operating system's network
// configuration, through netconfig, apart from the nftables table that
// packetio/intercept owns for as long as the intercept proxy runs.
package serve
