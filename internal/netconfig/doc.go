// Package netconfig changes and restores the operating system's network
// configuration for a spoofdpi run: the routes and rules that capture traffic
// into the TUN device, the system proxy and its PAC server, and the leftovers
// of runs that crashed. It also pins spoofdpi's own sockets to the physical
// egress, so they do not loop back into the TUN device. Only the server
// command, internal/cmd/serve, uses it.
package netconfig
