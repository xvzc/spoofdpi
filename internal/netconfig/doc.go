// Package netconfig changes and restores the operating system's network
// configuration for a spoofdpi run: the routes and rules that capture traffic
// into the TUN device, and the leftovers of runs that crashed. It also pins
// spoofdpi's own sockets to the physical egress, so they do not loop back into
// the TUN device. The sysproxy subpackage builds on its jobs and leftovers for
// the system proxy. Only the server command, internal/cmd/serve, uses it.
package netconfig
