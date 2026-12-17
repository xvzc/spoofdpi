// Package netconfig runs the jobs that change and restore the operating
// system's network configuration for a spoofdpi run, and reports what a
// reset or an earlier run left behind. Its subpackages build on it:
// tunroute routes traffic into the TUN device, sysproxy sets the system
// proxy, and sockpin pins spoofdpi's own sockets to the physical egress.
// Only the server command, internal/cmd/serve, uses them.
package netconfig
