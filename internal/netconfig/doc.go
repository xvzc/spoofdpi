// Package netconfig runs the jobs that change and restore the operating
// system's network configuration for a spoofdpi run, and reports what a
// reset or an earlier run left behind. Two subpackages build such jobs:
// tunroute routes traffic into the TUN device, and sysproxy sets the
// system proxy. A third, sockpin, runs no jobs: it pins spoofdpi's own
// sockets to the physical egress. The server command, internal/cmd/serve,
// uses all three.
package netconfig
