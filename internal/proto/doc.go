// Package proto parses and builds the wire formats that spoofdpi reads and
// sends: TLS records, Client Hellos and alerts, QUIC Initial packets and
// their crypto frames, HTTP requests and responses, and SOCKS5 requests and
// replies. It does no I/O of its own beyond reading from the reader it is
// given. It is a foundation package, so it does not import the OS adapters or
// the layers above it.
package proto
