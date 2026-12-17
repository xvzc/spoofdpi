// Package netlink speaks Linux rtnetlink (NETLINK_ROUTE): it encodes the
// requests that look up, dump, add and delete routes, policy routing
// rules, links and addresses, sends them to the kernel and decodes the
// replies into plain message structs. It builds on Linux only.
//
// The package knows the wire format only: what a route, rule or link
// means to spoofdpi is left to its callers.
package netlink
