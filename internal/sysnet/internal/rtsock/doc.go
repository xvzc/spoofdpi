// Package rtsock is the routing socket plumbing, route(4), that route
// lookups and table writes share on darwin and FreeBSD: it opens the
// socket, numbers the messages, converts addresses and sends RTM_GET.
package rtsock
