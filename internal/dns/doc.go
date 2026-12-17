// Package dns resolves domain names for the proxies. A Client looks a name
// up for the requested IP families over DNS-over-HTTPS, plain UDP, or the
// system resolver, and caches every answer. It does not choose which of the
// addresses to dial; that is proxy.HostResolver.
package dns
