// Package route reads and changes the kernel's routing tables and, on
// Linux, its policy routing rules: over netlink on Linux, over the routing
// socket on darwin and FreeBSD, and, for lookups, with iphlpapi's
// GetBestRoute2 on Windows. Changing them needs root, or CAP_NET_ADMIN on
// Linux.
//
// Its files are grouped by role, each with its API declared in <role>.go:
//   - lookup_*: the kernel's route to a destination (Lookup), the prefix
//     of that route (PrefixTo), the primary IPv4 default route on darwin
//     and FreeBSD (LookupDefaultV4), and the errors of a missing route
//     (ErrNoIPv4, ErrNoIPv6).
//   - table_*: the entries of the routing tables (Entry, whose fields
//     differ by OS), which Add and Delete write and List lists.
//     table_linux.go also exports what only Linux routes have:
//     DeleteAmbiguous, ScopeUniverse, ScopeLink and TypeUnicast.
//   - rule_*: the Linux policy routing rules, which AddRule and DeleteRule
//     write and Rules lists. As an exception, their API is declared in
//     rule_linux.go and builds on Linux only, so that a use on another
//     system fails to compile.
//
// The netlink package speaks Linux rtnetlink, and the internal rtsock
// package holds the routing socket plumbing that lookups and table writes
// share on darwin and FreeBSD.
package route
