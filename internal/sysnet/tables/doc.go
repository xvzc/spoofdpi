// Package tables changes and lists the kernel's routing tables and, on
// Linux, its policy routing rules, over netlink on Linux and over the
// routing socket on darwin and FreeBSD. Changing them needs root, or
// CAP_NET_ADMIN on Linux.
//
// Its files are grouped by role:
//   - route_*: the entries of the routing tables, which AddRoute and
//     DeleteRoute write and Routes lists.
//   - rule_*: the Linux policy routing rules, which AddRule and DeleteRule
//     write and Rules lists.
//
// The *_netlink.go files hold the Linux types and their conversion to and
// from the messages of the netlink package. They build on every OS, so
// that they are tested everywhere; the files with the _linux suffix talk
// to the kernel.
package tables
