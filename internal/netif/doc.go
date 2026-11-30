// Package netif configures network interfaces: over netlink on Linux, and
// with the kernel's interface ioctls on darwin and FreeBSD. It sets
// addresses and brings interfaces up and down; on darwin and FreeBSD it
// also reads and sets interface flags, and, on FreeBSD, destroys a cloned
// interface and asks whether a process holds a tun open. It replaces the
// ip and ifconfig commands of TUN mode.
//
// Link reads the kind of an interface's link (physical, loopback or other)
// from the interface list of the routing sysctl on darwin and FreeBSD and
// with RTM_GETLINK on Linux; on other systems it reports every link as
// other.
//
// Linux names a link by its interface index; darwin and FreeBSD name an
// interface by its name.
//
// Errors wrap the kernel's errno, so callers test them with errors.Is and the
// values of golang.org/x/sys/unix, such as unix.ENXIO for a missing
// interface on darwin and FreeBSD and unix.ENODEV for a missing link on
// Linux. IPv6 addresses need a 64-bit FreeBSD; on 32-bit FreeBSD
// AddAddress and DeleteAddress fail for them with errors.ErrUnsupported.
// On other systems the package holds only Link and its types.
package netif
