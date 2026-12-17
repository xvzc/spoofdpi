// Package netif configures network interfaces: over netlink on Linux, and
// with the kernel's interface ioctls on darwin and FreeBSD. It sets
// addresses and brings interfaces up and down; on darwin and FreeBSD it
// also reads and sets interface flags, and, on FreeBSD, destroys a cloned
// interface and asks whether a process holds a tun open. It replaces the
// ip and ifconfig commands of TUN mode.
//
// Linux names a link by its interface index; darwin and FreeBSD name an
// interface by its name.
//
// Errors wrap the kernel's errno, so callers test them with errors.Is and the
// values of golang.org/x/sys/unix, such as unix.ENXIO for a missing
// interface on darwin and FreeBSD and unix.ENODEV for a missing link on
// Linux. IPv6 addresses need a 64-bit FreeBSD; on 32-bit FreeBSD
// AddAddress and DeleteAddress fail for them with errors.ErrUnsupported.
// On other systems the package is empty. The ifinfo subpackage tells what
// kind of link an interface is on.
package netif
