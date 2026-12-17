// Package sockpin pins spoofdpi's own sockets in TUN mode to the physical
// egress, so they do not loop back into the TUN device: the connections it
// dials, through Binder, and the raw sockets of fake packets, through
// Control. It does nothing on systems without TUN mode.
package sockpin

// Fwmark marks every socket TUN mode sends through the physical
// interface, so the capture rule, which matches only unmarked packets, passes
// them by. Any nonzero mark would do; this one avoids the bits that
// kube-proxy (0x4000, 0x8000), Cilium (0x0f00), Calico (0xffff0000) and
// Tailscale (0xff0000) use.
const Fwmark = 0x30d5
