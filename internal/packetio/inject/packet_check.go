//go:build darwin || freebsd || linux || (windows && amd64)

package inject

import (
	"errors"
	"fmt"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// protoTCP and protoUDP are the transport protocols a Packet can carry.
const (
	protoTCP = 6
	protoUDP = 17
)

// checkPacket reports why p cannot be sent by a sender of fam, including
// the hop limit of 0 that Packet refuses.
func checkPacket(p Packet, fam netutil.Family) error {
	is4 := fam == netutil.FamilyV4
	if !p.Src.IsValid() || !p.Dst.IsValid() || p.Src.Is4() != is4 || p.Dst.Is4() != is4 {
		return fmt.Errorf("addresses %v -> %v are not %v", p.Src, p.Dst, fam)
	}
	if p.Proto != protoTCP && p.Proto != protoUDP {
		return fmt.Errorf("unsupported protocol %d", p.Proto)
	}
	if p.HopLimit == 0 {
		return errors.New("hop limit 0")
	}
	return nil
}
