package rule

import (
	"encoding/binary"
	"net/netip"

	"github.com/kentik/patricia"
	"github.com/kentik/patricia/uint32_tree"
)

// cidrTrie matches IPs against CIDR prefixes using a patricia trie.
// SearchAll returns the values of every prefix that contains an address.
type cidrTrie[T any] struct {
	values []T
	trie4  *uint32_tree.TreeV4
	trie6  *uint32_tree.TreeV6
}

func newCIDRTrie[T any]() *cidrTrie[T] {
	return &cidrTrie[T]{
		trie4: uint32_tree.NewTreeV4(),
		trie6: uint32_tree.NewTreeV6(),
	}
}

// Add stores value for the given prefix, overwriting any existing entry at
// that prefix. The prefix must be in the canonical form config.CanonicalCIDR
// returns.
func (t *cidrTrie[T]) Add(prefix netip.Prefix, value T) {
	idx := uint32(len(t.values))
	t.values = append(t.values, value)

	bits := uint(prefix.Bits())
	if addr := prefix.Addr(); addr.Is4() {
		ip4 := addr.As4()
		t.trie4.Set(patricia.NewIPv4Address(binary.BigEndian.Uint32(ip4[:]), bits), idx)
	} else {
		ip16 := addr.As16()
		t.trie6.Set(patricia.NewIPv6Address(ip16[:], bits), idx)
	}
}

// SearchAll returns the values of every prefix that contains addr, from the
// shortest prefix to the longest. An IPv4-mapped address is matched as its
// IPv4 address, and a zone is ignored.
func (t *cidrTrie[T]) SearchAll(addr netip.Addr) []T {
	var tags []uint32
	switch addr = addr.Unmap(); {
	case addr.Is4():
		ip4 := addr.As4()
		tags = t.trie4.FindTagsAppend(
			nil, patricia.NewIPv4Address(binary.BigEndian.Uint32(ip4[:]), 32),
		)
	case addr.Is6():
		ip16 := addr.As16()
		tags = t.trie6.FindTagsAppend(nil, patricia.NewIPv6Address(ip16[:], 128))
	}
	if len(tags) == 0 {
		return nil
	}
	values := make([]T, len(tags))
	for i, idx := range tags {
		values[i] = t.values[idx]
	}
	return values
}
