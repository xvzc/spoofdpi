package rule

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/kentik/patricia"
	"github.com/kentik/patricia/uint32_tree"
	"github.com/xvzc/spoofdpi/internal/config"
)

// cidrTrie matches IPs against CIDR prefixes using a patricia trie.
// Search returns the longest-prefix (most specific) match.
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

// Add stores value for the given CIDR, overwriting any existing entry at that prefix.
// The prefix is the one config.CanonicalCIDR returns.
func (t *cidrTrie[T]) Add(cidr string, value T) error {
	prefix, err := config.CanonicalCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid cidr %q: %w", cidr, err)
	}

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
	return nil
}

// Search returns the value for the longest-prefix CIDR matching the given IP string.
func (t *cidrTrie[T]) Search(key string) (T, bool) {
	ip := net.ParseIP(key)
	if ip == nil {
		var zero T
		return zero, false
	}
	if ip4 := ip.To4(); ip4 != nil {
		addr := patricia.NewIPv4AddressFromBytes(ip4, 32)
		if found, idx := t.trie4.FindDeepestTag(addr); found {
			return t.values[idx], true
		}
	} else if ip16 := ip.To16(); ip16 != nil {
		addr := patricia.NewIPv6Address(ip16, 128)
		if found, idx := t.trie6.FindDeepestTag(addr); found {
			return t.values[idx], true
		}
	}
	var zero T
	return zero, false
}
