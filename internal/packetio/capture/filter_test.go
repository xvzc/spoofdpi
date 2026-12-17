package capture

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

func TestFilter_Constructors(t *testing.T) {
	hosts := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	tests := []struct {
		name string
		got  Filter
		want Filter
	}{
		{
			"synacks",
			SynAcks(bothFamilies),
			Filter{Match: MatchSynAcks, Families: bothFamilies},
		},
		{"udp", UDP(ipv6Only), Filter{Match: MatchUDP, Families: ipv6Only}},
		{
			"tcp hosts",
			TCPHosts(hosts),
			Filter{Match: MatchTCPHosts, Families: ipv4Only, Hosts: hosts},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.got)
			assert.NoError(t, tc.got.validate())
		})
	}
}

func TestFilter_validate(t *testing.T) {
	hosts := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	tests := []struct {
		name    string
		filter  Filter
		wantErr error
	}{
		{"synacks no family", SynAcks(0), ErrNoFamily},
		{"udp no family", UDP(0), ErrNoFamily},
		{"tcp hosts no family", Filter{Match: MatchTCPHosts, Hosts: hosts}, ErrNoFamily},
		{"zero match", Filter{Families: ipv4Only}, ErrInvalidFilter},
		{"unknown match", Filter{Match: 99, Families: ipv4Only}, ErrInvalidFilter},
		{
			"hosts on synacks",
			Filter{Match: MatchSynAcks, Families: ipv4Only, Hosts: hosts},
			ErrInvalidFilter,
		},
		{
			"hosts on udp",
			Filter{Match: MatchUDP, Families: ipv4Only, Hosts: hosts},
			ErrInvalidFilter,
		},
		{
			"tcp hosts over IPv6",
			Filter{Match: MatchTCPHosts, Families: ipv6Only},
			ErrInvalidFilter,
		},
		{
			"tcp hosts over both",
			Filter{Match: MatchTCPHosts, Families: bothFamilies},
			ErrInvalidFilter,
		},
		{"empty hosts on tcp hosts", TCPHosts(nil), nil},
		{
			"udp over both",
			UDP(netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6)),
			nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.filter.validate()
			if tc.wantErr == nil {
				require.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}
