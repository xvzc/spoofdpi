package dns

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestQueryTypes(t *testing.T) {
	tcs := []struct {
		name     string
		families config.IPFamily
		want     []uint16
	}{
		{"ipv4", config.IPFamilyIPv4, []uint16{dns.TypeA}},
		{"ipv6", config.IPFamilyIPv6, []uint16{dns.TypeAAAA}},
		{"both", bothFamilies, []uint16{dns.TypeA, dns.TypeAAAA}},
		{"empty", 0, nil},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, queryTypes(tc.families))
		})
	}
}

// answerMsg returns a reply to a query for qType with rcode, holding one
// record with ttl when a is valid.
func answerMsg(qType uint16, rcode int, a netip.Addr, ttl uint32) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion("example.test.", qType)
	msg.Response = true
	msg.Rcode = rcode
	if a.IsValid() {
		hdr := dns.RR_Header{
			Name:   "example.test.",
			Rrtype: qType,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		}
		if a.Is4() {
			msg.Answer = append(msg.Answer, &dns.A{Hdr: hdr, A: a.AsSlice()})
		} else {
			msg.Answer = append(msg.Answer, &dns.AAAA{Hdr: hdr, AAAA: a.AsSlice()})
		}
	}
	return msg
}

func TestProcessMessages_PartialAnswer(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	okA := &msgChan{msg: answerMsg(dns.TypeA, dns.RcodeSuccess, v4, 300)}

	tcs := []struct {
		name    string
		results []*msgChan
		wantTTL uint32
		wantErr bool
	}{
		{
			name: "both answered",
			results: []*msgChan{
				okA,
				{msg: answerMsg(dns.TypeAAAA, dns.RcodeSuccess, netip.Addr{}, 0)},
			},
			wantTTL: 300,
		},
		{
			name: "AAAA SERVFAIL",
			results: []*msgChan{
				okA,
				{msg: answerMsg(dns.TypeAAAA, dns.RcodeServerFailure, netip.Addr{}, 0)},
			},
			wantTTL: 30,
		},
		{
			name:    "AAAA error",
			results: []*msgChan{okA, {err: errors.New("timeout")}},
			wantTTL: 30,
		},
		{
			name: "a shorter TTL is kept",
			results: []*msgChan{
				{msg: answerMsg(dns.TypeA, dns.RcodeSuccess, v4, 10)},
				{err: errors.New("timeout")},
			},
			wantTTL: 10,
		},
		{
			name: "both SERVFAIL",
			results: []*msgChan{
				{msg: answerMsg(dns.TypeA, dns.RcodeServerFailure, netip.Addr{}, 0)},
				{msg: answerMsg(dns.TypeAAAA, dns.RcodeServerFailure, netip.Addr{}, 0)},
			},
			wantErr: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			resCh := make(chan *msgChan, len(tc.results))
			for _, r := range tc.results {
				resCh <- r
			}
			close(resCh)

			addrs, ttl, err := processMessages(context.Background(), resCh)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []netip.Addr{v4}, addrs)
			assert.Equal(t, tc.wantTTL, ttl)
		})
	}
}
