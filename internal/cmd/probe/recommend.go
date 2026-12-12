package probe

import (
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// fakePreflight is the number of fake packets the recommended fake rules
// send.
const fakePreflight = "2"

// recommendation is a desync rule that the results of a target suggest,
// to be confirmed with livetest.
type recommendation struct {
	// body is the rule's options, as keys of a --desync-rule value, without
	// its match.
	body string
	// quic is set for a rule of QUIC options, and unset for one of TLS
	// options.
	quic bool
}

// recommend returns the rules that the results of r suggest. A check
// counts only when it is done and has no Reason. The TLS rules are only for
// a censored site, and the QUIC one only for a site whose QUIC is censored.
func recommend(r Result) []recommendation {
	var recs []recommendation
	if censored(r.DPI.Block) {
		for _, body := range tlsBodies(r) {
			recs = append(recs, recommendation{body: body})
		}
	}
	if r.QUIC.Status == QUICCensored {
		if body, ok := quicBody(r); ok {
			recs = append(recs, recommendation{body: body, quic: true})
		}
	}
	return recs
}

// tlsBodies returns the bodies of the rules of the DPI and server checks.
func tlsBodies(r Result) []string {
	var bodies []string
	d := r.DPI
	if c := d.Chunks; c.State == StepDone && c.Reason == "" && c.PassAt > 0 {
		bodies = append(bodies, chunkSplitKey(c.PassAt))
	}
	if o := d.Disorder; o.State == StepDone && o.Reason == "" && o.Pass {
		bodies = append(bodies, chunkSplitKey(o.Size)+", tls-split-disorder=true")
	}

	// The other fakes are tried only when the one of the ttl line gets
	// through.
	f := d.Fake
	if f.State != StepDone || f.Reason != "" || !passed(f.TTL) {
		return bodies
	}
	gapKeys := gapOffset(r.TCPMismatch)
	fake := func(keys ...string) {
		bodies = append(bodies, strings.Join(
			slices.Concat([]string{"tls-fake-preflight=" + fakePreflight}, keys, gapKeys),
			", "))
	}
	fake()

	// The variants below change the fakes, so they also need the server
	// to drop the fakes that reach it.
	s := r.Server
	if !s.Measured || s.State != StepDone || s.Reason != "" {
		return bodies
	}
	for _, o := range []struct {
		name string
		fake FakeOffsetResult
		srv  ServerOffsetResult
	}{
		{"seq", f.SeqOffset, s.SeqOffset},
		{"ack", f.AckOffset, s.AckOffset},
	} {
		if x, ok := offset(o.fake, o.srv); ok {
			fake(fmt.Sprintf("tls-fake-%s-offset=-%d", o.name, x))
		}
	}
	if b := s.BadMD5; passed(f.BadMD5) && b.State == StepDone && b.Reason == "" &&
		b.Drops {
		fake("tls-fake-bad-md5sig=true")
	}
	return bodies
}

// quicBody returns the body of the rule of the QUIC fake check, if the
// fake fools the DPI.
func quicBody(r Result) (string, bool) {
	f := r.QUIC.DPI.Fake
	if f.State != StepDone || f.Reason != "" || !f.Pass {
		return "", false
	}
	return strings.Join(append([]string{"quic-fake-preflight=" + fakePreflight},
		gapOffset(r.UDPMismatch)...), ", "), true
}

// ruleValue returns the --desync-rule value of body for targets: a match
// of their IPv4 addresses, each as a /32 CIDR, and of their host names, each
// once, then body. A host name loses one trailing dot, which the server's
// domain patterns do not take and its matching ignores. Hosts and addresses
// are ASCII, so a Go quoted string is a TOML string too.
func ruleValue(targets []Target, body string) string {
	var domains, cidrs []string
	for _, t := range targets {
		list, v := &domains, strconv.Quote(strings.TrimSuffix(t.Host, "."))
		if addr, err := netip.ParseAddr(t.Host); err == nil && addr.Is4() {
			list, v = &cidrs, strconv.Quote(addr.String()+"/32")
		}
		if !slices.Contains(*list, v) {
			*list = append(*list, v)
		}
	}
	var keys []string
	if len(domains) > 0 {
		keys = append(keys, "match.domains=["+strings.Join(domains, ", ")+"]")
	}
	if len(cidrs) > 0 {
		keys = append(keys, "match.cidrs=["+strings.Join(cidrs, ", ")+"]")
	}
	return strings.Join(append(keys, body), ", ")
}

// passed reports whether the fake v got through.
func passed(v FakeVariantResult) bool {
	return v.State == StepDone && v.Reason == "" && v.Pass
}

// gapOffset returns the fake-ttl-offset key that makes up for
// the gap mismatch returns, the learned minus the actual hop count, if any.
// spoofdpi's fake TTL is the learned hop count minus 1 plus the offset, 0
// by default, so an offset of minus the gap gives it the TTL of the actual
// hop count minus 1, as without the gap. It returns none for an offset out
// of the key's range.
func gapOffset(mismatch func() (int, bool)) []string {
	gap, ok := mismatch()
	if !ok {
		return nil
	}
	v := -gap
	if v < math.MinInt8 || v > math.MaxInt8 {
		return nil
	}
	return []string{"fake-ttl-offset=" + strconv.Itoa(v)}
}

// offset returns the magnitude X of an offset that both fools the DPI and
// is dropped by the server, by the results of the fake and the server
// searches of one line: the lower middle power of two of the ones both
// ranges share. It reports false when the ranges do not meet.
func offset(fake FakeOffsetResult, srv ServerOffsetResult) (x int64, ok bool) {
	if fake.State != StepDone || fake.Reason != "" || fake.MaxPass == 0 ||
		srv.State != StepDone || srv.Reason != "" {
		return 0, false
	}
	m := fake.MaxPass
	if fake.MinFail == 0 {
		m = maxOffset
	}
	n := srv.DropsFrom
	// n is 0 when the server drops no offset.
	if n == 0 || n > m {
		return 0, false
	}
	// n and m are powers of two.
	lo, hi := bits.TrailingZeros64(uint64(n)), bits.TrailingZeros64(uint64(m))
	return 1 << (lo + (hi-lo)/2), true
}

// chunkSplitKey returns the tls-split key that sends chunks of size bytes.
func chunkSplitKey(size int) string {
	return `tls-split="mode=chunk:size=` + strconv.Itoa(size) + `"`
}
