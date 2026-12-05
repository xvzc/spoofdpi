package probe

import (
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strconv"

	"github.com/xvzc/spoofdpi/internal/config"
)

// fakePreflight is the number of fake packets the recommended fake cases
// send.
const fakePreflight = "2"

// tlsFakeArgs are the options of the recommended TLS fake cases, the ones
// the fake check's fake ClientHello stands for.
var tlsFakeArgs = []string{"--desync-tls-fake-preflight", fakePreflight}

// recommend returns the options of the spoofdpi livetest cases that the
// results of r suggest, to be confirmed with livetest. A check counts only
// when it is done and has no Reason. The TLS cases are only for a censored
// site, and the QUIC one only for a site whose QUIC is censored.
func recommend(r Result) [][]string {
	var argsList [][]string
	if censored(r.DPI.Block) {
		argsList = append(argsList, tlsArgs(r)...)
	}
	if r.QUIC.Status == QUICCensored {
		if args, ok := quicArgs(r); ok {
			argsList = append(argsList, args)
		}
	}
	return argsList
}

// tlsArgs returns the options of the cases of the DPI and server checks.
func tlsArgs(r Result) [][]string {
	var argsList [][]string
	d := r.DPI
	if c := d.Chunks; c.State == StepDone && c.Reason == "" && c.PassAt > 0 {
		argsList = append(argsList, splitModeArgs(c.PassAt))
	}
	if o := d.Disorder; o.State == StepDone && o.Reason == "" && o.Pass {
		argsList = append(argsList, append(splitModeArgs(o.Size), "--desync-tls-disorder"))
	}

	// The other fakes are tried only when the one of the ttl line gets
	// through.
	f := d.Fake
	if f.State != StepDone || f.Reason != "" || !passed(f.TTL) {
		return argsList
	}
	gapArgs := gapOffset(r.TCPMismatch)
	fake := func(args ...string) {
		argsList = append(argsList, slices.Concat(tlsFakeArgs, args, gapArgs))
	}
	fake()

	// The variants below change the fakes, so they also need the server
	// to drop the fakes that reach it.
	s := r.Server
	if !s.Measured || s.State != StepDone || s.Reason != "" {
		return argsList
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
			fake(fmt.Sprintf("--desync-tls-fake-%s-offset=-%d", o.name, x))
		}
	}
	if b := s.BadMD5; passed(f.BadMD5) && b.State == StepDone && b.Reason == "" &&
		b.Drops {
		fake("--desync-tls-fake-bad-md5sig")
	}
	return argsList
}

// quicArgs returns the options of the case of the QUIC fake check, if the
// fake fools the DPI.
func quicArgs(r Result) ([]string, bool) {
	f := r.QUIC.DPI.Fake
	if f.State != StepDone || f.Reason != "" || !f.Pass {
		return nil, false
	}
	return append([]string{"--desync-quic-fake-preflight", fakePreflight},
		gapOffset(r.UDPMismatch)...), true
}

// passed reports whether the fake v got through.
func passed(v FakeVariantResult) bool {
	return v.State == StepDone && v.Reason == "" && v.Pass
}

// gapOffset returns the --desync-fake-ttl-offset option that makes up for
// the gap mismatch returns, the learned minus the actual hop count, if any.
// spoofdpi's fake TTL is the learned hop count minus 1 plus the offset, 0
// by default, so an offset of minus the gap gives it the TTL of the actual
// hop count minus 1, as without the gap. It returns none for an offset out
// of the option's range.
func gapOffset(mismatch func() (int, bool)) []string {
	gap, ok := mismatch()
	if !ok {
		return nil
	}
	v := -gap
	if v < math.MinInt8 || v > math.MaxInt8 {
		return nil
	}
	return []string{"--desync-fake-ttl-offset=" + strconv.Itoa(v)}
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

// splitModeArgs returns the split-mode option that sends chunks of size
// bytes.
func splitModeArgs(size int) []string {
	mode := "chunk"
	if size != int(config.DefaultChunkSize) {
		mode += ":" + strconv.Itoa(size)
	}
	return []string{"--desync-tls-split-mode", mode}
}
