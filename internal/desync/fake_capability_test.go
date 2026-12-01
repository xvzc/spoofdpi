package desync

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

func TestFakesOffError_Error(t *testing.T) {
	err := &FakesOffError{Family: netutil.FamilyV6, Reason: "not supported yet"}
	assert.Equal(t, "fake packets are off for ipv6: not supported yet", err.Error())
}

func TestFakeCapability_CanFake(t *testing.T) {
	off4 := &FakesOffError{Family: netutil.FamilyV4, Reason: "v4 off"}
	off6 := &FakesOffError{Family: netutil.FamilyV6, Reason: "v6 off"}

	tcs := []struct {
		name   string
		v4, v6 error
		ip     net.IP
		want   error
	}{
		{"ipv4 allowed", nil, off6, net.ParseIP("203.0.113.1"), nil},
		{"ipv4-mapped is ipv4", nil, off6, net.ParseIP("::ffff:203.0.113.1"), nil},
		{"ipv6 off", nil, off6, net.ParseIP("2001:db8::1"), off6},
		{"link-local ipv6 off", nil, off6, net.ParseIP("fe80::1"), off6},
		{"ipv4 off", off4, nil, net.ParseIP("203.0.113.1"), off4},
		{"ipv6 allowed", off4, nil, net.ParseIP("2001:db8::1"), nil},
		{"nat64 address is ipv6", off4, nil, net.ParseIP("64:ff9b::102:304"), nil},
		{"nat64 address with ipv6 off", nil, off6, net.ParseIP("64:ff9b::102:304"), off6},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, NewFakeCapability(tc.v4, tc.v6).CanFake(tc.ip))
		})
	}

	t.Run("nil dst", func(t *testing.T) {
		assert.Error(t, NewFakeCapability(nil, nil).CanFake(nil))
	})
	t.Run("invalid dst", func(t *testing.T) {
		assert.Error(t, NewFakeCapability(nil, nil).CanFake(net.IP{1, 2, 3}))
	})
}

func TestFakeCapability_ZeroValue(t *testing.T) {
	for name, ip := range map[string]net.IP{
		"ipv4":    net.ParseIP("203.0.113.1"),
		"ipv6":    net.ParseIP("2001:db8::1"),
		"nil":     nil,
		"invalid": {1, 2, 3},
	} {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, FakeCapability{}.CanFake(ip))
		})
	}
}

// Skipped fakes to many servers warn once per kind of cause, though each
// reason names its server, and the warned causes do not grow with the
// servers.
func TestLogCannotFake_WarnsOncePerKind(t *testing.T) {
	resetCannotFakeWarning(t)

	var log bytes.Buffer
	logger := zerolog.New(&log).Level(zerolog.DebugLevel)

	const servers = 200
	for i := range servers {
		v4 := net.ParseIP(fmt.Sprintf("203.0.%d.%d", i/250, i%250+1))
		v6 := net.ParseIP(fmt.Sprintf("2001:db8::%x", i+1))
		logCannotFake(logger, v4, &FakesOffError{
			Family: netutil.FamilyV4,
			Kind:   "test-off",
			Reason: fmt.Sprintf("fakes to %s are off", v4),
		})
		logCannotFake(logger, v6, &FakesOffError{
			Family: netutil.FamilyV6,
			Kind:   FakesOffIPv6NoSender,
			Reason: fmt.Sprintf("fakes to %s are off", v6),
		})
	}

	warns := map[string]int{}
	var debugs int
	lines := bufio.NewScanner(&log)
	for lines.Scan() {
		var e map[string]any
		require.NoError(t, json.Unmarshal(lines.Bytes(), &e))
		if e["message"] != "skipping fake packets" {
			continue
		}
		switch e["level"] {
		case "warn":
			warns[e["family"].(string)]++
		case "debug":
			debugs++
		}
	}
	require.NoError(t, lines.Err())
	assert.Equal(t, map[string]int{"ipv4": 1, "ipv6": 1}, warns)
	assert.Equal(t, 2*servers-2, debugs)

	var keys []any
	cannotFakeWarned.Range(func(k, _ any) bool {
		keys = append(keys, k)
		return true
	})
	assert.ElementsMatch(
		t,
		[]any{"ipv4/test-off", "ipv6/ipv6-no-sender"},
		keys,
	)
}

func TestOnLocalLink(t *testing.T) {
	tcs := []struct {
		est  HopEstimate
		want bool
	}{
		{HopEstimate{Hops: 0, Source: HopSourceLearned}, true},
		{HopEstimate{Hops: 0, Source: HopSourceLearnedOther}, true},
		{HopEstimate{Hops: 1, Source: HopSourceLearned}, false},
		{HopEstimate{Hops: 0, Source: HopSourceDefault}, false},
	}

	for _, tc := range tcs {
		t.Run(tc.est.Source.String(), func(t *testing.T) {
			assert.Equal(t, tc.want, onLocalLink(tc.est))
		})
	}
}

func TestLogLocalLink(t *testing.T) {
	ip := net.ParseIP("192.0.2.1")
	tcs := []struct {
		name   string
		first  bool
		repeat zerolog.Level
		want   string
	}{
		{"first warns", true, zerolog.DebugLevel, "warn"},
		{"repeat at debug", false, zerolog.DebugLevel, "debug"},
		{"repeat at trace", false, zerolog.TraceLevel, "trace"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := zerolog.New(&logs).Level(zerolog.TraceLevel)

			logLocalLink(logger, ip, tc.first, tc.repeat)

			var entry map[string]string
			require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
			assert.Equal(t, tc.want, entry["level"])
			assert.Equal(t, "192.0.2.1", entry["dst"])
			assert.Equal(
				t,
				"server is on the local link, skipping fake packets",
				entry["message"],
			)
		})
	}
}
