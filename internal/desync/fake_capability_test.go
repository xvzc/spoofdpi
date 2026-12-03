package desync

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLogCannotFake(t *testing.T) {
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)

	logCannotFake(logger, net.ParseIP("2001:db8::1"), errors.New("no route"))

	var entry map[string]string
	require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
	assert.Equal(t, "debug", entry["level"])
	assert.Equal(t, "2001:db8::1", entry["dst"])
	assert.Equal(t, "no route", entry["error"])
	assert.Equal(t, "skipping fake packets", entry["message"])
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
