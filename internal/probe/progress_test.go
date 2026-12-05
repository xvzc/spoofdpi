package probe

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPhaseActivity(t *testing.T) {
	for _, tc := range []struct {
		phase string
		want  activity
	}{
		{"resolving", activityResolving},
		{"hops", activityHops},
		{"quic", activityQUIC},
		{"quic fake", activityFake},
		{"quic server", activityServer},
		{"queued for checks", activityQUIC},
		{"dpi connect", activityDPI},
		{"dpi baseline", activityDPI},
		{"dpi block", activityDPI},
		{"dpi chunks 20 bytes", activityDPI},
		{"dpi disorder 1 bytes", activityDPI},
		{"dpi position TTL 3", activityDPI},
		{"dpi residual check", activityDPI},
		{"preparing fake packets", activityFake},
		{"dpi fake seq", activityFake},
		{"server preparing fake packets", activityServer},
		{"server tls13", activityServer},
		{"waiting for residual block", activityResidualWait},
	} {
		got, ok := phaseActivity(tc.phase)
		assert.True(t, ok, tc.phase)
		assert.Equal(t, tc.want, got, tc.phase)
	}
	_, ok := phaseActivity("something else")
	assert.False(t, ok)
}
