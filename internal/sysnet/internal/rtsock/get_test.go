//go:build darwin || freebsd

package rtsock

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock/rtsocktest"
	"golang.org/x/sys/unix"
)

func TestMatchRTMReply(t *testing.T) {
	other := rtsocktest.Reply(unix.RTF_UP, 4)
	other.ID = 200
	oldSeq := rtsocktest.Reply(unix.RTF_UP, 4)
	oldSeq.Seq = 6
	change := rtsocktest.Reply(unix.RTF_UP, 4)
	change.Type = unix.RTM_CHANGE
	ours := rtsocktest.Reply(unix.RTF_UP|unix.RTF_GATEWAY, 5)

	msgs := rtsocktest.Parse(t, other, oldSeq, change, ours)
	got := MatchReply(msgs, 100, 7)
	require.NotNil(t, got)
	assert.Equal(t, 5, got.Index)

	assert.Nil(t, MatchReply(msgs[:3], 100, 7))
}
