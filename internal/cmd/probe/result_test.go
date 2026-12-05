package probe

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResult_Mismatch(t *testing.T) {
	tcp := func(status TCPStatus, hops int, learned LearnedStatus, learnedHops uint8) Result {
		return Result{
			TCP:        TCPResult{Status: status, Hops: hops},
			TCPLearned: LearnedResult{Status: learned, Hops: learnedHops},
		}
	}
	delta, ok := tcp(TCPMeasured, 9, Learned, 12).TCPMismatch()
	assert.True(t, ok)
	assert.Equal(t, 3, delta)

	delta, ok = tcp(TCPMeasured, 9, Learned, 7).TCPMismatch()
	assert.True(t, ok)
	assert.Equal(t, -2, delta)

	_, ok = tcp(TCPMeasured, 9, Learned, 9).TCPMismatch()
	assert.False(t, ok, "equal")
	_, ok = tcp(TCPAboveMax, 31, Learned, 9).TCPMismatch()
	assert.False(t, ok, "TCP above the maximum")
	_, ok = tcp(TCPMeasured, 9, LearnedSkipped, 0).TCPMismatch()
	assert.False(t, ok, "learned skipped")

	udp := func(status UDPStatus, hops int, learned LearnedStatus, learnedHops uint8) Result {
		return Result{
			UDP:        UDPResult{Status: status, Hops: hops},
			UDPLearned: LearnedResult{Status: learned, Hops: learnedHops},
			// The TCP pair does not affect the UDP one.
			TCP:        TCPResult{Status: TCPMeasured, Hops: 1},
			TCPLearned: LearnedResult{Status: Learned, Hops: 1},
		}
	}
	delta, ok = udp(UDPMeasured, 9, Learned, 10).UDPMismatch()
	assert.True(t, ok)
	assert.Equal(t, 1, delta)
	_, ok = udp(UDPMeasured, 9, Learned, 9).UDPMismatch()
	assert.False(t, ok, "equal")
	_, ok = udp(UDPAboveMax, 31, Learned, 9).UDPMismatch()
	assert.False(t, ok, "UDP above the maximum")
	_, ok = udp(UDPMeasured, 9, LearnedNoUDPReply, 0).UDPMismatch()
	assert.False(t, ok, "no UDP reply")
}
