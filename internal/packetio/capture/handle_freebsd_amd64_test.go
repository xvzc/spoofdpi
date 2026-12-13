package capture

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The values come from struct bpf_hdr of <net/bpf.h> on FreeBSD amd64:
// its bh_tstamp is a 16-byte struct timeval, and BPF_ALIGNMENT is
// sizeof(long).
func TestNativeBPFLayout(t *testing.T) {
	want := bpfRecordLayout{caplenOff: 16, datalenOff: 20, hdrlenOff: 24, align: 8}
	assert.Equal(t, want, nativeBPFLayout)
}
