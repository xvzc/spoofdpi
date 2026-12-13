package capture

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The values come from struct bpf_hdr of <net/bpf.h> in the macOS SDK,
// the same on amd64 and arm64: its bh_tstamp is a 32-bit struct
// timeval32, and BPF_ALIGNMENT is sizeof(int32_t).
func TestNativeBPFLayout(t *testing.T) {
	want := bpfRecordLayout{caplenOff: 8, datalenOff: 12, hdrlenOff: 16, align: 4}
	assert.Equal(t, want, nativeBPFLayout)
}
