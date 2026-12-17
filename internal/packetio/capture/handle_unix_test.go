//go:build darwin || freebsd || linux

package capture

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestIsReadTimeout(t *testing.T) {
	assert.True(t, IsReadTimeout(unix.EAGAIN))
	assert.True(t, IsReadTimeout(unix.EWOULDBLOCK))
	assert.True(t, IsReadTimeout(fmt.Errorf("recvfrom: %w", unix.EAGAIN)))
	assert.False(t, IsReadTimeout(unix.EINTR))
	assert.False(t, IsReadTimeout(io.EOF))
	assert.False(t, IsReadTimeout(errors.New("timeout")))
	assert.False(t, IsReadTimeout(nil))
}

// recordingBPFHandle is a bpfHandle that records its calls in order and the
// program installed on it.
type recordingBPFHandle struct {
	lt       layers.LinkType
	clearErr error
	setErr   error

	calls     []string
	installed []BPFInstruction
}

func (h *recordingBPFHandle) LinkType() layers.LinkType { return h.lt }

func (h *recordingBPFHandle) ClearBPF() error {
	h.calls = append(h.calls, "clear")
	return h.clearErr
}

func (h *recordingBPFHandle) SetBPFRawInstructionFilter(prog []BPFInstruction) error {
	h.calls = append(h.calls, "set")
	h.installed = prog
	return h.setErr
}

func TestSetBPFFilter(t *testing.T) {
	errClear := errors.New("detach failed")
	errSet := errors.New("attach failed")

	tcs := []struct {
		name      string
		handle    *recordingBPFHandle
		filter    Filter
		wantErr   error
		wantCalls []string
	}{
		{
			name:      "clears, then installs the program of the link type",
			handle:    &recordingBPFHandle{lt: layers.LinkTypeEthernet},
			filter:    UDP(bothFamilies),
			wantCalls: []string{"clear", "set"},
		},
		{
			name:      "ignores a failed clear",
			handle:    &recordingBPFHandle{lt: layers.LinkTypeRaw, clearErr: errClear},
			filter:    SynAcks(ipv4Only),
			wantCalls: []string{"clear", "set"},
		},
		{
			name:      "returns the error of the install as is",
			handle:    &recordingBPFHandle{lt: layers.LinkTypeEthernet, setErr: errSet},
			filter:    SynAcks(ipv4Only),
			wantErr:   errSet,
			wantCalls: []string{"clear", "set"},
		},
		{
			name:    "an unsupported link type touches nothing",
			handle:  &recordingBPFHandle{lt: layers.LinkTypeLinuxSLL},
			filter:  UDP(ipv4Only),
			wantErr: ErrUnsupportedLinkType,
		},
		{
			name:    "no family touches nothing",
			handle:  &recordingBPFHandle{lt: layers.LinkTypeEthernet},
			filter:  UDP(0),
			wantErr: ErrNoFamily,
		},
		{
			name:    "an invalid filter touches nothing",
			handle:  &recordingBPFHandle{lt: layers.LinkTypeEthernet},
			filter:  Filter{Match: 99, Families: ipv4Only},
			wantErr: ErrInvalidFilter,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := setBPFFilter(tc.handle, tc.filter)

			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			assert.Equal(t, tc.wantCalls, tc.handle.calls)
			if len(tc.wantCalls) > 0 {
				want, buildErr := tc.filter.BPF(tc.handle.lt)
				require.NoError(t, buildErr)
				assert.Equal(t, want, tc.handle.installed)
			} else {
				assert.Nil(t, tc.handle.installed)
			}
		})
	}
}
