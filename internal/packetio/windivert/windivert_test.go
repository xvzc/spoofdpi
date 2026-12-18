//go:build windows && amd64

package windivert

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/windows"
)

// Priorities of the handles that TestOpen_RequireRoot opens: the lowest
// one, WINDIVERT_PRIORITY_LOWEST, and the one above it.
const (
	testSniffPriority = -30000
	testSendPriority  = -29999
)

// requireDLLDir returns the directory that dirEnv names, or skips t when
// dirEnv is unset: the WinDivert DLL and driver are not in the repository,
// and test binaries do not run from a directory that holds them.
func requireDLLDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv(dirEnv)
	if dir == "" {
		t.Skipf("needs WinDivert: set %s to the absolute path of the directory "+
			"that holds WinDivert.dll and WinDivert64.sys", dirEnv)
	}
	return dir
}

// testTCPSYN is an IPv4 TCP SYN from 192.0.2.1:12345 to 192.0.2.2:443,
// without options or payload.
var testTCPSYN = []byte{
	// IPv4: version 4, IHL 5, total length 40, TTL 64, protocol TCP.
	0x45, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00,
	0x40, 0x06, 0x00, 0x00, 192, 0, 2, 1,
	192, 0, 2, 2,
	// TCP: ports 12345 and 443, data offset 5, SYN, window 65535.
	0x30, 0x39, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xFF, 0xFF,
	0x00, 0x00, 0x00, 0x00,
}

func TestCompileFilter(t *testing.T) {
	requireDLLDir(t)

	t.Run("valid filter", func(t *testing.T) {
		err := CompileFilter("tcp and ip.DstAddr == 192.0.2.1", LayerNetwork)
		assert.NoError(t, err)
	})

	t.Run("invalid filter", func(t *testing.T) {
		err := CompileFilter("tcp and xyz", LayerNetwork)

		var filterErr *FilterError
		require.ErrorAs(t, err, &filterErr)
		assert.Equal(t, "Filter expression contains a bad token", filterErr.Msg)
		assert.Equal(t, 8, filterErr.Pos)
	})
}

func TestEvalFilter(t *testing.T) {
	requireDLLDir(t)

	tcs := []struct {
		name    string
		filter  string
		want    bool
		wantErr bool
	}{
		{name: "match", filter: "tcp and tcp.DstPort == 443", want: true},
		{name: "other protocol", filter: "udp", want: false},
		{name: "other port", filter: "tcp.DstPort == 80", want: false},
		{name: "invalid filter", filter: "tcp and xyz", wantErr: true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var addr Address

			got, err := EvalFilter(tc.filter, testTCPSYN, &addr)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestHandle_Close(t *testing.T) {
	t.Run("closed handle", func(t *testing.T) {
		// A closed handle holds InvalidHandle; its nil dll shows that Close
		// does not call into WinDivert.dll.
		h := &Handle{dll: nil, handle: windows.InvalidHandle}

		assert.ErrorIs(t, h.Close(), net.ErrClosed)
	})
}

func TestOpen_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	requireDLLDir(t)

	t.Run("sniff handle", func(t *testing.T) {
		h, err := Open("false", LayerNetwork, testSniffPriority, FlagSniff|FlagRecvOnly)
		require.NoError(t, err)
		defer func() { assert.NoError(t, h.Close()) }()

		major, err := h.Param(ParamVersionMajor)
		require.NoError(t, err)
		minor, err := h.Param(ParamVersionMinor)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), major)
		assert.GreaterOrEqual(t, minor, uint64(2))
	})

	t.Run("send handle", func(t *testing.T) {
		h, err := Open("false", LayerNetwork, testSendPriority, FlagSendOnly)
		require.NoError(t, err)
		assert.NoError(t, h.Close())
		assert.ErrorIs(t, h.Close(), net.ErrClosed, "a second Close")
	})

	t.Run("invalid filter", func(t *testing.T) {
		h, err := Open("tcp and xyz", LayerNetwork, testSniffPriority, FlagSniff)
		if err == nil {
			assert.NoError(t, h.Close())
		}
		require.Error(t, err)

		assert.ErrorIs(t, err, windows.ERROR_INVALID_PARAMETER)
		assert.NotErrorIs(t, err, ErrUnavailable)
		assert.NotErrorIs(t, err, ErrNeedsAdmin)
	})

	t.Run("shutdown unblocks recv", func(t *testing.T) {
		h, err := Open("false", LayerNetwork, testSniffPriority, FlagSniff|FlagRecvOnly)
		require.NoError(t, err)

		recvErr := make(chan error, 1)
		go func() {
			var addr Address
			_, err := h.Recv(make([]byte, MTUMax), &addr)
			recvErr <- err
		}()
		// Give Recv time to block; a Recv that starts after Shutdown fails
		// the same way.
		time.Sleep(100 * time.Millisecond)

		require.NoError(t, h.Shutdown(ShutdownBoth))
		select {
		case err := <-recvErr:
			assert.ErrorIs(t, err, windows.ERROR_NO_DATA)
		case <-time.After(5 * time.Second):
			// Closing the handle under a blocked Recv is unsafe, so it is
			// left open.
			t.Fatal("Recv still blocks 5s after Shutdown")
		}
		assert.NoError(t, h.Close())
	})
}
