package capture

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/testutil"
)

// TestNewHandleWithReadTimeout_RequireRoot opens a real capture handle on the
// loopback interface, so it needs root, and WinDivert on Windows.
func TestNewHandleWithReadTimeout_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	if runtime.GOOS == "windows" && runtime.GOARCH != "amd64" {
		t.Skip("spoofdpi captures packets on Windows amd64 only")
	}
	if runtime.GOOS == "windows" && os.Getenv("SPOOFDPI_WINDIVERT_DIR") == "" {
		t.Skip("needs WinDivert: set SPOOFDPI_WINDIVERT_DIR to the absolute path " +
			"of the directory that holds WinDivert.dll and WinDivert64.sys")
	}

	ifaces, err := net.Interfaces()
	require.NoError(t, err)
	var lo *net.Interface
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagLoopback != 0 {
			lo = &ifaces[i]
			break
		}
	}
	if lo == nil {
		t.Skip("no loopback interface")
	}

	h, err := NewHandleWithReadTimeout(lo, 200*time.Millisecond)
	require.NoError(t, err)
	defer h.Close()

	// Accept only TCP of 192.0.2.1 (TEST-NET-1), which nothing sends on
	// loopback, so the read can only end by timing out.
	require.NoError(
		t,
		h.SetFilter(TCPHosts([]netip.Addr{netip.MustParseAddr("192.0.2.1")})),
	)

	start := time.Now()
	_, _, err = h.ReadPacketData()
	require.Error(t, err)
	require.True(t, IsReadTimeout(err), "got %v", err)
	require.Less(t, time.Since(start), 2*time.Second)
}
