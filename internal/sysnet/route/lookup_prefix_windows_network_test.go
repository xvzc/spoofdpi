//go:build network && windows

package route

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

func TestRoutePrefixTo_MatchesForwardTable(t *testing.T) {
	dsts := []netip.Addr{probeDstV4}
	for _, r := range tunCandidateRanges {
		local := r.Addr().Next()
		dsts = append(dsts, local, local.Next())
	}
	rows := forwardRows(t, netutil.FamilyV4)

	for _, dst := range dsts {
		t.Run(dst.String(), func(t *testing.T) {
			got, err := routePrefixTo(dst)
			if err != nil {
				require.ErrorIs(t, err, ErrNoIPv4)
				t.Skipf("no route to %s: %v", dst, err)
			}
			t.Logf("routePrefixTo: %s", got)
			for i := range rows {
				if rowPrefix(&rows[i], netutil.FamilyV4).Masked() == got {
					return
				}
			}
			assert.Failf(t, "no route of the table has the prefix", "prefix %s", got)
		})
	}
}
