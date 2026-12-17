package testutil

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

// recordingTB is a testing.TB that records how RequireRoot ends a test
// instead of ending it.
type recordingTB struct {
	testing.TB
	name    string
	fatal   string
	skipped bool
}

func (r *recordingTB) Helper()      {}
func (r *recordingTB) Name() string { return r.name }

func (r *recordingTB) Fatalf(format string, args ...any) {
	r.fatal = fmt.Sprintf(format, args...)
	panic(r)
}

func (r *recordingTB) Skip(...any) {
	r.skipped = true
	panic(r)
}

// requireRoot runs RequireRoot on r and returns once it fails, skips or
// returns.
func requireRoot(r *recordingTB) {
	defer func() {
		if p := recover(); p != nil && p != r {
			panic(p)
		}
	}()
	RequireRoot(r)
}

func TestRootTestNames(t *testing.T) {
	tcs := []struct {
		name      string
		wantFatal bool
	}{
		{name: "TestOpen_RequireRoot"},
		{name: "TestOpen_RequireRoot/ipv6"},
		{name: "TestOpen", wantFatal: true},
		{name: "TestOpen/RequireRoot", wantFatal: true},
		{name: "TestRequireRoot_Open", wantFatal: true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := &recordingTB{TB: t, name: tc.name}
			requireRoot(r)
			if tc.wantFatal {
				assert.Contains(t, r.fatal, "must end in RequireRoot")
				assert.False(t, r.skipped)
				return
			}
			assert.Empty(t, r.fatal)
			assert.Equal(t, !isRoot(), r.skipped)
		})
	}
}
