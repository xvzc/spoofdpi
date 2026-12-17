// Package testutil holds helpers shared by tests.
package testutil

import (
	"strings"
	"testing"
)

// rootTestSuffix ends the name of every test that calls RequireRoot.
const rootTestSuffix = "RequireRoot"

// RequireRoot skips t unless the test runs as root, or on Windows as an
// elevated Administrator. It fails a test whose top-level name does not end
// in RequireRoot, so that the root tests can be selected by name:
//
//	go test -exec sudo -count=1 -p 1 -run RequireRoot ./internal/...
//	go test -skip RequireRoot ./...
//
// On Windows, run the first command without -exec sudo from an elevated
// shell.
func RequireRoot(t testing.TB) {
	t.Helper()
	top, _, _ := strings.Cut(t.Name(), "/")
	if !strings.HasSuffix(top, rootTestSuffix) {
		t.Fatalf("%s calls RequireRoot, so its name must end in %s", top, rootTestSuffix)
	}
	if !isRoot() {
		t.Skip(notRootSkipReason)
	}
}
