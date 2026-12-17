package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// brokenPipeChildEnv makes the test binary act as the child of
// TestSurviveBrokenPipes.
const brokenPipeChildEnv = "SPOOFDPI_TEST_BROKEN_PIPE_CHILD"

func TestSurviveBrokenPipes(t *testing.T) {
	if os.Getenv(brokenPipeChildEnv) == "1" {
		surviveBrokenPipes()
		if _, err := fmt.Fprintln(os.Stdout, "to a closed pipe"); err != nil {
			fmt.Fprintln(os.Stderr, "the write failed and the process went on")
		}
		os.Exit(0)
	}

	// The child's stdout is a pipe whose read end is already closed.
	r, w, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, r.Close())
	defer func() { _ = w.Close() }()

	var stderr bytes.Buffer
	cmd := exec.Command(os.Args[0], "-test.run=^TestSurviveBrokenPipes$")
	cmd.Env = append(os.Environ(), brokenPipeChildEnv+"=1")
	cmd.Stdout = w
	cmd.Stderr = &stderr

	require.NoError(t, cmd.Run(), "stderr: %s", stderr.String())
	assert.Contains(t, stderr.String(), "the write failed and the process went on")
}
