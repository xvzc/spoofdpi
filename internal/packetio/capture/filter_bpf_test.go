package capture

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// filterOf returns the Filter that asks for what c asks of its generator.
func (c goldenCase) filterOf() Filter {
	switch c.filter {
	case "synack":
		return SynAcks(c.families)
	case "udp":
		return UDP(c.families)
	default:
		return TCPHosts(c.hosts)
	}
}

func TestFilter_BPFMatchesGenerators(t *testing.T) {
	text, err := os.ReadFile("testdata/bpf_golden.txt")
	require.NoError(t, err)
	golden := parseGolden(string(text))

	for _, c := range goldenCases() {
		t.Run(c.name, func(t *testing.T) {
			got := renderBPF(c.filterOf().BPF(c.lt))
			assert.Equal(t, c.run(), got)
			assert.Equal(t, golden[c.name], got)
		})
	}
}
