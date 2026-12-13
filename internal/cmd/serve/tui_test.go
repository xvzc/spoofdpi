package serve

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/assert"
)

// tuiTestEpoch is a whole second, where every blink cycle begins.
var tuiTestEpoch = time.Unix(1_700_000_000, 0)

func TestPruneStarts(t *testing.T) {
	now := tuiTestEpoch.Add(time.Minute)
	tcs := []struct {
		name     string
		ages     []time.Duration
		expected []time.Duration
	}{
		{name: "empty", ages: nil, expected: nil},
		{
			name:     "all recent",
			ages:     []time.Duration{2 * time.Second, time.Second, 0},
			expected: []time.Duration{2 * time.Second, time.Second, 0},
		},
		{
			name: "exactly the window old is dropped",
			ages: []time.Duration{
				recentStartsWindow,
				recentStartsWindow - time.Nanosecond,
			},
			expected: []time.Duration{recentStartsWindow - time.Nanosecond},
		},
		{
			name:     "all old",
			ages:     []time.Duration{10 * time.Second, 4 * time.Second},
			expected: nil,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var starts []connStarts
			for _, age := range tc.ages {
				starts = append(starts, connStarts{at: now.Add(-age), n: 1})
			}

			var ages []time.Duration
			for _, s := range pruneStarts(starts, now) {
				ages = append(ages, now.Sub(s.at))
			}
			assert.Equal(t, tc.expected, ages)
		})
	}
}

func TestCountStarts(t *testing.T) {
	assert.Zero(t, countStarts(nil))
	assert.EqualValues(t, 6, countStarts([]connStarts{
		{at: tuiTestEpoch, n: 1},
		{at: tuiTestEpoch.Add(time.Second), n: 5},
	}))
}

func TestBlinkRate(t *testing.T) {
	tcs := []struct {
		n        uint64
		expected int
	}{
		{n: 0, expected: 0},
		{n: 1, expected: 1},
		{n: 2, expected: 1},
		{n: 3, expected: 2},
		{n: 9, expected: 2},
		{n: 10, expected: 4},
		{n: 29, expected: 4},
		{n: 30, expected: 8},
		{n: 1000, expected: 8},
	}

	for _, tc := range tcs {
		t.Run(fmt.Sprintf("%d started", tc.n), func(t *testing.T) {
			assert.Equal(t, tc.expected, blinkRate(tc.n))
		})
	}
}

func TestIndicatorView(t *testing.T) {
	lit := indicatorStyle.Render(activityIndicator)
	tcs := []struct {
		name     string
		rate     int
		offset   time.Duration
		expected string
	}{
		{name: "idle steady at start", rate: 0, offset: 0, expected: lit},
		{
			name:     "idle steady mid second",
			rate:     0,
			offset:   700 * time.Millisecond,
			expected: lit,
		},
		{name: "1/s on at start", rate: 1, offset: 0, expected: lit},
		{
			name:     "1/s on before half",
			rate:     1,
			offset:   499 * time.Millisecond,
			expected: lit,
		},
		{name: "1/s off at half", rate: 1, offset: 500 * time.Millisecond, expected: " "},
		{
			name:     "1/s off before next",
			rate:     1,
			offset:   999 * time.Millisecond,
			expected: " ",
		},
		{name: "1/s on next cycle", rate: 1, offset: time.Second, expected: lit},
		{
			name:     "2/s off at quarter",
			rate:     2,
			offset:   250 * time.Millisecond,
			expected: " ",
		},
		{
			name:     "2/s on second cycle",
			rate:     2,
			offset:   500 * time.Millisecond,
			expected: lit,
		},
		{name: "4/s off at 125ms", rate: 4, offset: 125 * time.Millisecond, expected: " "},
		{name: "4/s on at 250ms", rate: 4, offset: 250 * time.Millisecond, expected: lit},
		{
			name:     "8/s on before 62.5ms",
			rate:     8,
			offset:   62 * time.Millisecond,
			expected: lit,
		},
		{name: "8/s off one tick in", rate: 8, offset: tickInterval, expected: " "},
		{name: "8/s on two ticks in", rate: 8, offset: 2 * tickInterval, expected: lit},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := indicatorView(tc.rate, tuiTestEpoch.Add(tc.offset))
			assert.Equal(t, tc.expected, got)
		})
	}
}

func TestModel_Update_Tick(t *testing.T) {
	var m tea.Model = initialModel(nil)

	// A tick before the server exists only moves the clock.
	m, _ = m.Update(tickMsg(tuiTestEpoch))
	assert.Empty(t, m.(model).recentStarts)

	started := uint64(5)
	m, _ = m.Update(startedConnsMsg(func() uint64 { return started }))
	m, _ = m.Update(tickMsg(tuiTestEpoch.Add(tickInterval)))
	assert.Empty(t, m.(model).recentStarts,
		"connections started before the model got the count are not new")

	started = 7
	m, _ = m.Update(tickMsg(tuiTestEpoch.Add(time.Second)))
	assert.Equal(t,
		[]connStarts{{at: tuiTestEpoch.Add(time.Second), n: 2}},
		m.(model).recentStarts,
	)

	started = 8
	m, _ = m.Update(tickMsg(tuiTestEpoch.Add(2 * time.Second)))
	assert.EqualValues(t, 3, countStarts(m.(model).recentStarts))

	m, _ = m.Update(tickMsg(tuiTestEpoch.Add(4 * time.Second)))
	assert.Equal(t,
		[]connStarts{{at: tuiTestEpoch.Add(2 * time.Second), n: 1}},
		m.(model).recentStarts,
		"the starts of the tick 3s ago fall out of the window",
	)

	m, _ = m.Update(tickMsg(tuiTestEpoch.Add(5 * time.Second)))
	assert.Empty(t, m.(model).recentStarts)
}

func TestModel_HeaderView(t *testing.T) {
	logoLines := strings.Split(strings.Trim(logo, "\n"), "\n")
	tcs := []struct {
		name     string
		started  uint64
		offset   time.Duration
		lastLogo string
	}{
		{name: "idle", started: 0, offset: 500 * time.Millisecond, lastLogo: " ▪"},
		{name: "busy in the on phase", started: 1, offset: 0, lastLogo: " ▪"},
		{
			name:     "busy in the off phase",
			started:  1,
			offset:   500 * time.Millisecond,
			lastLogo: "  ",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			started := uint64(0)
			var m tea.Model = initialModel(nil)
			m, _ = m.Update(startedConnsMsg(func() uint64 { return started }))
			started = tc.started
			m, _ = m.Update(tickMsg(tuiTestEpoch.Add(tc.offset)))

			// JoinVertical pads each line with spaces to the width of the
			// divider, so compare the start of each line.
			lines := strings.Split(ansi.Strip(m.(model).headerView()), "\n")
			last := len(logoLines) - 1
			assert.Len(t, lines, len(logoLines)+1, "the logo and the divider")
			assert.Equal(t, logoLines[:last], trimRight(lines[:last]))
			assert.True(t,
				strings.HasPrefix(lines[last], logoLines[last]+tc.lastLogo),
				"line %q ends the logo with %q", lines[last], tc.lastLogo)
			assert.Equal(t, strings.Repeat("─", 80), lines[last+1])
		})
	}
}

// trimRight returns lines with the trailing spaces of each removed.
func trimRight(lines []string) []string {
	trimmed := make([]string, len(lines))
	for i, line := range lines {
		trimmed[i] = strings.TrimRight(line, " ")
	}
	return trimmed
}

func TestModel_Update_WindowSize(t *testing.T) {
	var m tea.Model = initialModel(nil)
	headerHeight := lipgloss.Height(m.(model).headerView())
	assert.Equal(t, len(strings.Split(strings.Trim(logo, "\n"), "\n"))+1, headerHeight,
		"the logo and the divider")

	m, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	assert.Equal(t, 40-headerHeight-1, m.(model).viewport.Height,
		"the viewport takes what the header and the footer leave")

	started := uint64(0)
	m, _ = m.Update(startedConnsMsg(func() uint64 { return started }))
	started = 1
	m, _ = m.Update(tickMsg(tuiTestEpoch.Add(500 * time.Millisecond)))
	assert.Equal(t, headerHeight, lipgloss.Height(m.(model).headerView()),
		"the header keeps its height while the indicator blinks")
}
