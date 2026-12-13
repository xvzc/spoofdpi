package serve

import (
	"context"
	_ "embed"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// UI styling
var (
	logoStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("2")).
		// Bold(false).
		MarginBottom(0)

	indicatorStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("82"))
)

const (
	// activityIndicator follows the last line of the logo and blinks faster
	// the more connections started within recentStartsWindow.
	activityIndicator = "▪"

	// recentStartsWindow is how far back the indicator counts the
	// connections that started.
	recentStartsWindow = 3 * time.Second

	// tickInterval is how often the model samples the count of started
	// connections and redraws the indicator. At 16 ticks a second, the
	// fastest blink, 8 cycles a second, still shows each on and off phase.
	tickInterval = time.Second / 16
)

//go:embed logo.txt
var logo string

type (
	tickMsg time.Time
	logMsg  string
	// startedConnsMsg gives the model the count of the connections the
	// server has started handling, which it samples on each tick.
	startedConnsMsg func() uint64
)

// connStarts is how many connections started in the tick that ended at at.
type connStarts struct {
	at time.Time
	n  uint64
}

type model struct {
	viewport     viewport.Model
	logs         []string
	filteredLogs []string
	// startedConns returns the count of the connections the server has
	// started handling, and lastStarted is its value at the last tick.
	startedConns func() uint64
	lastStarted  uint64
	// recentStarts holds the ticks within recentStartsWindow in which
	// connections started, oldest first.
	recentStarts []connStarts
	// now is the time of the last tick, which sets the blink phase.
	now          time.Time
	ready        bool
	filterInput  string
	activeFilter string
	inputMode    bool

	readyChan chan struct{}
}

// pruneStarts drops the entries of starts that are recentStartsWindow old
// or older at now. starts is oldest first.
func pruneStarts(starts []connStarts, now time.Time) []connStarts {
	i := 0
	for i < len(starts) && now.Sub(starts[i].at) >= recentStartsWindow {
		i++
	}
	return starts[i:]
}

// countStarts returns how many connections starts holds.
func countStarts(starts []connStarts) uint64 {
	var n uint64
	for _, s := range starts {
		n += s.n
	}
	return n
}

// blinkRate returns how many on and off cycles a second the indicator
// blinks with, for n connections started within recentStartsWindow. It
// returns 0 when the indicator does not blink.
func blinkRate(n uint64) int {
	switch {
	case n == 0:
		return 0
	case n < 3:
		return 1
	case n < 10:
		return 2
	case n < 30:
		return 4
	default:
		return 8
	}
}

// indicatorView renders the indicator for a blink rate as blinkRate returns
// it. At rate 0 it is steady. A blinking indicator is on in the first half
// of each cycle, counted from the Unix epoch, and a space while off, so the
// line keeps its width.
func indicatorView(rate int, now time.Time) string {
	if rate > 0 {
		period := int64(time.Second) / int64(rate)
		if now.UnixNano()%period >= period/2 {
			return " "
		}
	}
	return indicatorStyle.Render(activityIndicator)
}

func filterLogs(logs []string, filter string) []string {
	if filter == "" {
		return logs
	}
	var result []string
	for _, log := range logs {
		if strings.Contains(log, filter) {
			result = append(result, log)
		}
	}
	return result
}

func initialModel(readyChan chan struct{}) model {
	return model{
		logs:      []string{},
		readyChan: readyChan,
	}
}

func (m model) Init() tea.Cmd {
	return tea.Batch(
		tea.EnterAltScreen,
		tickCmd(),
	)
}

// tickCmd ticks on the multiples of tickInterval of the clock, as the
// blink phase of indicatorView is, so each tick lands in the same phase of
// a cycle.
func tickCmd() tea.Cmd {
	return tea.Every(tickInterval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var (
		cmd  tea.Cmd
		cmds []tea.Cmd
	)

	switch msg := msg.(type) {
	case tea.KeyMsg:
		key := msg.String()
		if msg.Type == tea.KeyCtrlC {
			return m, tea.Quit
		}

		switch key {
		case "enter":
			if m.inputMode {
				m.activeFilter = m.filterInput
				m.filteredLogs = filterLogs(m.logs, m.activeFilter)
				m.inputMode = false
				m.updateViewport()
			}
		case "esc":
			if m.inputMode {
				m.inputMode = false
				m.filterInput = ""
			} else if m.activeFilter != "" {
				m.activeFilter = ""
				m.filteredLogs = m.logs
				m.updateViewport()
			}
		case "backspace":
			if m.inputMode && len(m.filterInput) > 0 {
				m.filterInput = m.filterInput[:len(m.filterInput)-1]
			}
		case "R":
			if !m.inputMode {
				m.logs = []string{}
				m.filteredLogs = filterLogs(m.logs, m.activeFilter)
				m.updateViewport()
			} else {
				m.filterInput += msg.String()
			}
		case "f":
			if !m.inputMode {
				m.inputMode = true
				m.filterInput = ""
			} else {
				m.filterInput += msg.String()
			}
		default:
			if m.inputMode {
				m.filterInput += msg.String()
			}
		}

	case tea.WindowSizeMsg:
		headerHeight := lipgloss.Height(m.headerView())
		footerHeight := 1
		verticalMarginHeight := headerHeight + footerHeight

		if !m.ready {
			m.viewport = viewport.New(msg.Width, msg.Height-verticalMarginHeight)
			m.viewport.YPosition = headerHeight
			m.viewport.SetContent(strings.Join(m.logs, "\n"))
			m.ready = true
			if m.readyChan != nil {
				close(m.readyChan)
				m.readyChan = nil
			}
		} else {
			m.viewport.Width = msg.Width
			m.viewport.Height = msg.Height - verticalMarginHeight
			m.updateViewport()
		}

	case startedConnsMsg:
		m.startedConns = msg
		m.lastStarted = m.startedConns()

	case tickMsg:
		m.now = time.Time(msg)
		if m.startedConns != nil {
			started := m.startedConns()
			if n := started - m.lastStarted; n > 0 {
				m.recentStarts = append(m.recentStarts, connStarts{at: m.now, n: n})
			}
			m.lastStarted = started
		}
		m.recentStarts = pruneStarts(m.recentStarts, m.now)
		cmds = append(cmds, tickCmd())

	case logMsg:
		m.logs = append(m.logs, string(msg))

		if m.activeFilter == "" || strings.Contains(string(msg), m.activeFilter) {
			m.filteredLogs = append(m.filteredLogs, string(msg))
		}

		const maxLogs = 5000
		if len(m.logs) > maxLogs {
			m.logs = m.logs[len(m.logs)-maxLogs:]
		}
		if len(m.filteredLogs) > maxLogs {
			m.filteredLogs = m.filteredLogs[len(m.filteredLogs)-maxLogs:]
		}

		m.updateViewport()
	}

	m.viewport, cmd = m.viewport.Update(msg)
	cmds = append(cmds, cmd)

	return m, tea.Batch(cmds...)
}

func (m *model) updateViewport() {
	if !m.ready {
		return
	}
	isAtBottom := m.viewport.AtBottom()
	// bubbles/viewport horizontally cuts lines wider than its width instead
	// of wrapping. Pre-wrap so each logical line fits and nothing gets
	// chopped off the right edge.
	width := m.viewport.Width
	if width <= 0 {
		width = 80
	}
	wrapped := make([]string, len(m.filteredLogs))
	for i, line := range m.filteredLogs {
		wrapped[i] = ansi.Hardwrap(line, width, false)
	}
	m.viewport.SetContent(strings.Join(wrapped, "\n"))
	if isAtBottom {
		m.viewport.GotoBottom()
	}
}

func (m model) headerView() string {
	// Each line of the logo is rendered on its own, as lipgloss pads a
	// block to its widest line and the indicator goes right after the last.
	logoLines := strings.Split(strings.Trim(logo, "\n"), "\n")
	lines := make([]string, 0, len(logoLines)+1)
	for _, line := range logoLines {
		lines = append(lines, logoStyle.Render(line))
	}
	lines[len(lines)-1] += " " +
		indicatorView(blinkRate(countStarts(m.recentStarts)), m.now)

	width := m.viewport.Width
	if width == 0 {
		width = 80 // fallback width before WindowSizeMsg
	}
	divider := lipgloss.NewStyle().
		Foreground(lipgloss.Color("240")).
		Render(strings.Repeat("─", width))

	lines = append(lines, divider)
	return lipgloss.JoinVertical(lipgloss.Left, lines...)
}

func (m model) footerView() string {
	if !m.ready {
		return ""
	}

	var left, right string
	var leftStyle, rightStyle lipgloss.Style

	keyStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("226")).
		Bold(true)

	descStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("249"))

	if m.inputMode {
		left = "filter: " + m.filterInput
		leftStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("82"))
		right = keyStyle.Render("enter") + " " + descStyle.Render("apply") + "  " +
			keyStyle.Render("esc") + " " + descStyle.Render("cancel")
		rightStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("82"))
	} else if m.activeFilter != "" {
		left = "filter: " + m.activeFilter
		leftStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("75"))
		right = keyStyle.Render("esc") + " unfilter  " +
			keyStyle.Render("f") + " filter  " +
			keyStyle.Render("R") + " clear  " +
			keyStyle.Render("^C") + " quit"
		rightStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("75"))
	} else {
		right = keyStyle.Render("f") + " filter  " +
			keyStyle.Render("R") + " clear  " +
			keyStyle.Render("^C") + " quit"
		rightStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("249"))
	}

	leftStr := leftStyle.Render(left)
	rightStr := rightStyle.Width(m.viewport.Width - lipgloss.Width(leftStr)).
		Align(lipgloss.Right).
		Render(right)

	return leftStr + rightStr
}

func (m model) View() string {
	if !m.ready {
		return "\n  Initializing..."
	}

	return fmt.Sprintf(
		"%s\n%s\n%s",
		m.headerView(),
		m.viewport.View(),
		m.footerView(),
	)
}

var p *tea.Program

// TUIWriter writes log lines to the TUI. It is used only once startTUI has
// returned, when the program takes messages.
type TUIWriter struct{}

// Write sends b to the TUI and returns once the program has taken it, so
// lines logged in order show in order. Send returns at once when the
// program has quit.
func (TUIWriter) Write(b []byte) (n int, err error) {
	if p != nil {
		p.Send(logMsg(strings.TrimSpace(string(b))))
	}
	return len(b), nil
}

// showStartedConns makes the TUI blink its activity indicator by the
// connections that startedConns counts. It does nothing without the TUI.
func showStartedConns(startedConns func() uint64) {
	if p != nil {
		p.Send(startedConnsMsg(startedConns))
	}
}

func startTUI(cancel context.CancelFunc) error {
	readyChan := make(chan struct{})
	p = tea.NewProgram(initialModel(readyChan), tea.WithAltScreen())

	errChan := make(chan error, 1)

	go func() {
		defer cancel()
		_, err := p.Run()
		if err != nil {
			errChan <- err
		}
	}()

	select {
	case <-readyChan:
		return nil
	case err := <-errChan:
		return err
	}
}
