package probe

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
)

// progressEvent is a change in what the measurement of one target is
// doing.
type progressEvent struct {
	// target is the index of the target in the --host order.
	target int
	// phase is what the target is doing, such as "hops" or
	// "dpi chunks 20 bytes".
	phase string
	// waitStart and waitLimit are set while the target waits, for up to
	// waitLimit since waitStart.
	waitStart time.Time
	waitLimit time.Duration
	// done is set when the target is finished.
	done bool
}

// progressFunc receives the progress events of all targets, from
// concurrent goroutines.
type progressFunc func(progressEvent)

// targetProgress reports the progress of one target. The zero value
// reports nothing.
type targetProgress struct {
	report progressFunc
	target int
}

// phase reports that the target is now doing what text says.
func (p targetProgress) phase(text string) {
	if p.report != nil {
		p.report(progressEvent{target: p.target, phase: text})
	}
}

// wait reports that the target waits, as text says, for up to limit since
// start.
func (p targetProgress) wait(text string, start time.Time, limit time.Duration) {
	if p.report != nil {
		p.report(progressEvent{
			target: p.target, phase: text, waitStart: start, waitLimit: limit,
		})
	}
}

// residualWaiting reports that the target waits for a residual block to
// clear, for up to limit since start, as a measure.Config's Waiting.
func (p targetProgress) residualWaiting(start time.Time, limit time.Duration) {
	p.wait("waiting for residual block", start, limit)
}

// done reports that the target is finished.
func (p targetProgress) done() {
	if p.report != nil {
		p.report(progressEvent{target: p.target, done: true})
	}
}

// progressStage is a phase of the measurement of a target, with the
// fraction of the target's work that is done when the phase begins.
type progressStage struct {
	// prefix matches the start of the phase text of the events.
	prefix string
	start  float64
}

// progressStages lists the phases in the order a target goes through
// them. The shares are a rough guess of how long each takes, with the
// long phases (chunks, fake and server) taking the most; they only make
// the progress bar move, not predict the time left. A target that skips
// a phase jumps ahead to the next one it reports, and a finished target
// is at 1. Phases not listed, such as the residual check and waiting for
// a residual block, leave the fraction where it is.
var progressStages = []progressStage{
	{"resolving", 0},
	{"hops", 0.02},
	{"queued for checks", 0.08},
	{"quic", 0.10},
	{"dpi connect", 0.14},
	{"dpi baseline", 0.14},
	{"dpi block", 0.17},
	{"dpi chunks", 0.22},
	{"dpi disorder", 0.45},
	{"dpi position", 0.52},
	{"preparing fake packets", 0.58},
	{"dpi fake", 0.58},
	{"server", 0.80},
}

// phaseFraction returns the fraction of the work of a target that is
// done when it begins the phase, and false when the phase is not one of
// the stages.
func phaseFraction(phase string) (float64, bool) {
	for _, s := range progressStages {
		if strings.HasPrefix(phase, s.prefix) {
			return s.start, true
		}
	}
	return 0, false
}

// activity is what a target is doing, as the status line names it. The
// order of the values is the order the words are shown in.
type activity int

const (
	activityNone activity = iota - 1
	activitySafeSNI
	activityResolving
	activityHops
	activityQUIC
	activityDPI
	activityFake
	activityServer
	activityResidualWait
	activityCount
)

// activityWords are the words the status line shows, per activity.
var activityWords = [activityCount]string{
	activitySafeSNI:      "finding safe-sni",
	activityResolving:    "resolving",
	activityHops:         "measuring hops",
	activityQUIC:         "checking QUIC",
	activityDPI:          "checking DPI",
	activityFake:         "testing fake packets",
	activityServer:       "checking server",
	activityResidualWait: "waiting for residual block",
}

// phaseActivity returns the activity a phase belongs to, and false when
// the phase is none of them.
func phaseActivity(phase string) (activity, bool) {
	switch {
	case phase == "safe-sni":
		return activitySafeSNI, true
	case phase == "resolving":
		return activityResolving, true
	case phase == "hops":
		return activityHops, true
	case phase == "quic":
		return activityQUIC, true
	case phase == "quic fake":
		return activityFake, true
	case phase == "quic server":
		return activityServer, true
	case phase == "waiting for residual block":
		return activityResidualWait, true
	case phase == "preparing fake packets":
		return activityFake, true
	case strings.HasPrefix(phase, "dpi fake"):
		return activityFake, true
	case strings.HasPrefix(phase, "dpi"):
		return activityDPI, true
	case phase == "queued for checks":
		// The QUIC check comes next.
		return activityQUIC, true
	case strings.HasPrefix(phase, "server"):
		return activityServer, true
	}
	return activityNone, false
}

// spinnerFrames are the frames of the spinner, one per redraw.
var spinnerFrames = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

const (
	// statusRefresh is how often the status line is redrawn, which
	// advances the spinner.
	statusRefresh = 100 * time.Millisecond
	// barCells is the number of cells of the progress bar.
	barCells = 20
	// defaultStatusWidth is the width of the status line when the width
	// of the terminal is not known.
	defaultStatusWidth = 100
	// clearLine moves to the start of the line and clears it.
	clearLine = "\r\x1b[K"
)

// statusFunc starts showing the progress of the targets with the given
// names on stderr. It returns the function that receives the progress
// events, the writer for the lines stderr gets meanwhile, and the
// function that stops showing it and clears it.
type statusFunc func(stderr io.Writer, targets []string) (
	report progressFunc,
	lines io.Writer,
	stop func(),
)

// noStatus shows nothing.
func noStatus(stderr io.Writer, _ []string) (progressFunc, io.Writer, func()) {
	return nil, stderr, func() {}
}

// terminalStatus shows the status line when stderr is a terminal, and
// nothing otherwise.
func terminalStatus(
	stderr io.Writer,
	targets []string,
) (progressFunc, io.Writer, func()) {
	f, ok := stderr.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return noStatus(stderr, targets)
	}
	fd := int(f.Fd())
	width := func() int {
		if w, _, err := term.GetSize(fd); err == nil && w > 0 {
			return w
		}
		return defaultStatusWidth
	}
	s := newStatusLine(stderr, targets, width)
	go s.refresh(statusRefresh)
	return s.report, s, s.Close
}

// statusLine shows the progress of the probe on one line of a terminal,
// rewritten in place: a spinner, a progress bar with the percent done,
// how many targets are done, and what the targets that are not done are
// doing, in short words.
type statusLine struct {
	w io.Writer
	// width returns the width of the terminal; it is read on every
	// redraw, as the terminal may be resized.
	width func() int

	mu sync.Mutex
	// fractions is the fraction of the work done, per target.
	fractions []float64
	// activities is what each target is doing, activityNone when it is
	// done or has not reported yet.
	activities []activity
	done       int
	frame      int
	// drawn is the text on the line, "" when it is clear.
	drawn   string
	closed  bool
	stop    chan struct{}
	stopped chan struct{}
}

func newStatusLine(w io.Writer, targets []string, width func() int) *statusLine {
	return &statusLine{
		w:         w,
		width:     width,
		fractions: make([]float64, len(targets)),
		activities: func() []activity {
			a := make([]activity, len(targets))
			for i := range a {
				a[i] = activityNone
			}
			return a
		}(),
		stop:    make(chan struct{}),
		stopped: make(chan struct{}),
	}
}

// report records e; the line shows it on the next refresh. The fraction
// of a target never goes back. Each target reports done once.
func (s *statusLine) report(e progressEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.target < 0 || e.target >= len(s.fractions) {
		return
	}
	if e.done {
		s.fractions[e.target] = 1
		s.activities[e.target] = activityNone
		s.done++
		return
	}
	if a, ok := phaseActivity(e.phase); ok {
		s.activities[e.target] = a
	}
	if f, ok := phaseFraction(e.phase); ok {
		s.fractions[e.target] = max(s.fractions[e.target], f)
	}
}

// refresh redraws the line every interval until Close.
func (s *statusLine) refresh(interval time.Duration) {
	defer close(s.stopped)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.mu.Lock()
			s.draw()
			s.mu.Unlock()
		case <-s.stop:
			return
		}
	}
}

// Write writes p, a line for stderr, above the status line.
func (s *statusLine) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear()
	n, err := s.w.Write(p)
	if !s.closed {
		s.draw()
	}
	return n, err
}

// Close stops redrawing the line and clears it.
func (s *statusLine) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	close(s.stop)
	<-s.stopped

	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear()
}

// clear clears the line. s.mu must be held.
func (s *statusLine) clear() {
	if s.drawn != "" {
		_, _ = io.WriteString(s.w, clearLine)
		s.drawn = ""
	}
}

// draw writes the next frame of the line. s.mu must be held.
func (s *statusLine) draw() {
	text := s.text()
	s.frame++
	_, _ = io.WriteString(s.w, "\r"+text+"\x1b[K")
	s.drawn = text
}

// percent returns the average fraction done over the targets, in percent
// and rounded down, so that 100 means all targets are done.
func (s *statusLine) percent() int {
	if len(s.fractions) == 0 {
		return 100
	}
	sum := 0.0
	for _, f := range s.fractions {
		sum += f
	}
	return int(sum / float64(len(s.fractions)) * 100)
}

// words returns the words for what the targets that are not done are
// doing, each once, in the order of the activities.
func (s *statusLine) words() []string {
	var active [activityCount]bool
	for _, a := range s.activities {
		if a != activityNone {
			active[a] = true
		}
	}
	var words []string
	for a, on := range active {
		if on {
			words = append(words, activityWords[a])
		}
	}
	return words
}

// text returns the line for the current frame, at most one less than
// the width long so that the terminal does not wrap it. When the
// terminal is too narrow the words are dropped from the end, a whole
// word at a time, then the bar, then the line is cut. s.mu must be held.
func (s *statusLine) text() string {
	spinner := string(spinnerFrames[s.frame%len(spinnerFrames)])
	percent := s.percent()
	counts := fmt.Sprintf("%d/%d", s.done, len(s.fractions))
	filled := barCells * percent / 100
	bar := strings.Repeat("█", filled) + strings.Repeat("░", barCells-filled)
	limit := max(s.width()-1, 1)

	withBar := fmt.Sprintf("%s [%s] %3d%%  %s", spinner, bar, percent, counts)
	words := s.words()
	for n := len(words); n >= 0; n-- {
		text := withBar
		if n > 0 {
			text += "  " + strings.Join(words[:n], " · ")
		}
		if len([]rune(text)) <= limit {
			return text
		}
	}
	text := fmt.Sprintf("%s %3d%%  %s", spinner, percent, counts)
	if runes := []rune(text); len(runes) > limit {
		text = string(runes[:limit])
	}
	return text
}
