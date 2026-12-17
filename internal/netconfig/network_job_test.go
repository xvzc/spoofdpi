package netconfig

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// actionLog records the actions that ran, in order.
type actionLog struct {
	ran []string
}

// fakeAction is a NetworkAction that records its name in log when it runs
// and returns err.
type fakeAction struct {
	name string
	log  *actionLog
	err  error
}

func (a fakeAction) Run() error {
	a.log.ran = append(a.log.ran, a.name)
	return a.err
}

func (a fakeAction) String() string { return a.name }

// job returns a job whose Apply and Reset record "apply <name>" and
// "reset <name>" in log.
func (l *actionLog) job(name string, optional bool) NetworkJob {
	return NetworkJob{
		Description: name,
		Apply:       fakeAction{name: "apply " + name, log: l},
		Reset:       fakeAction{name: "reset " + name, log: l},
		Optional:    optional,
	}
}

// failingJob is job with an Apply that fails.
func (l *actionLog) failingJob(name string, optional bool) NetworkJob {
	j := l.job(name, optional)
	j.Apply = fakeAction{name: "apply " + name, log: l, err: errors.New("failed")}
	j.Warning = name + " applied"
	return j
}

func descriptions(jobs []NetworkJob) []string {
	var out []string
	for _, j := range jobs {
		out = append(out, j.Description)
	}
	return out
}

func TestApplyJobs_OptionalFailureKeepsEarlierJobs(t *testing.T) {
	var l actionLog
	before := l.job("before", false)
	before.Warning = "before applied"
	jobs := []NetworkJob{before, l.failingJob("optional", true), l.job("after", false)}

	var logs bytes.Buffer
	applied, err := ApplyJobs(zerolog.New(&logs), jobs)
	require.NoError(t, err)

	assert.Equal(t, []string{"apply before", "apply optional", "apply after"}, l.ran)
	assert.Equal(t, []string{"before", "after"}, descriptions(applied),
		"the failed optional job must be left out")
	assert.Contains(t, logs.String(), "optional network job failed")
	assert.Contains(t, logs.String(), `"action":"apply optional"`)
	assert.Contains(t, logs.String(), "before applied")
	assert.NotContains(t, logs.String(), "optional applied",
		"a failed job's warning must not be logged")

	l.ran = nil
	ResetJobs(zerolog.Nop(), applied)
	assert.Equal(t, []string{"reset after", "reset before"}, l.ran,
		"a failed optional job must not be reset")
}

func TestApplyJobs_GroupFailureSkipsLaterGroupJobs(t *testing.T) {
	var l actionLog
	groupBefore := l.job("group-before", true)
	groupBefore.Group = "g"
	failed := l.failingJob("group-failed", true)
	failed.Group = "g"
	groupAfter := l.job("group-after", true)
	groupAfter.Group = "g"
	groupAfter.Warning = "group-after applied"
	other := l.job("other", true)
	other.Group = "h"
	ungrouped := l.job("ungrouped", false)

	var logs bytes.Buffer
	applied, err := ApplyJobs(zerolog.New(&logs), []NetworkJob{
		groupBefore, failed, groupAfter, other, ungrouped,
	})
	require.NoError(t, err)

	assert.Equal(t, []string{
		"apply group-before", "apply group-failed", "apply other", "apply ungrouped",
	}, l.ran, "a group job after the failure must be skipped")
	assert.Equal(t, []string{"group-before", "other", "ungrouped"},
		descriptions(applied),
		"the failed and the skipped jobs must be left out")
	assert.Contains(t, logs.String(), "an earlier job of its group failed")
	assert.Contains(t, logs.String(), `"job":"group-after"`)
	assert.NotContains(t, logs.String(), "group-after applied",
		"a skipped job's warning must not be logged")
}

func TestApplyJobs_RequiresGroup(t *testing.T) {
	var l actionLog
	failedFirst := l.failingJob("needs-h-1", true)
	failedFirst.RequiresGroup = "h"
	second := l.job("needs-h-2", true)
	second.RequiresGroup = "h"
	failedG := l.failingJob("g-failed", true)
	failedG.Group = "g"
	needsG := l.job("needs-g", true)
	needsG.RequiresGroup = "g"
	groupH := l.job("h-after", true)
	groupH.Group = "h"

	var logs bytes.Buffer
	applied, err := ApplyJobs(zerolog.New(&logs), []NetworkJob{
		failedFirst, second, failedG, needsG, groupH,
	})
	require.NoError(t, err)

	assert.Equal(t, []string{
		"apply needs-h-1", "apply needs-h-2", "apply g-failed", "apply h-after",
	}, l.ran, "a job that requires a failed group is skipped")
	assert.Equal(t, []string{"needs-h-2", "h-after"}, descriptions(applied),
		"a failed job that requires a group fails neither that group nor "+
			"the other jobs that require it")
	assert.Contains(t, logs.String(), "a job of the group it requires failed")
	assert.Contains(t, logs.String(), `"job":"needs-g"`)
}

func TestApplyJobs_GroupSkipsJobWithoutApply(t *testing.T) {
	var l actionLog
	failed := l.failingJob("failed", true)
	failed.Group = "g"
	resetOnly := NetworkJob{
		Description: "reset only",
		Reset:       fakeAction{name: "reset reset-only", log: &l},
		Group:       "g",
	}

	applied, err := ApplyJobs(zerolog.Nop(), []NetworkJob{failed, resetOnly})
	require.NoError(t, err)

	assert.Empty(t, applied, "a skipped job must not be reset")
}

func TestApplyJobs_JobWithoutApplyIsApplied(t *testing.T) {
	var l actionLog
	resetOnly := NetworkJob{
		Description: "reset only",
		Reset:       fakeAction{name: "reset reset-only", log: &l},
	}

	applied, err := ApplyJobs(zerolog.Nop(), []NetworkJob{resetOnly})
	require.NoError(t, err)

	assert.Empty(t, l.ran)
	assert.Equal(t, []string{"reset only"}, descriptions(applied))
}

func TestApplyJobs_RequiredFailureRollsBack(t *testing.T) {
	var l actionLog
	resetOnly := NetworkJob{
		Description: "reset only",
		Reset:       fakeAction{name: "reset reset-only", log: &l},
	}

	var logs bytes.Buffer
	applied, err := ApplyJobs(zerolog.New(&logs), []NetworkJob{
		resetOnly,
		l.job("first", false),
		l.job("second", false),
		l.failingJob("optional", true),
		l.failingJob("required", false),
		l.job("after", false),
	})

	require.EqualError(t, err, `job "required": apply required: failed`)
	assert.Nil(t, applied)
	assert.Equal(t, []string{
		"apply first", "apply second", "apply optional", "apply required",
		"reset second", "reset first", "reset reset-only",
	}, l.ran, "the jobs applied before the failed one are reset in LIFO order, "+
		"and the failed, the failed optional and the later jobs are not")
	assert.Contains(t, logs.String(), "restoring network configuration")
}

func TestApplyJobs_FirstJobFailureRollsBackNothing(t *testing.T) {
	var l actionLog

	var logs bytes.Buffer
	_, err := ApplyJobs(zerolog.New(&logs), []NetworkJob{
		l.failingJob("required", false),
		l.job("after", false),
	})

	require.Error(t, err)
	assert.Equal(t, []string{"apply required"}, l.ran)
	assert.NotContains(t, logs.String(), "restoring network configuration",
		"nothing to restore")
}

func TestResetJobs_LogsRestoreAndFailures(t *testing.T) {
	var l actionLog
	failingReset := NetworkJob{
		Description: "failing reset",
		Reset:       fakeAction{name: "reset failing", log: &l, err: errors.New("boom")},
	}
	later := l.job("later", false)

	var logs bytes.Buffer
	ResetJobs(zerolog.New(&logs), []NetworkJob{failingReset, later})

	out := logs.String()
	assert.Equal(t, []string{"reset later", "reset failing"}, l.ran,
		"jobs are reset in LIFO order, and a failure does not stop the reset")
	assert.Contains(t, out,
		`{"level":"warn","error":"boom","job":"failing reset",`+
			`"action":"reset failing","message":"network job reset failed (ignored)"}`)
	assert.Contains(t, out,
		`{"level":"info","jobs":2,"message":"restoring network configuration"}`)
	assert.Contains(t, out,
		`{"level":"info","jobs":2,"message":"network configuration restored"}`)
	assert.Contains(t, out,
		`{"level":"debug","job":"later","action":"reset later",`+
			`"message":"resetting network job"}`)
}

func TestResetJobs_NothingApplied(t *testing.T) {
	var logs bytes.Buffer
	ResetJobs(zerolog.New(&logs), nil)
	assert.Empty(t, logs.String())
}

// helperCommandEnv, when set, makes the test binary run as the helper
// command that its arguments name, instead of running its tests.
const helperCommandEnv = "NETCONFIG_HELPER_COMMAND"

func TestMain(m *testing.M) {
	if os.Getenv(helperCommandEnv) != "" {
		runHelperCommand(os.Args[1:])
	}
	os.Exit(m.Run())
}

// childStarted is what the spawn-sleep helper command prints, followed by
// the pid of its child, once its child has started.
const childStarted = "child started"

// runHelperCommand runs as the helper command args names, then exits:
//
//   - exit CODE [TEXT]: prints TEXT, if given, and exits with CODE.
//   - sleep: sleeps for 10 seconds.
//   - spawn-sleep: starts "sleep" as a child that shares its output,
//     prints childStarted and the pid of the child, and waits for the
//     child.
//
// It exits with 2 on arguments that name no helper command.
func runHelperCommand(args []string) {
	switch {
	case len(args) >= 2 && args[0] == "exit":
		code, err := strconv.Atoi(args[1])
		if err != nil {
			break
		}
		if len(args) > 2 {
			fmt.Println(args[2])
		}
		os.Exit(code)
	case len(args) == 1 && args[0] == "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case len(args) == 1 && args[0] == "spawn-sleep":
		child := exec.Command(os.Args[0], "sleep")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(childStarted, child.Process.Pid)
		_ = child.Wait()
		os.Exit(0)
	}
	fmt.Fprintf(os.Stderr, "unknown helper command %q\n", args)
	os.Exit(2)
}

// helperCommand returns the argv of the helper command args names, which
// is this test binary.
func helperCommand(t *testing.T, args ...string) CommandAction {
	t.Helper()
	t.Setenv(helperCommandEnv, "1")
	bin, err := os.Executable()
	require.NoError(t, err)
	return append(CommandAction{bin}, args...)
}

func TestCommandAction_Run(t *testing.T) {
	require.NoError(t, helperCommand(t, "exit", "0").Run())

	err := helperCommand(t, "exit", "1").Run()
	require.EqualError(t, err, "exit status 1")

	// The argument reaches the command as is: no shell splits or expands it.
	err = helperCommand(t, "exit", "3", "a  b; echo $HOME").Run()
	require.EqualError(t, err, "exit status 3: a  b; echo $HOME")

	require.Error(t, CommandAction{}.Run())
}

func TestRunCommand_KillsAHungCommand(t *testing.T) {
	prev := commandTimeout
	t.Cleanup(func() { commandTimeout = prev })

	tcs := []struct {
		name    string
		args    CommandAction
		timeout time.Duration
		wantOut string
	}{
		{
			name:    "a hung command",
			args:    helperCommand(t, "sleep"),
			timeout: 100 * time.Millisecond,
		},
		{
			// The command is killed, but the sleep it started keeps the
			// output pipe open. The timeout leaves the command time to
			// start the sleep.
			name:    "a child keeps the output open",
			args:    helperCommand(t, "spawn-sleep"),
			timeout: 2 * time.Second,
			wantOut: childStarted,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			commandTimeout = tc.timeout
			start := time.Now()
			out, err := RunCommand(tc.args[0], tc.args[1:]...)
			// The sleep that spawn-sleep started outlives the kill. It must
			// not outlive the test: on Windows it keeps the test binary from
			// being deleted.
			if _, rest, ok := strings.Cut(out, childStarted+" "); ok {
				fields := strings.Fields(rest)
				require.NotEmpty(t, fields, "no pid after %q", childStarted)
				pid, err := strconv.Atoi(fields[0])
				require.NoError(t, err)
				// On unix systems, Wait fails at once, as the sleep is not
				// a child of the test.
				if child, err := os.FindProcess(pid); err == nil {
					_ = child.Kill()
					_, _ = child.Wait()
				}
			}
			require.ErrorContains(t, err, fmt.Sprintf("timed out after %s", tc.timeout))
			assert.Contains(t, out, tc.wantOut)
			assert.Less(t, time.Since(start), tc.timeout+4*time.Second)
		})
	}
}

func TestCommandAction_String(t *testing.T) {
	a := CommandAction{"networksetup", "-setautoproxystate", "Wi-Fi", "off"}
	assert.Equal(t, "networksetup -setautoproxystate Wi-Fi off", a.String())
}
