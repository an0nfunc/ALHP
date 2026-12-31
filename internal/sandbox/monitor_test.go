package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"somegit.dev/ALHP/ALHP.GO/internal/proc"
)

// runDetector drives a detector over run, simulating a build that accumulates
// cpuShare cores worth of CPU time and writes every outputEvery (0 meaning never).
// It returns how far into the run the detector fired and the cause it reported.
func runDetector(limits StallLimits, run time.Duration, cpuShare float64, outputEvery time.Duration) (time.Duration, error) {
	start := time.Now()
	detector := newStallDetector(limits, start, 0)

	var (
		cpu        time.Duration
		now        = start
		lastOutput = start
	)

	for range int(run / buildPollInterval) {
		now = now.Add(buildPollInterval)
		cpu += time.Duration(float64(buildPollInterval) * cpuShare)
		if outputEvery > 0 && now.Sub(lastOutput) >= outputEvery {
			lastOutput = now
		}

		if cause := detector.observe(now, cpu, lastOutput); cause != nil {
			return now.Sub(start), cause
		}
	}

	return 0, nil
}

func TestStallDetector(t *testing.T) {
	t.Parallel()

	limits := StallLimits{stall: 30 * time.Minute, silence: 90 * time.Minute}
	const run = 4 * time.Hour

	tests := []struct {
		name string
		// cpuShare is how many cores worth of CPU time the tree accumulates
		cpuShare float64
		// outputEvery is how often the build writes something, 0 meaning never
		outputEvery time.Duration
		wantCause   error
		// wantAfter is the window that must elapse before the kill is allowed
		wantAfter time.Duration
	}{
		{name: "compiling normally", cpuShare: 4, outputEvery: time.Minute},
		{name: "chatty but idle", cpuShare: 0, outputEvery: 10 * time.Minute},
		// output keeps the silence window open even when it is barely a trickle
		{name: "occasional output while busy", cpuShare: 4, outputEvery: 80 * time.Minute},
		// CPU work holds off the stall window but must not hold off silence: this is
		// the spinning-test-runner hang
		{name: "silent but cpu bound", cpuShare: 1, outputEvery: 0, wantCause: ErrBuildSilent, wantAfter: limits.silence},
		{name: "silent single-core link", cpuShare: 0.5, outputEvery: 0, wantCause: ErrBuildSilent, wantAfter: limits.silence},
		{name: "hung with no cpu at all", cpuShare: 0, outputEvery: 0, wantCause: ErrBuildStalled, wantAfter: limits.stall},
		{name: "hung with idle wakeups below floor", cpuShare: 0.001, outputEvery: 0, wantCause: ErrBuildStalled, wantAfter: limits.stall},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			firedAt, cause := runDetector(limits, run, tt.cpuShare, tt.outputEvery)

			if !errors.Is(cause, tt.wantCause) {
				t.Fatalf("cause = %v, want %v (fired after %s)", cause, tt.wantCause, firedAt)
			}
			// a build must never be killed before its window has passed
			if cause != nil && firedAt < tt.wantAfter {
				t.Fatalf("killed after %s, want at least %s", firedAt, tt.wantAfter)
			}
		})
	}
}

// TestStallDetectorWindowsAreIndependent guards that either window works on its
// own, so a deployment that disables one keeps the other.
func TestStallDetectorWindowsAreIndependent(t *testing.T) {
	t.Parallel()

	const run = 4 * time.Hour

	tests := []struct {
		name      string
		limits    StallLimits
		cpuShare  float64
		wantCause error
	}{
		{
			name:      "silence alone still kills a spinning build",
			limits:    StallLimits{silence: 90 * time.Minute},
			cpuShare:  1,
			wantCause: ErrBuildSilent,
		},
		{
			name:      "stall alone still kills an idle build",
			limits:    StallLimits{stall: 30 * time.Minute},
			cpuShare:  0,
			wantCause: ErrBuildStalled,
		},
		{
			name:     "both disabled kills nothing",
			limits:   StallLimits{},
			cpuShare: 0,
		},
		{
			name:     "stall alone leaves a spinning build running",
			limits:   StallLimits{stall: 30 * time.Minute},
			cpuShare: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			firedAt, cause := runDetector(tt.limits, run, tt.cpuShare, 0)
			if !errors.Is(cause, tt.wantCause) {
				t.Fatalf("cause = %v, want %v (fired after %s)", cause, tt.wantCause, firedAt)
			}
		})
	}
}

func TestStallDetectorNonMonotonicCPUDoesNotUnderflow(t *testing.T) {
	t.Parallel()

	// the caller clamps CPU to keep it monotonic, but a regression there must not
	// turn into a build that can never be killed
	start := time.Now()
	detector := newStallDetector(StallLimits{stall: time.Minute, silence: time.Hour}, start, 10*time.Hour)

	now := start
	for range 120 {
		now = now.Add(buildPollInterval)
		if errors.Is(detector.observe(now, 0, start), ErrBuildStalled) {
			return
		}
	}

	t.Fatal("detector never reported a stall for a tree that dropped to zero cpu")
}

// TestStallLimitsReason pins the log text apart from the two windows it names. It
// is the only signal in the journal saying which window fired, and swapping the two
// strings would be invisible to every other test here.
func TestStallLimitsReason(t *testing.T) {
	t.Parallel()

	limits := StallLimits{stall: 2 * time.Hour, silence: 6 * time.Hour}

	tests := []struct {
		cause error
		want  string
	}{
		{cause: ErrBuildStalled, want: "no progress for 2h0m0s"},
		{cause: ErrBuildSilent, want: "no output for 6h0m0s"},
		{cause: ErrBuildTimeout, want: "build timeout"},
		{cause: fmt.Errorf("wrapped: %w", ErrBuildSilent), want: "no output for 6h0m0s"},
		{cause: nil, want: "unknown reason"},
	}

	for _, tt := range tests {
		if got := limits.Reason(tt.cause); got != tt.want {
			t.Errorf("reason(%v) = %q, want %q", tt.cause, got, tt.want)
		}
	}
}

func TestProgressWriter(t *testing.T) {
	t.Parallel()

	var sink strings.Builder
	pw := NewProgressWriter(&sink)

	before := pw.LastWrite()
	time.Sleep(2 * time.Millisecond)

	if _, err := pw.Write([]byte("compiling")); err != nil {
		t.Fatalf("write: %v", err)
	}

	if !pw.LastWrite().After(before) {
		t.Errorf("LastWrite did not advance: %s not after %s", pw.LastWrite(), before)
	}
	if sink.String() != "compiling" {
		t.Errorf("underlying writer got %q, want %q", sink.String(), "compiling")
	}
}

// startTree starts a process in its own group, the shape the monitor samples, and
// kills the whole group on test exit.
func startTree(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()

	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		_ = proc.KillGroup(cmd)()
		_ = cmd.Wait()
	})

	return cmd
}

// startIdleTree starts a process that burns no CPU.
func startIdleTree(t *testing.T) *exec.Cmd {
	t.Helper()

	return startTree(t, "sleep", "30")
}

// startBusyTree starts a process that burns CPU continuously and never writes.
func startBusyTree(t *testing.T) *exec.Cmd {
	t.Helper()

	return startTree(t, "sh", "-c", "while :; do :; done")
}

func TestBuildMonitorReportsMemoryWithoutStalling(t *testing.T) {
	t.Parallel()

	cmd := startIdleTree(t)
	kills := make(chan error, 1)

	// zero windows disable detection, so an idle tree must survive
	monitor := StartMonitor(cmd.Process.Pid, NewProgressWriter(io.Discard), StallLimits{}, func(cause error) {
		kills <- cause
	})
	time.Sleep(2 * buildPollInterval)
	peak, outOfMemory := monitor.Stop()

	if peak <= 0 {
		t.Errorf("peak memory = %d kB, want > 0", peak)
	}
	if outOfMemory {
		t.Error("a process outside the devtools slice counts as killed for lack of memory")
	}
	select {
	case cause := <-kills:
		t.Errorf("onKill fired with %v while detection was disabled", cause)
	default:
	}
}

func TestBuildMonitorKillsIdleTree(t *testing.T) {
	t.Parallel()

	cmd := startIdleTree(t)
	kills := make(chan error, 1)

	monitor := StartMonitor(cmd.Process.Pid, NewProgressWriter(io.Discard),
		StallLimits{stall: time.Millisecond, silence: time.Hour}, func(cause error) {
			kills <- cause
		})
	defer monitor.Stop()

	select {
	case cause := <-kills:
		if !errors.Is(cause, ErrBuildStalled) {
			t.Errorf("cause = %v, want %v", cause, ErrBuildStalled)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("onKill never fired for a process consuming no cpu")
	}
}

// TestBuildMonitorKillsSilentTree covers the window a busy build cannot escape,
// end to end against a real process tree: this is the production hang, a spinning
// test runner that writes nothing.
//
// Both windows are live and the stall window is the shorter of the two, so only the
// tree's own CPU burn keeps it reopened long enough for silence to be what fires.
// Point this at an idle tree instead and it fails with ErrBuildStalled, which is the
// property that makes it worth running.
func TestBuildMonitorKillsSilentTree(t *testing.T) {
	t.Parallel()

	cmd := startBusyTree(t)
	kills := make(chan error, 1)

	monitor := StartMonitor(cmd.Process.Pid, NewProgressWriter(io.Discard),
		StallLimits{stall: 3 * buildPollInterval, silence: 5 * buildPollInterval}, func(cause error) {
			kills <- cause
		})
	defer monitor.Stop()

	select {
	case cause := <-kills:
		if !errors.Is(cause, ErrBuildSilent) {
			t.Errorf("cause = %v, want %v", cause, ErrBuildSilent)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("onKill never fired for a process that produced no output")
	}
}

func TestOOMWatch(t *testing.T) {
	t.Parallel()

	const slice = "/devtools.slice/devtools-alhp.slice"
	for name, tc := range map[string]struct {
		// slices has the slice each sample saw, counts what each read returns, below 0 for an error
		slices []string
		counts []int64
		want   bool
	}{
		"kill during the build":           {[]string{"", slice, slice}, []int64{2, 3}, true},
		"kills from before the build":     {[]string{slice, slice}, []int64{2, 2}, false},
		"build never got a container":     {[]string{"", ""}, nil, false},
		"first read fails":                {[]string{slice, slice}, []int64{-1, 2, 3}, true},
		"last read fails":                 {[]string{slice}, []int64{2, -1}, false},
		"counter starts over with a kill": {[]string{slice}, []int64{5, 1}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			watch := oomWatch{count: func(got string) (int64, error) {
				if got != slice {
					t.Errorf("asked for the kills of %q", got)
				}
				if len(tc.counts) == 0 {
					t.Fatal("read the counter more often than expected")
				}
				n := tc.counts[0]
				tc.counts = tc.counts[1:]
				if n < 0 {
					return 0, errors.New("unreadable")
				}
				return n, nil
			}}
			for _, s := range tc.slices {
				watch.observe(s)
			}
			if got := watch.killed(); got != tc.want {
				t.Errorf("killed() = %t, want %t", got, tc.want)
			}
		})
	}
}
