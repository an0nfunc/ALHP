package sandbox

import (
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/proc"
)

var (
	// ErrBuildStalled is the cancel cause used when a build produced neither output
	// nor meaningful CPU work for build.stall_timeout.
	ErrBuildStalled = errors.New("build stalled")
	// ErrBuildSilent is the cancel cause used when a build produced no output at all
	// for build.silence_timeout, however busy it looked.
	ErrBuildSilent = errors.New("build silent")
	// ErrBuildTimeout is the cancel cause used when a build exceeded build.timeout.
	ErrBuildTimeout = errors.New("build timeout")
)

const (
	// Both windows below are deliberately generous, because the two ways of being
	// wrong are not symmetric. A missed hang costs detection latency. A false positive
	// costs the package: the build is recorded failed, the already published optimized
	// package is purged from the repo, and isPkgFailed then holds the failure until
	// upstream ships a new version, so it does not simply come back on the next pass.

	// defaultStallTimeout is how long a build may make no progress before it is killed.
	// Legitimate builds can be silent for a long time.
	defaultStallTimeout = 2 * time.Hour

	// defaultSilenceTimeout is how long a build may produce no output whatsoever,
	// regardless of how much CPU it burns, before it is killed. It covers the hang
	// stall detection is structurally blind to: a test runner that deadlocks with its
	// worker threads spinning looks like progress to it forever, so without this
	// window only build.timeout would ever end that build, and that one is off by
	// default. Set far above the longest legitimate silent stretch, a large LTO link
	// at roughly an hour.
	defaultSilenceTimeout = 6 * time.Hour

	// cpuProgressFloor is the share of a single core the build tree must average over
	// the current window to count as making progress. A build with makej > 1 sits
	// orders of magnitude above this; a hung process waking on a timer sits far below.
	cpuProgressFloor = 0.01

	// buildPollInterval is how often the build's process tree is sampled.
	buildPollInterval = 1 * time.Second

	// buildKillGrace bounds how long Wait may block on output pipes after the build
	// was killed, so a leaked grandchild holding the pipe cannot hang the worker.
	buildKillGrace = 30 * time.Second
)

// StallLimits are the two no-progress windows applied to a running build. They
// differ only in what reopens them: stall accepts CPU work as progress, silence
// accepts nothing but output. A zero window is disabled.
type StallLimits struct {
	stall   time.Duration
	silence time.Duration
}

// NewStallLimits reads the configured windows. Zero disables that window.
func NewStallLimits(stall, silence string) StallLimits {
	return StallLimits{
		stall:   config.Duration(stall, defaultStallTimeout, "build.stall_timeout"),
		silence: config.Duration(silence, defaultSilenceTimeout, "build.silence_timeout"),
	}
}

// Reason renders a kill for the log, naming the window that tripped and how long
// it was open. Only the detector's own causes carry a window, so anything else is
// reported as-is rather than mislabelled as one of them.
func (l StallLimits) Reason(cause error) string {
	switch {
	// unreachable, the monitor only calls this for a cause it just produced, but a
	// panic here would land in the monitor goroutine and take the daemon with it
	case cause == nil:
		return "unknown reason"
	case errors.Is(cause, ErrBuildStalled):
		return fmt.Sprintf("no progress for %s", l.stall)
	case errors.Is(cause, ErrBuildSilent):
		return fmt.Sprintf("no output for %s", l.silence)
	default:
		return cause.Error()
	}
}

// ProgressWriter records when output was last written, so a stalled build can be
// told apart from one that is merely slow.
type ProgressWriter struct {
	// Created carries a monotonic reading, and last is stored as an offset from it
	// rather than as a wall-clock timestamp. Add preserves that reading, so the
	// detector compares like with like and a clock step cannot mask a stall.
	Created time.Time
	w       io.Writer
	last    atomic.Int64
}

func NewProgressWriter(w io.Writer) *ProgressWriter {
	return &ProgressWriter{Created: time.Now(), w: w}
}

func (p *ProgressWriter) Write(b []byte) (int, error) {
	p.last.Store(int64(time.Since(p.Created)))
	return p.w.Write(b)
}

func (p *ProgressWriter) LastWrite() time.Time {
	return p.Created.Add(time.Duration(p.last.Load()))
}

// stallDetector tracks two windows over a running build.
//
// The stall window is reopened by output or by CPU work, so a silent but CPU-bound
// step (a long LTO link) is not mistaken for a hang, and a hung test blocked on a
// socket is not kept alive by its own idle wakeups.
//
// The silence window is reopened by output alone. It is the only thing that catches
// a hang which keeps a core busy, such as a deadlocked test runner whose threads
// spin: to the stall window that is indistinguishable from a long link, forever.
// Because it ignores CPU entirely it is the blunter of the two and runs on a much
// longer timeout.
type stallDetector struct {
	limits StallLimits

	// the windows are reopened by different signals, so their starts drift apart and
	// each is measured against its own
	stallStart   time.Time
	stallCPU     time.Duration
	silenceStart time.Time
}

func newStallDetector(limits StallLimits, now time.Time, cpu time.Duration) *stallDetector {
	return &stallDetector{limits: limits, stallStart: now, stallCPU: cpu, silenceStart: now}
}

// observe feeds one sample to the detector and reports the cancel cause the build
// must be killed with, or nil while it is still making progress. cpu must be
// monotonic across calls.
func (s *stallDetector) observe(now time.Time, cpu time.Duration, lastOutput time.Time) error {
	elapsed := now.Sub(s.stallStart)
	computed := cpu-s.stallCPU >= time.Duration(float64(elapsed)*cpuProgressFloor)

	switch {
	case lastOutput.After(s.stallStart) || computed:
		s.stallStart = now
		s.stallCPU = cpu
	case s.limits.stall > 0 && elapsed >= s.limits.stall:
		return ErrBuildStalled
	}

	switch {
	case lastOutput.After(s.silenceStart):
		s.silenceStart = now
	case s.limits.silence > 0 && now.Sub(s.silenceStart) >= s.limits.silence:
		return ErrBuildSilent
	}

	return nil
}

// oomWatch tells whether the kernel killed a process for lack of memory while a build
// ran. It counts the kills of all builds, because the count of a single build is gone as
// soon as its container ends. A build that fails while the kernel kills another one can
// be retried needlessly.
type oomWatch struct {
	count  func(slice string) (int64, error)
	slice  string
	before int64
}

// observe records the kill count of the first slice that can be read. killed compares
// against it.
func (w *oomWatch) observe(slice string) {
	if w.slice != "" || slice == "" {
		return
	}
	if n, err := w.count(slice); err == nil {
		w.slice, w.before = slice, n
	}
}

func (w *oomWatch) killed() bool {
	if w.slice == "" {
		return false
	}
	n, err := w.count(w.slice)
	return err == nil && n > w.before
}

// Monitor samples a running build's process tree in the background, tracking
// peak memory and watching for a lack of progress.
type Monitor struct {
	done   chan struct{}
	result chan int64
	// only poll may use oom until result is received
	oom oomWatch
}

// StartMonitor begins sampling the process tree rooted at pid. When the build
// trips one of the enabled windows, onKill is called once with the cause and is
// expected to kill the build. Every monitor must be stopped.
func StartMonitor(pid int, out *ProgressWriter, limits StallLimits, onKill func(error)) *Monitor {
	m := &Monitor{done: make(chan struct{}), result: make(chan int64), oom: oomWatch{count: proc.OOMKills}}
	go m.poll(pid, out, limits, onKill)
	return m
}

// Stop ends the sampling and returns the tree's peak memory (swap included, in kB) and
// whether the kernel killed a process of any build for lack of memory in the meantime.
func (m *Monitor) Stop() (peakMemory int64, outOfMemory bool) {
	close(m.done)
	peakMemory = <-m.result
	return peakMemory, m.oom.killed()
}

func (m *Monitor) poll(pid int, out *ProgressWriter, limits StallLimits, onKill func(error)) {
	var (
		peakMemory int64
		maxCPU     time.Duration
		killed     bool
	)
	detector := newStallDetector(limits, time.Now(), 0)

	for {
		select {
		case <-m.done:
			m.result <- peakMemory
			return
		default:
		}

		sample := proc.SampleTree(pid)
		m.oom.observe(sample.Slice)
		if sample.Memory > peakMemory {
			peakMemory = sample.Memory
		}
		// the walk races with processes exiting, so a sample can come back short.
		// clamp to keep the series monotonic for the detector.
		if sample.CPU > maxCPU {
			maxCPU = sample.CPU
		}

		if !killed {
			if cause := detector.observe(time.Now(), maxCPU, out.LastWrite()); cause != nil {
				killed = true
				onKill(cause)
			}
		}

		time.Sleep(buildPollInterval)
	}
}
