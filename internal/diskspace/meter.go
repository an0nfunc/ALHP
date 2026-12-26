package diskspace

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/c2h5oh/datasize"
)

const (
	freeInterval = time.Second
	// usageInterval is long because every sample walks the build's whole tree.
	usageInterval = time.Minute
)

// Meter follows the space one build uses. The zero value is ready to start, and
// Used may be called at any time.
type Meter struct {
	dirs    []string
	used    atomic.Uint64
	peak    datasize.ByteSize
	minFree datasize.ByteSize
	done    chan struct{}
	pollers sync.WaitGroup
}

// Start begins sampling what is below dirs and what is left on their filesystem.
// Every started meter must be stopped.
func (m *Meter) Start(dirs ...string) {
	m.start(freeInterval, usageInterval, dirs...)
}

func (m *Meter) start(freeEvery, usageEvery time.Duration, dirs ...string) {
	m.dirs = dirs
	m.minFree = math.MaxUint64
	m.done = make(chan struct{})
	// apart, since walking a large tree takes longer than a full disk may last
	m.pollers.Go(func() { m.every(freeEvery, m.sampleFree) })
	m.pollers.Go(func() { m.every(usageEvery, m.sampleUsage) })
}

// Stop ends the sampling after a last sample. It returns the most the build used
// and the least that was free meanwhile.
func (m *Meter) Stop() (peak, minFree datasize.ByteSize) {
	close(m.done)
	m.pollers.Wait()
	m.sampleFree()
	m.sampleUsage()
	return m.peak, m.minFree
}

// Used returns what the build used when it was last sampled.
func (m *Meter) Used() datasize.ByteSize {
	return datasize.ByteSize(m.used.Load())
}

func (m *Meter) every(interval time.Duration, sample func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		sample()
		select {
		case <-m.done:
			return
		case <-ticker.C:
		}
	}
}

func (m *Meter) sampleFree() {
	for _, dir := range m.dirs {
		if free, err := Free(dir); err == nil {
			m.minFree = min(m.minFree, free)
		}
	}
}

func (m *Meter) sampleUsage() {
	used := Usage(m.dirs...)
	m.used.Store(used.Bytes())
	m.peak = max(m.peak, used)
}
