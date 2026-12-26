package diskspace

import (
	"crypto/rand"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/c2h5oh/datasize"
)

// slack covers directories and the filesystem's own rounding.
const slack = 256 * datasize.KB

func write(t *testing.T, path string, size datasize.ByteSize) {
	t.Helper()

	// random, so that a compressing filesystem keeps the blocks
	data := make([]byte, size)
	rand.Read(data)
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}
	// blocks are only allocated once written back
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func expectAbout(t *testing.T, what string, got, want datasize.ByteSize) {
	t.Helper()

	if got < want || got > want+slack {
		t.Errorf("%s = %s, want about %s", what, got, want)
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()

	first, second := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(first, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(first, "a", "b", "deep"), 2*datasize.MB)
	write(t, filepath.Join(second, "other"), datasize.MB)
	expectAbout(t, "Usage of both", Usage(first, second), 3*datasize.MB)

	if err := os.Link(filepath.Join(first, "a", "b", "deep"), filepath.Join(first, "link")); err != nil {
		t.Fatal(err)
	}
	expectAbout(t, "Usage with a hard link", Usage(first), 2*datasize.MB)

	sparse, err := os.Create(filepath.Join(second, "sparse"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sparse.Truncate(int64(datasize.GB)); err != nil {
		t.Fatal(err)
	}
	if err := sparse.Close(); err != nil {
		t.Fatal(err)
	}
	expectAbout(t, "Usage with a sparse file", Usage(second), datasize.MB)

	if got := Usage(filepath.Join(first, "gone")); got != 0 {
		t.Errorf("Usage of a missing dir = %s, want 0", got)
	}
}

func TestFree(t *testing.T) {
	t.Parallel()

	if free, err := Free(t.TempDir()); err != nil || free == 0 {
		t.Errorf("Free() = %s, %v", free, err)
	}
	if _, err := Free(filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Error("Free() of a missing dir returned no error")
	}
}

func TestMeter(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	file := filepath.Join(dir, "object")
	write(t, file, 4*datasize.MB)

	var meter Meter
	if got := meter.Used(); got != 0 {
		t.Errorf("Used() before the start = %s", got)
	}
	meter.start(time.Millisecond, time.Millisecond, dir)
	for deadline := time.Now().Add(10 * time.Second); meter.Used() < 4*datasize.MB; {
		if time.Now().After(deadline) {
			t.Fatalf("Used() = %s, want at least 4 MB", meter.Used())
		}
		time.Sleep(time.Millisecond)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}

	peak, minFree := meter.Stop()
	expectAbout(t, "peak", peak, 4*datasize.MB)
	if minFree == 0 || minFree == math.MaxUint64 {
		t.Errorf("lowest free space = %s", minFree)
	}
	if got := meter.Used(); got > slack {
		t.Errorf("Used() after the file is gone = %s", got)
	}
}

// A build shorter than the interval is measured by the last sample.
func TestMeterMeasuresShortBuild(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	var meter Meter
	meter.start(time.Hour, time.Hour, dir)
	time.Sleep(20 * time.Millisecond)
	write(t, filepath.Join(dir, "object"), 4*datasize.MB)

	peak, _ := meter.Stop()
	expectAbout(t, "peak", peak, 4*datasize.MB)
}
