package buildlog

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"somegit.dev/ALHP/ALHP.GO/internal/ownaddr"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

var testLogKey = Key{Repo: testkit.RepoExtra + "-" + testkit.MarchV3, Pkgbase: "libstdc++5"}

// startTestLog follows a build that has written text so far.
func startTestLog(logs *Logs, text string) (progress *sandbox.ProgressWriter, finish func(keep bool)) {
	out := new(Output)
	progress = sandbox.NewProgressWriter(out)
	_, _ = progress.Write([]byte(text))
	return progress, logs.Follow(testLogKey, out, progress)
}

func readTestLog(t *testing.T, logs *Logs, key Key) (int, buildLogSnapshot) {
	t.Helper()
	q := url.Values{"repo": {key.Repo}, "pkgbase": {key.Pkgbase}, "level": {key.Level}}
	rec := httptest.NewRecorder()
	logs.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/log?"+q.Encode(), http.NoBody))
	var s buildLogSnapshot
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, s
}

func TestBuildOutputTail(t *testing.T) {
	t.Parallel()
	out := new(Output)
	_, _ = out.Write([]byte("first\n"))
	_, _ = out.Write([]byte("second\n"))

	if data, offset := out.tail(100); string(data) != "first\nsecond\n" || offset != 0 {
		t.Fatalf("whole output is %q at %d", data, offset)
	}
	data, offset := out.tail(7)
	if string(data) != "second\n" || offset != 6 {
		t.Fatalf("last 7 bytes are %q at %d", data, offset)
	}
	if out.String() != "first\nsecond\n" {
		t.Fatalf("output is %q", out.String())
	}

	_, _ = out.Write(make([]byte, 1<<20))
	if data, _ := out.tail(7); cap(data) > 1<<10 {
		t.Fatalf("7 bytes hold on to %d", cap(data))
	}
}

// However the output is cut into writes, nobody reads an address or the first half of
// one, and nothing else changes.
func TestOutputHidesAddresses(t *testing.T) {
	t.Parallel()

	const address, other = "2001:db8:12:3400:5054:ff:fe12:3456", "198.51.100.7"
	const address4 = "203.0.113.47"
	own := new(ownaddr.List)
	own.Watch(t.Context(), func() []string { return []string{address, address4} })
	text := "from [" + address + "]:443 to " + other + "\n.....\n\x1b[1;94m" + address4 + "\x1b[0m last " + address
	want := strings.NewReplacer(address, ownaddr.Placeholder, address4, ownaddr.Placeholder).Replace(text)

	for size := 1; size <= len(text); size++ {
		out := &Output{Hide: own.Hide}
		for rest := text; rest != ""; {
			n := min(size, len(rest))
			if written, err := out.Write([]byte(rest[:n])); written != n || err != nil {
				t.Fatalf("Write() = %d, %v", written, err)
			}
			rest = rest[n:]
			if data, _ := out.tail(1 << 10); !strings.HasPrefix(want, string(data)) {
				t.Fatalf("writes of %d bytes: readers see %q", size, data)
			}
		}
		if got := out.String(); got != want {
			t.Fatalf("writes of %d bytes: got %q, want %q", size, got, want)
		}
	}
}

// Only what may be an address is held back, so that progress shows up at once.
func TestOutputHoldsBackOnlyAddresses(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ text, want string }{
		{"compiling", "compiling"},
		{"tests/test_a.py .....", "tests/test_a.py ....."},
		{"[ 45%]", "[ 45%]"},
		{"listening on 198.51.", "listening on "},
		{"from 2001:db8:", "from "},
		{strings.Repeat("0", 2*maxHeld), strings.Repeat("0", maxHeld)},
	} {
		out := &Output{Hide: bytes.Clone}
		_, _ = out.Write([]byte(tt.text))
		if data, _ := out.tail(1 << 10); string(data) != tt.want {
			t.Errorf("%q: readers see %q, want %q", tt.text, data, tt.want)
		}
	}
}

func TestFinishedLogHasHeldBackEnd(t *testing.T) {
	t.Parallel()

	logs, out := new(Logs), &Output{Hide: bytes.Clone}
	progress := sandbox.NewProgressWriter(out)
	finish := logs.Follow(testLogKey, out, progress)
	_, _ = progress.Write([]byte("exit code 1"))
	if _, s := readTestLog(t, logs, testLogKey); string(s.Data) != "exit code " {
		t.Errorf("running: got %q", s.Data)
	}
	finish(true)
	if _, s := readTestLog(t, logs, testLogKey); string(s.Data) != "exit code 1" {
		t.Errorf("finished: got %q", s.Data)
	}
}

func TestBuildLogsServesRunningBuild(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		logs := new(Logs)
		if code, _ := readTestLog(t, logs, testLogKey); code != http.StatusNotFound {
			t.Fatalf("a package that is not building returned %d", code)
		}

		started := time.Now()
		progress, finish := startTestLog(logs, "==> Starting build()...\n")
		defer finish(true)
		time.Sleep(time.Minute)
		_, _ = progress.Write([]byte("compiling\n"))
		time.Sleep(time.Minute)

		code, s := readTestLog(t, logs, testLogKey)
		if code != http.StatusOK || string(s.Data) != "==> Starting build()...\ncompiling\n" || s.Offset != 0 {
			t.Fatalf("got %d with %q at %d", code, s.Data, s.Offset)
		}
		if s.Done || s.Started != started.Unix() || s.LastOutput != started.Add(time.Minute).Unix() {
			t.Fatalf("done %v, started %d, last output %d, want the build of %d", s.Done, s.Started, s.LastOutput, started.Unix())
		}

		for _, other := range []Key{
			{Repo: "extra-x86-64-v4", Pkgbase: testLogKey.Pkgbase},
			{Repo: testLogKey.Repo, Pkgbase: "libstdc"},
			{Repo: testLogKey.Repo, Pkgbase: testLogKey.Pkgbase, Level: "testing"},
		} {
			if code, _ := readTestLog(t, logs, other); code != http.StatusNotFound {
				t.Fatalf("%+v returned %d", other, code)
			}
		}
	})
}

func TestBuildLogsLimitsWhatIsServed(t *testing.T) {
	t.Parallel()
	logs := new(Logs)
	_, finish := startTestLog(logs, strings.Repeat("x", 100)+strings.Repeat("y", maxBuildLogTail))
	defer finish(true)

	_, s := readTestLog(t, logs, testLogKey)
	if len(s.Data) != maxBuildLogTail || s.Data[0] != 'y' || s.Offset != 100 {
		t.Fatalf("got %d bytes from %d", len(s.Data), s.Offset)
	}
}

func TestBuildLogsKeepsFinishedBuildForAWhile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		logs := new(Logs)
		progress, finish := startTestLog(logs, "building\n")
		_, _ = progress.Write([]byte("==> Finished making\n"))
		finish(true)

		time.Sleep(finishedLogTTL - time.Second)
		code, s := readTestLog(t, logs, testLogKey)
		if code != http.StatusOK || !s.Done || !strings.HasSuffix(string(s.Data), "==> Finished making\n") {
			t.Fatalf("got %d, done %v, %q", code, s.Done, s.Data)
		}

		time.Sleep(2 * time.Second)
		if code, _ := readTestLog(t, logs, testLogKey); code != http.StatusNotFound {
			t.Fatalf("a build finished long ago returned %d", code)
		}
		if len(logs.logs) != 0 {
			t.Fatalf("%d logs are still held", len(logs.logs))
		}
	})
}

func TestBuildLogsCanDropFinishedBuild(t *testing.T) {
	t.Parallel()
	logs := new(Logs)
	_, finish := startTestLog(logs, "nft: rule failed\n")
	finish(false)

	if code, s := readTestLog(t, logs, testLogKey); code != http.StatusNotFound {
		t.Fatalf("got %d with %q", code, s.Data)
	}
}

func TestBuildLogsNewBuildReplacesOld(t *testing.T) {
	t.Parallel()
	logs := new(Logs)
	_, finishOld := startTestLog(logs, "old\n")
	_, finishNew := startTestLog(logs, "new\n")
	defer finishNew(true)
	finishOld(true)

	if _, s := readTestLog(t, logs, testLogKey); s.Done || string(s.Data) != "new\n" {
		t.Fatalf("got done %v, %q, want the running build", s.Done, s.Data)
	}
}

// TestBuildLogsConcurrentReads only finds something under -race.
func TestBuildLogsConcurrentReads(t *testing.T) {
	t.Parallel()
	logs := new(Logs)
	progress, finish := startTestLog(logs, "")
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			_, _ = progress.Write([]byte("line\n"))
		}
		finish(true)
	})
	wg.Go(func() {
		for range 200 {
			readTestLog(t, logs, testLogKey)
		}
	})
	wg.Wait()
}
