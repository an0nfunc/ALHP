package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

var testLogKey = buildLogKey{repo: testkit.RepoExtra + "-" + testkit.MarchV3, pkgbase: "libstdc++5"}

// startTestLog follows a build that has written text so far.
func startTestLog(logs *buildLogs, text string) (progress *progressWriter, finish func(keep bool)) {
	out := new(buildOutput)
	progress = newProgressWriter(out)
	_, _ = progress.Write([]byte(text))
	return progress, logs.follow(testLogKey, out, progress)
}

func readTestLog(t *testing.T, logs *buildLogs, key buildLogKey) (int, buildLogSnapshot) {
	t.Helper()
	q := url.Values{"repo": {key.repo}, "pkgbase": {key.pkgbase}, "level": {key.level}}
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
	out := new(buildOutput)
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

func TestBuildLogsServesRunningBuild(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		logs := new(buildLogs)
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

		for _, other := range []buildLogKey{
			{repo: "extra-x86-64-v4", pkgbase: testLogKey.pkgbase},
			{repo: testLogKey.repo, pkgbase: "libstdc"},
			{repo: testLogKey.repo, pkgbase: testLogKey.pkgbase, level: "testing"},
		} {
			if code, _ := readTestLog(t, logs, other); code != http.StatusNotFound {
				t.Fatalf("%+v returned %d", other, code)
			}
		}
	})
}

func TestBuildLogsLimitsWhatIsServed(t *testing.T) {
	t.Parallel()
	logs := new(buildLogs)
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
		logs := new(buildLogs)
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
	logs := new(buildLogs)
	_, finish := startTestLog(logs, "nft: rule failed\n")
	finish(false)

	if code, s := readTestLog(t, logs, testLogKey); code != http.StatusNotFound {
		t.Fatalf("got %d with %q", code, s.Data)
	}
}

func TestBuildLogsNewBuildReplacesOld(t *testing.T) {
	t.Parallel()
	logs := new(buildLogs)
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
	logs := new(buildLogs)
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
