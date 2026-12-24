package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	// maxBuildLogTail bounds how much of a build's output /log returns: some
	// builds write tens of megabytes.
	maxBuildLogTail = 256 << 10

	// finishedLogTTL is how long a finished build can still be read, so that
	// whoever follows it gets to see how it ended.
	finishedLogTTL = 2 * time.Minute
)

// buildOutput holds what a build has written, readable while the build runs.
type buildOutput struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *buildOutput) Write(b []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(b)
}

func (o *buildOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// tail returns the last limit bytes and the offset they start at. It copies them,
// so that keeping them does not keep the whole output in memory.
func (o *buildOutput) tail(limit int) (data []byte, offset int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	start := max(0, o.buf.Len()-limit)
	return bytes.Clone(o.buf.Bytes()[start:]), int64(start)
}

type buildLogKey struct {
	level, repo, pkgbase string
}

// buildLogSnapshot is the /log response, which alhp-web passes on to the status
// page. Data is the end of the output and starts Offset bytes into it.
type buildLogSnapshot struct {
	Started    int64  `json:"started"`
	LastOutput int64  `json:"last_output"`
	Done       bool   `json:"done"`
	Offset     int64  `json:"offset"`
	Data       []byte `json:"data"`
}

type buildLog struct {
	read func() buildLogSnapshot
	// finished is unset while the build runs
	finished time.Time
}

// buildLogs serves the output of running builds and of those that just finished.
type buildLogs struct {
	mu   sync.Mutex
	logs map[buildLogKey]*buildLog
}

// follow serves out under key. The returned function ends that: with keep, the end
// of the output stays readable for finishedLogTTL, otherwise it is gone at once.
func (l *buildLogs) follow(key buildLogKey, out *buildOutput, progress *progressWriter) (finish func(keep bool)) {
	read := func() buildLogSnapshot {
		data, offset := out.tail(maxBuildLogTail)
		return buildLogSnapshot{
			Started:    progress.created.Unix(),
			LastOutput: progress.lastWrite().Unix(),
			Offset:     offset,
			Data:       data,
		}
	}
	running := &buildLog{read: read}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.logs == nil {
		l.logs = make(map[buildLogKey]*buildLog)
	}
	l.logs[key] = running

	return func(keep bool) {
		last := read()
		last.Done = true

		l.mu.Lock()
		defer l.mu.Unlock()
		// the package may be building again already
		if l.logs[key] == running {
			delete(l.logs, key)
			if keep {
				l.logs[key] = &buildLog{read: func() buildLogSnapshot { return last }, finished: time.Now()}
			}
		}
		l.dropExpired()
	}
}

func (l *buildLogs) get(key buildLogKey) (*buildLog, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropExpired()
	b, ok := l.logs[key]
	return b, ok
}

func (l *buildLogs) dropExpired() {
	for key, b := range l.logs {
		if !b.finished.IsZero() && time.Since(b.finished) > finishedLogTTL {
			delete(l.logs, key)
		}
	}
}

func (l *buildLogs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	b, ok := l.get(buildLogKey{level: q.Get("level"), repo: q.Get("repo"), pkgbase: q.Get("pkgbase")})
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(b.read()); err != nil {
		log.Debugf("error writing build log: %v", err)
	}
}
