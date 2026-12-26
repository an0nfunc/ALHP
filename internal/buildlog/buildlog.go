// Package buildlog serves the output of running builds.
package buildlog

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
)

const (
	// maxBuildLogTail bounds how much of a build's output /log returns: some
	// builds write tens of megabytes.
	maxBuildLogTail = 256 << 10

	// finishedLogTTL is how long a finished build can still be read, so that
	// whoever follows it gets to see how it ended.
	finishedLogTTL = 2 * time.Minute

	// maxHeld bounds what Output holds back. Longer than any address, even inside a
	// host name.
	maxHeld = 256
)

// Output holds what a build has written, readable while the build runs.
type Output struct {
	// Hide, if set, is applied to the output before it is stored.
	Hide func([]byte) []byte

	mu  sync.Mutex
	buf bytes.Buffer
	// held is the end of the output while it may be the start of an address.
	held []byte
}

func (o *Output) Write(b []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.Hide == nil {
		return o.buf.Write(b)
	}
	text := append(o.held, b...) //nolint:gocritic
	end := addressStart(text)
	o.buf.Write(o.Hide(text[:end]))
	o.held = bytes.Clone(text[end:])
	return len(b), nil
}

// String returns the whole output. Only for finished builds, see release.
func (o *Output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.release()
	return o.buf.String()
}

// release adds the held back text to the output. Only for when the build has stopped
// writing, since an address could otherwise be split.
func (o *Output) release() {
	if len(o.held) > 0 {
		o.buf.Write(o.Hide(o.held))
		o.held = nil
	}
}

// addressStart returns the start of an address that may be cut off at the end of text,
// or len(text) if there is none. Public IPv4 and IPv6 addresses both start with a digit.
func addressStart(text []byte) int {
	start := len(text)
	for i := len(text) - 1; i >= 0 && len(text)-i <= maxHeld; i-- {
		switch c := text[i]; {
		case '0' <= c && c <= '9':
			start = i
		case 'a' <= c && c <= 'f', 'A' <= c && c <= 'F', c == ':', c == '.', c == '-':
		default:
			return start
		}
	}
	return start
}

// tail returns the last limit bytes and the offset they start at. It copies them,
// so that keeping them does not keep the whole output in memory.
func (o *Output) tail(limit int) (data []byte, offset int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	start := max(0, o.buf.Len()-limit)
	return bytes.Clone(o.buf.Bytes()[start:]), int64(start)
}

type Key struct {
	Level, Repo, Pkgbase string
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

// Logs serves the output of running builds and of those that just finished.
type Logs struct {
	mu   sync.Mutex
	logs map[Key]*buildLog
}

// Follow serves out under key. The returned function ends that: with keep, the end
// of the output stays readable for finishedLogTTL, otherwise it is gone at once.
func (l *Logs) Follow(key Key, out *Output, progress *sandbox.ProgressWriter) (finish func(keep bool)) {
	read := func() buildLogSnapshot {
		data, offset := out.tail(maxBuildLogTail)
		return buildLogSnapshot{
			Started:    progress.Created.Unix(),
			LastOutput: progress.LastWrite().Unix(),
			Offset:     offset,
			Data:       data,
		}
	}
	running := &buildLog{read: read}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.logs == nil {
		l.logs = make(map[Key]*buildLog)
	}
	l.logs[key] = running

	return func(keep bool) {
		out.mu.Lock()
		out.release()
		out.mu.Unlock()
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

func (l *Logs) get(key Key) (*buildLog, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropExpired()
	b, ok := l.logs[key]
	return b, ok
}

func (l *Logs) dropExpired() {
	for key, b := range l.logs {
		if !b.finished.IsZero() && time.Since(b.finished) > finishedLogTTL {
			delete(l.logs, key)
		}
	}
}

func (l *Logs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	b, ok := l.get(Key{Level: q.Get("level"), Repo: q.Get("repo"), Pkgbase: q.Get("pkgbase")})
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(b.read()); err != nil {
		log.Debugf("error writing build log: %v", err)
	}
}
