// Package upstream fetches .SRCINFO files and package sources from Arch's GitLab
// and parses state files.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Morganamilo/go-srcinfo"
	"github.com/sethvargo/go-retry"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/glob"
	"somegit.dev/ALHP/ALHP.GO/internal/proc"
)

var (
	reReplaceSinglePlus    = regexp.MustCompile(`(?m)([a-zA-Z0-9]+)\+([a-zA-Z]+)`)
	reReplaceRemainingPlus = regexp.MustCompile(`(?m)\+`)
	reReplaceSpecialChars  = regexp.MustCompile(`(?m)[^a-zA-Z0-9_\-.]`)
	reReplaceUnderscore    = regexp.MustCompile(`(?m)[_\-]{2,}`)
	reReplaceTree          = regexp.MustCompile(`(?m)^tree$`)
)

// upstreamUserAgent names ALHP on every request to gitlab.archlinux.org, HTTP and
// git alike, so the people running it can tell this traffic apart and know whom to
// ask about it rather than having only an address to block.
const upstreamUserAgent = "ALHP.GO (+https://alhp.dev; https://somegit.dev/ALHP/ALHP.GO)"

const (
	upstreamBaseURL = "https://gitlab.archlinux.org/archlinux/packaging/packages"
	// srcinfoTimeout bounds a whole .SRCINFO request, body included. genQueue
	// fetches them one after another, so without it a single hung connection would
	// hold the whole queue until the kernel gave up on it.
	srcinfoTimeout = 30 * time.Second
	// MaxSrcinfoSize caps what reading a .SRCINFO or a tag object may buffer. Real ones
	// are a few KiB.
	MaxSrcinfoSize = 1 << 20
	// srcinfoInterval spaces .SRCINFO requests. Raw files count against gitlab's
	// unauthenticated web limit of 600 requests per 10 minutes per address, which
	// one cycle's genQueue can need more than; git traffic does not count.
	srcinfoInterval = 1100 * time.Millisecond
	// maxRateLimitWait is the longest Retry-After a 429 may hold requests for.
	// gitlab's window is 10 minutes, so a longer one is a refusal.
	maxRateLimitWait = 15 * time.Minute
	// maxRateLimited 429s in a row for one .SRCINFO open the breaker: a budget
	// spent again as soon as it resets is not one waiting will get back.
	maxRateLimited = 3
	// A clone is bounded per attempt and in total, so an outage costs a build
	// slot minutes. Unbounded, a retry could hold both unknown-memory slots for
	// hours and keep the cycle, and with it publishing, from ending.
	cloneAttemptTimeout = 3 * time.Minute
	cloneMaxDuration    = 10 * time.Minute
	cloneMaxDelay       = time.Minute
	cloneBaseDelay      = 10 * time.Second
	// maxUpstreamFailures consecutive failures stop all gitlab traffic for the
	// rest of the cycle, so an outage drains the queue as delayed packages
	// instead of every queue entry retrying on its own.
	maxUpstreamFailures = 5
	// maxConcurrentClones caps clones in flight. buildQueue admits every package
	// that fits under memory_limit and each build starts with a clone, so without
	// it dozens would reach gitlab at once.
	maxConcurrentClones = 4
)

var (
	// ErrSourceUnavailable marks a fetch or clone that failed for want of an
	// answer from gitlab. It says nothing about the package, so build() maps it
	// to a delay rather than to the purge a plain error gets.
	ErrSourceUnavailable = errors.New("source unavailable")
	// ErrUpstreamUnavailable is what every request gets once the breaker is open.
	ErrUpstreamUnavailable = errors.New("gitlab stopped answering, not asking again this cycle")
	errRateLimited         = errors.New("rate limited")
	// reTagRev matches a git object id the way git rev-parse prints it.
	reTagRev = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// reGitlabAnswered matches clone failures that are gitlab's answer about the
	// package rather than a failure to get one: a missing tag or branch, or a
	// missing project, which gitlab answers with a 401 and git turns into a
	// credential prompt. Retrying those cannot help, and counting them would let
	// a few renamed packages stop the cycle.
	reGitlabAnswered = regexp.MustCompile(`not found in upstream|repository '[^']*' not found|` +
		`could not read Username|terminal prompts disabled|The requested URL returned error: 40[14]\b`)
	// reGitlabRefused matches gitlab refusing ALHP itself, which is how a
	// blocklist or a rate limiter answers. Retrying that, while other clones'
	// successes keep resetting the count, is what gets an address banned, so it
	// opens the breaker at once.
	reGitlabRefused = regexp.MustCompile(`The requested URL returned error: (403|429)\b`)
)

// Client is one build cycle's view of gitlab.archlinux.org. genQueue asks for a
// .SRCINFO and buildQueue for a checkout once per march, and every march of a
// pkgbase wants the same (pkgbase, ref), so each is fetched once and shared. A
// new one per cycle is what lets a tag missing in one cycle be found in the next.
type Client struct {
	baseURL  string
	client   *http.Client
	Clone    func(ctx context.Context, url, ref, dir string) error
	cacheDir string
	// gnupgHome holds the keys and the trust that release tags are checked against
	gnupgHome string

	maxRetries     uint64
	attemptTimeout time.Duration
	maxDuration    time.Duration
	maxDelay       time.Duration
	baseDelay      time.Duration

	// failures counts gitlab requests in a row that got no answer; open is set
	// once it reaches maxUpstreamFailures and stays set for the cycle
	failures atomic.Int64
	open     atomic.Bool
	// cloneSlots holds one token per clone in flight
	cloneSlots chan struct{}
	// pace spaces .SRCINFO requests and holds them while gitlab's limit is spent
	pace pacer

	mu sync.Mutex
	// srcinfos holds the raw text rather than the parsed struct: build() goes on
	// using the struct genQueue assigned, appending to its slices among other
	// things, so marches must not share one.
	srcinfos map[string]*onceResult
	trees    map[string]*onceResult
}

type onceResult struct {
	once sync.Once
	val  string
	err  error
}

// cached runs fn once per key and hands every caller its result, failures
// included, so a package that cannot be fetched costs one attempt per cycle
// rather than one per march.
func (u *Client) cached(results map[string]*onceResult, key string, fn func() (string, error)) (string, error) {
	u.mu.Lock()
	r, ok := results[key]
	if !ok {
		r = new(onceResult)
		results[key] = r
	}
	u.mu.Unlock()

	r.once.Do(func() { r.val, r.err = fn() })

	return r.val, r.err
}

func upstreamKey(pkgbase, ref string) string {
	return pkgbase + "\x00" + ref
}

// New starts with an empty dir, which also clears whatever a crashed
// cycle left behind.
func New(dir string, maxRetries uint64) (*Client, error) {
	if err := os.RemoveAll(dir); err != nil {
		return nil, fmt.Errorf("clearing source cache %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("creating source cache %s: %w", dir, err)
	}

	return &Client{
		baseURL:        upstreamBaseURL,
		client:         newSrcinfoClient(),
		Clone:          gitClone,
		cacheDir:       dir,
		gnupgHome:      pacmanGnupgHome,
		maxRetries:     maxRetries,
		attemptTimeout: cloneAttemptTimeout,
		maxDuration:    cloneMaxDuration,
		maxDelay:       cloneMaxDelay,
		baseDelay:      cloneBaseDelay,
		cloneSlots:     make(chan struct{}, maxConcurrentClones),
		pace:           pacer{interval: srcinfoInterval},
		srcinfos:       make(map[string]*onceResult),
		trees:          make(map[string]*onceResult),
	}, nil
}

// pacer hands out request slots interval apart.
type pacer struct {
	interval time.Duration

	mu   sync.Mutex
	next time.Time
}

// wait blocks until the next slot and takes it. A hold placed while it sleeps
// still applies, as it rechecks on waking.
func (p *pacer) wait(ctx context.Context) error {
	for {
		p.mu.Lock()
		now := time.Now()
		if !now.Before(p.next) {
			p.next = now.Add(p.interval)
			p.mu.Unlock()
			return nil
		}
		d := p.next.Sub(now)
		p.mu.Unlock()

		select {
		case <-time.After(d):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// holdUntil gives out no slot before t.
func (p *pacer) holdUntil(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t.After(p.next) {
		p.next = t
	}
}

// record feeds one gitlab request into the breaker. answered is any response
// that is gitlab's own word on the package, a 404 included.
func (u *Client) record(answered bool) {
	if answered {
		u.failures.Store(0)
		return
	}
	if u.failures.Add(1) >= maxUpstreamFailures {
		u.trip(fmt.Sprintf("%d gitlab requests in a row failed", maxUpstreamFailures))
	}
}

// trip opens the breaker for the rest of the cycle, logging why once.
func (u *Client) trip(why string) {
	if u.open.CompareAndSwap(false, true) {
		log.Errorf("%s, not contacting gitlab again this cycle", why)
	}
}

// newSrcinfoClient follows no redirects: gitlab answers a raw URL for a missing
// project with a 302 to its sign-in page, whose HTML would otherwise cost a
// second request and then be parsed as a .SRCINFO.
func newSrcinfoClient() *http.Client {
	return &http.Client{
		Timeout: srcinfoTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (u *Client) Close() {
	if err := os.RemoveAll(u.cacheDir); err != nil {
		log.Warningf("error removing source cache %s: %v", u.cacheDir, err)
	}
}

// gitlabProject maps a pkgbase to its project name on gitlab.archlinux.org, which
// allows neither "+" nor a project called "tree".
func gitlabProject(pkgbase string) string {
	project := reReplaceSinglePlus.ReplaceAllString(pkgbase, "$1-$2")
	project = reReplaceRemainingPlus.ReplaceAllString(project, "plus")
	project = reReplaceSpecialChars.ReplaceAllString(project, "-")
	project = reReplaceUnderscore.ReplaceAllString(project, "-")

	return reReplaceTree.ReplaceAllString(project, "unix-tree")
}

// checkPkgRef vets what FetchSrcinfo and Tree build URLs and cache paths from.
func checkPkgRef(pkgbase, ref string) error {
	if err := CheckMetaName("pkgbase", pkgbase); err != nil {
		return err
	}

	return CheckMetaName("ref", ref)
}

// FetchSrcinfo returns the .SRCINFO of pkgbase at ref, parsed afresh for every
// caller.
func (u *Client) FetchSrcinfo(ctx context.Context, pkgbase, ref string) (*srcinfo.Srcinfo, error) {
	if err := checkPkgRef(pkgbase, ref); err != nil {
		return nil, err
	}

	body, err := u.cached(u.srcinfos, upstreamKey(pkgbase, ref), func() (string, error) {
		return u.getSrcinfo(ctx, pkgbase, ref)
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSourceUnavailable, err)
	}

	info, err := srcinfo.Parse(body)
	if err != nil {
		return nil, err
	}
	if err := CheckSrcinfo(info, pkgbase); err != nil {
		return nil, err
	}

	return info, nil
}

func (u *Client) getSrcinfo(ctx context.Context, pkgbase, ref string) (string, error) {
	url := fmt.Sprintf("%s/%s/-/raw/%s/.SRCINFO", u.baseURL, gitlabProject(pkgbase), ref)
	for attempt := 1; ; attempt++ {
		body, wait, err := u.requestSrcinfo(ctx, url)
		if !errors.Is(err, errRateLimited) {
			return body, err
		}
		if attempt == maxRateLimited {
			u.trip(fmt.Sprintf("gitlab rate limited %s %d times in a row", url, maxRateLimited))
			return "", err
		}
		log.Warningf("%v, holding gitlab requests for %s", err, wait)
		u.pace.holdUntil(time.Now().Add(wait))
	}
}

// requestSrcinfo makes one paced request for url. A 429 that says when the
// budget resets is errRateLimited with that wait; any other refusal opens the
// breaker.
func (u *Client) requestSrcinfo(ctx context.Context, url string) (string, time.Duration, error) {
	if u.open.Load() {
		return "", 0, ErrUpstreamUnavailable
	}
	if err := u.pace.wait(ctx); err != nil {
		return "", 0, err
	}
	// the breaker may have opened while this request waited
	if u.open.Load() {
		return "", 0, ErrUpstreamUnavailable
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", upstreamUserAgent)

	resp, err := u.client.Do(req)
	if err != nil {
		u.record(false)
		return "", 0, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusTooManyRequests:
		if wait, ok := retryAfter(resp.Header); ok && resp.StatusCode == http.StatusTooManyRequests {
			return "", wait, fmt.Errorf("%s: %s: %w", url, resp.Status, errRateLimited)
		}
		u.trip(fmt.Sprintf("gitlab refused %s with %s", url, resp.Status))
		return "", 0, fmt.Errorf("%s: %s", url, resp.Status)
	default:
		u.record(resp.StatusCode == http.StatusNotFound || resp.StatusCode/100 == 3)
		return "", 0, fmt.Errorf("%s: %s", url, resp.Status)
	}

	// one byte over the cap, so an oversized body is an error rather than a
	// truncated .SRCINFO that happens to parse
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSrcinfoSize+1))
	u.record(err == nil)
	if err != nil {
		return "", 0, fmt.Errorf("%s: %w", url, err)
	}
	if len(body) > MaxSrcinfoSize {
		return "", 0, fmt.Errorf("%s: .SRCINFO exceeds %d bytes", url, MaxSrcinfoSize)
	}

	return string(body), 0, nil
}

// retryAfter is the wait a 429 asks for in its Retry-After seconds, which
// gitlab sends with every throttled response. ok is false without one, or for
// one past maxRateLimitWait.
func retryAfter(h http.Header) (time.Duration, bool) {
	s, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil || s < 0 || s > int(maxRateLimitWait/time.Second) {
		return 0, false
	}

	return time.Duration(s) * time.Second, true
}

// withMaxDuration stops retrying once limit has passed since it was built and
// cuts the last wait to what is left. The context deadline go-retry suggests
// for this would also cut a running attempt short.
func withMaxDuration(limit time.Duration, next retry.Backoff) retry.Backoff {
	start := time.Now()
	return func(attempt uint64) (time.Duration, bool) {
		left := limit - time.Since(start)
		if left <= 0 {
			return 0, true
		}
		wait, stop := next(attempt)
		if stop {
			return 0, true
		}
		if wait <= 0 || wait > left {
			wait = left
		}
		return wait, false
	}
}

// Tree returns a checkout of pkgbase at tag under the cache dir, and only if the
// tag still is the object rev. Callers copy it before building, since builds edit
// the PKGBUILD in place.
func (u *Client) Tree(ctx context.Context, pkgbase, tag, rev string) (string, error) {
	// tree takes an empty revision for "not recorded" and would skip the check. A
	// delay, like a revision that differs from the tag's
	if !reTagRev.MatchString(rev) {
		return "", fmt.Errorf("%w: %s: revision %q of tag %s is not 40 hex digits", ErrSourceUnavailable, pkgbase, rev, tag)
	}

	return u.tree(ctx, pkgbase, tag, rev)
}

// TagTree is Tree for a tag whose revision is not recorded anywhere. It logs the
// commit it checked out.
func (u *Client) TagTree(ctx context.Context, pkgbase, tag string) (string, error) {
	return u.tree(ctx, pkgbase, tag, "")
}

func (u *Client) tree(ctx context.Context, pkgbase, tag, rev string) (string, error) {
	if err := checkPkgRef(pkgbase, tag); err != nil {
		return "", err
	}

	// the revision is part of the key and the directory, so a tag that moved within
	// the cycle neither gets the other revision's checkout nor replaces it
	ref := tag + "@" + rev
	return u.cached(u.trees, upstreamKey(pkgbase, ref), func() (string, error) {
		dir := filepath.Join(u.cacheDir, pkgbase, ref)
		url := fmt.Sprintf("%s/%s.git", u.baseURL, gitlabProject(pkgbase))
		// built here because withMaxDuration's clock starts when it is built. It
		// never interrupts a running attempt, hence the per-attempt deadline.
		backoff := retry.WithMaxRetries(u.maxRetries, withMaxDuration(u.maxDuration,
			retry.WithCappedDuration(u.maxDelay, retry.NewFibonacci(u.baseDelay))))

		err := retry.Do(ctx, backoff, func(ctx context.Context) error {
			if u.open.Load() {
				return ErrUpstreamUnavailable
			}
			// before the attempt deadline starts, so waiting for a slot costs none
			// of it
			select {
			case u.cloneSlots <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			defer func() { <-u.cloneSlots }()
			// the breaker may have opened while this attempt waited
			if u.open.Load() {
				return ErrUpstreamUnavailable
			}
			if err := os.RemoveAll(dir); err != nil {
				return err
			}

			attemptCtx, cancel := context.WithTimeout(ctx, u.attemptTimeout)
			defer cancel()
			err := u.Clone(attemptCtx, url, tag, dir)
			if err != nil && reGitlabRefused.MatchString(err.Error()) {
				u.trip("gitlab refused a clone: " + err.Error())
				return err
			}
			answered := err == nil || reGitlabAnswered.MatchString(err.Error())
			u.record(answered)
			if answered {
				return err
			}

			return retry.RetryableError(err)
		})
		if err != nil {
			return "", fmt.Errorf("%w: cloning %s at %s: %w", ErrSourceUnavailable, pkgbase, tag, err)
		}

		// after the retries and the breaker: gitlab did answer, and cloning again
		// would bring the same tag
		commit, err := checkTag(ctx, dir, tag, rev)
		if err != nil {
			return "", fmt.Errorf("%w: %s: %w", ErrSourceUnavailable, pkgbase, err)
		}
		if rev == "" {
			log.Infof("%s: tag %s is commit %s", pkgbase, tag, commit)
		}
		u.reportTagSignature(ctx, pkgbase, dir, tag)

		return dir, nil
	})
}

// checkTag returns the commit checked out in dir if that is what tag points to
// and, with a rev, if the tag object is rev. For a branch of the same name git
// clone checks out the branch, and a shallow clone then lacks the tag.
func checkTag(ctx context.Context, dir, tag, rev string) (string, error) {
	ref := "refs/tags/" + tag
	res, err := GitCommand(ctx, "", "--git-dir="+filepath.Join(dir, ".git"),
		"rev-parse", ref, ref+"^{commit}", "HEAD").Output()
	if err != nil {
		return "", fmt.Errorf("tag %s is missing from the clone: %w", tag, err)
	}
	ids := strings.Fields(string(res))
	if len(ids) != 3 {
		return "", fmt.Errorf("unexpected git rev-parse output for tag %s: %q", tag, res)
	}
	if rev != "" && ids[0] != rev {
		return "", fmt.Errorf("tag %s is %s, expected %s", tag, ids[0], rev)
	}
	if ids[1] != ids[2] {
		return "", fmt.Errorf("checked out %s, but tag %s is commit %s", ids[2], tag, ids[1])
	}

	return ids[2], nil
}

// gitClone is upstream's clone outside of tests.
func gitClone(ctx context.Context, url, ref, dir string) error {
	res, err := GitCommand(ctx, "", "clone", "--depth", "1", "--branch", ref, url, dir).CombinedOutput()
	log.Debug(string(res))
	if err != nil {
		// a killed git reports only "signal: killed"
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("git clone did not finish: %w", ctxErr)
		}

		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(res)))
	}

	return nil
}

// GitCommand runs git with ALHP's User-Agent and no prompt of any kind, in the C
// locale the reGitlab* markers are written against, and in its own process group.
// git hands HTTP to a git-remote-https child that holds the output pipe, so a
// deadline has to kill the group, and WaitDelay stops CombinedOutput waiting on
// the pipe after that.
func GitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	// GIT_ASKPASS set but empty stops git falling back to core.askPass or
	// SSH_ASKPASS, which would replace the "terminal prompts disabled" failure
	cmd.Env = append(os.Environ(), "GIT_HTTP_USER_AGENT="+upstreamUserAgent, "GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=", "LC_ALL=C")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = proc.KillGroup(cmd)
	cmd.WaitDelay = time.Second

	return cmd
}

// RemoveGitLocks deletes the lock files a killed git left directly in gitDir and
// under its refs. Git never clears them itself, so every later command that needs
// one fails. ALHP must have no other git command running there.
func RemoveGitLocks(gitDir string) {
	locks, _ := filepath.Glob(filepath.Join(gitDir, "*.lock"))
	refLocks, _ := glob.Glob(filepath.Join(gitDir, "refs", "**", "*.lock"))
	for _, lock := range append(locks, refLocks...) {
		if err := os.Remove(lock); err != nil {
			log.Warningf("error removing leftover git lock: %v", err)
			continue
		}
		log.Infof("removed leftover git lock %s", lock)
	}
}
