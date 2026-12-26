package builder

import (
	"fmt"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	log "github.com/sirupsen/logrus"
)

// labelRepository is the repo-march label every metric here is keyed by.
const labelRepository = "repository"

// repoDBUnsigned counts the times a database archive was left damaged or without a
// valid signature, which makes pacman refuse the whole repo.
var repoDBUnsigned = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "repo_db_unsigned_total",
	Help: "Times a repo's .db or .files archive was damaged, or had no valid signature and could not be signed again",
}, []string{labelRepository})

// initPrebuildSeries creates the pre-build counters' series at 0, as
// newCycleTracker does for the phase gauge: a series born with its first
// increment hides that increment from increase().
func initPrebuildSeries(promoted, dropped *prometheus.CounterVec, lvls []*level, repos, marches []string) {
	if len(lvls) == 0 {
		return
	}
	// labeled like promote, by the stable repo a held build is published to
	for _, repo := range repos {
		for _, march := range marches {
			promoted.WithLabelValues(repo + "-" + march)
		}
	}
	for _, l := range lvls {
		for _, reason := range dropReasons {
			dropped.WithLabelValues(l.name, reason)
		}
	}
}

func (b *BuildManager) setupMetrics(port uint32) {
	b.metrics.queueSize = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "build_queue_size",
		Help: "Build queue size",
	}, []string{labelRepository, "status"})

	// counts builds ALHP terminated itself, so hangs show up as a rate instead of
	// needing someone to read the journal
	b.metrics.buildsKilled = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "build_killed_total",
		Help: "Builds killed for making no progress, going silent, or exceeding the build timeout",
	}, []string{labelRepository, "reason"})

	// built packages we could not publish and therefore kept rather than deleted.
	// Deleting them used to be silent; keeping them would be too. Labeled by cause,
	// because a pkgname no row can be attributed to and an unreadable state file
	// need different responses
	b.metrics.waitingUnmovable = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "waiting_unmovable_packages",
		Help: "Built packages left in the waiting dir because they could not be published",
	}, []string{labelRepository, "reason"})

	// pkgbases state.git still carries that no longer resolve upstream, usually
	// because the pkgname was re-homed under a different pkgbase
	b.metrics.staleStateFiles = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "stale_state_files",
		Help: "State files whose pkgbase cannot be resolved in the upstream repositories",
	}, []string{labelRepository})

	// packages we publish at a version above a conflicts/replaces bound upstream
	// wrote against them, which is an upgrade pacman silently declines to resolve
	b.metrics.defeatedBoundPackages = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "defeated_bound_packages",
		Help: "Published packages whose version is above an upstream conflicts/replaces bound written against them",
	}, []string{labelRepository})

	// builds where the bound rewrite could not be applied or proven, so the build
	// went ahead carrying the bug. Counts build attempts, not bound entries, so it
	// stays separate from defeatedBoundEntries below
	b.metrics.boundRewritesRefused = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "bound_rewrites_refused_total",
		Help: "Build attempts where the conflicts/replaces bound rewrite could not be applied or verified",
	}, []string{labelRepository})

	// conflicts/replaces bound entries observed that our build numbers defeat,
	// labeled by where we saw it. "artifact" is a built package that still carries
	// one; "purged" is the merge moment itself, caught as the package leaves the
	// Arch repos, which the gauge above cannot see because the row is deleted
	// in the same pass
	b.metrics.defeatedBoundEntries = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "defeated_bound_entries_total",
		Help: "Conflicts/replaces bound entries defeated by our build numbers, by where they were seen",
	}, []string{labelRepository, "source"})

	// a set left mixed shows here without reading the journal
	b.metrics.releaseSets = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "release_sets",
		Help: "Tracked release sets by whether we serve them entirely old, mixed, or with nothing old",
	}, []string{"march", "state"})

	b.metrics.releaseWithdrawals = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "release_withdrawals_total",
		Help: "Packages withdrawn because a release they belong to is not served completely",
	}, []string{labelRepository})

	b.metrics.releaseStuck = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "release_withdrawals_stuck_total",
		Help: "Packages still listed after withdrawing them",
	}, []string{labelRepository})

	b.metrics.publishFailed = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "publish_failed_total",
		Help: "Package files repo-add did not add to the database; they stay staged for the next publish",
	}, []string{labelRepository})

	b.metrics.prebuildHeld = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "prebuild_held",
		Help: "Builds held back until Arch releases their version",
	}, []string{"level", "march"})

	b.metrics.prebuildPromoted = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "prebuild_promoted_total",
		Help: "Held builds published once Arch released their version",
	}, []string{labelRepository})

	b.metrics.prebuildDropped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "prebuild_dropped_total",
		Help: "Held builds deleted, by reason",
	}, []string{"level", "reason"})

	for _, march := range conf.March {
		for _, repo := range conf.Repos {
			repoDBUnsigned.WithLabelValues(repo + "-" + march)
		}
	}

	initPrebuildSeries(b.metrics.prebuildPromoted, b.metrics.prebuildDropped, levels, conf.Repos, conf.March)

	b.metrics.sonameFileIndex = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "soname_file_index_complete",
		Help: "1 if the soname index of a sync handle includes the sync file lists, 0 if it is provides-only",
	}, []string{"handle"})

	b.metrics.statePullFailed = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "state_repo_pull_failed",
		Help: "1 while the last update of the state repo failed and the cycle uses an older state",
	})

	b.cycle = newCycleTracker(promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "build_cycle_phase",
		Help: "Build cycle phase, 1 for the current phase and 0 for the others",
	}, []string{"phase"}))

	mux := http.NewServeMux()
	mux.Handle("/", promhttp.Handler())
	mux.Handle("/cycle", b.cycle)
	mux.Handle("/log", &b.logs)
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       time.Minute,
	}
	go func() {
		err := srv.ListenAndServe()
		if err != nil {
			log.Errorf("failed to start metrics server: %v", err)
		}
	}()
}
