package builder

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestInitPrebuildSeries(t *testing.T) {
	t.Parallel()

	repos := []string{testkit.RepoCore, "extra"}
	tests := []struct {
		name                      string
		levels                    []*level
		wantPromoted, wantDropped int
	}{
		{"two levels", []*level{{name: levelTesting}, {name: levelStaging}}, 2, 10},
		{"no levels", nil, 0, 0},
	}
	for _, tt := range tests {
		promoted := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "prebuild_promoted_total", Help: "promoted"},
			[]string{labelRepository})
		dropped := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "prebuild_dropped_total", Help: "dropped"},
			[]string{"level", "reason"})
		initPrebuildSeries(promoted, dropped, tt.levels, repos, []string{testkit.MarchV3})

		if n := testutil.CollectAndCount(promoted); n != tt.wantPromoted {
			t.Errorf("%s: promoted has %d series, want %d", tt.name, n, tt.wantPromoted)
		}
		if n := testutil.CollectAndCount(dropped); n != tt.wantDropped {
			t.Errorf("%s: dropped has %d series, want %d", tt.name, n, tt.wantDropped)
		}
		if len(tt.levels) == 0 {
			continue
		}
		for _, repo := range repos {
			if v := testutil.ToFloat64(promoted.WithLabelValues(repo + "-" + testkit.MarchV3)); v != 0 {
				t.Errorf("%s: promoted %s = %v, want 0", tt.name, repo, v)
			}
		}
		for _, l := range tt.levels {
			for _, reason := range dropReasons {
				if v := testutil.ToFloat64(dropped.WithLabelValues(l.name, reason)); v != 0 {
					t.Errorf("%s: dropped %s/%s = %v, want 0", tt.name, l.name, reason, v)
				}
			}
		}
	}
}
