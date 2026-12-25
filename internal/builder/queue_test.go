package builder

import (
	"testing"
	"time"

	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
)

func TestPrebuildSkip(t *testing.T) {
	t.Parallel()

	const limit = time.Hour
	over, equal, under := int64(3601), int64(3600), int64(60)
	tests := []struct {
		name string
		c    prebuildCandidate
		want bool
	}{
		{"nothing against it", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &under, limit: limit}, false},
		{"held elsewhere", prebuildCandidate{heldElsewhere: true, limit: limit}, true},
		{"stable skipped", prebuildCandidate{stableStatus: dbpackage.StatusSkipped, limit: limit}, true},
		{"over the limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &over, limit: limit}, true},
		{"at the limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &equal, limit: limit}, false},
		{"unknown duration", prebuildCandidate{stableStatus: dbpackage.StatusLatest, limit: limit}, false},
		{"no limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &over}, false},
		{"missing stable row", prebuildCandidate{limit: limit}, false},
	}
	for _, tt := range tests {
		reason, skip := tt.c.skip()
		if skip != tt.want {
			t.Errorf("%s: skip = %t (%q)", tt.name, skip, reason)
		}
		if skip && reason == "" {
			t.Errorf("%s: skipped without a reason", tt.name)
		}
	}
}
