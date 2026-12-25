package config

import (
	"testing"
	"time"
)

func TestConfDuration(t *testing.T) {
	t.Parallel()

	const def = 2 * time.Hour

	tests := []struct {
		raw  string
		want time.Duration
	}{
		{raw: "", want: def},
		{raw: "45m", want: 45 * time.Minute},
		{raw: "0", want: 0},
		{raw: "not a duration", want: def},
		{raw: "-5m", want: def},
	}

	for _, tt := range tests {
		if got := Duration(tt.raw, def, "test"); got != tt.want {
			t.Errorf("Duration(%q) = %s, want %s", tt.raw, got, tt.want)
		}
	}
}
