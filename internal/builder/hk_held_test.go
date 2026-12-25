package builder

import (
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestWaitingMatches(t *testing.T) {
	t.Parallel()

	const artifact = "/w/to_be_moved/extra-x86-64-v3/rabbitmqadmin-1:2.32.0-1-x86_64.pkg.tar.zst"

	tests := []struct {
		name     string
		files    []string
		packages []string
		want     bool
	}{
		{
			name:     "artifact for one of the split packages",
			files:    []string{artifact},
			packages: []string{testkit.RabbitmqAdm},
			want:     true,
		},
		{
			name:     "only unrelated artifacts",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/gitea-1.27.1-1-x86_64.pkg.tar.zst"},
			packages: []string{testkit.RabbitmqAdm},
			want:     false,
		},
		{
			name:     "nothing waiting",
			files:    nil,
			packages: []string{testkit.RabbitmqAdm},
			want:     false,
		},
		{
			// a row that never completed a build has no package list, so nothing
			// can be attributed to it
			name:     "row has no packages",
			files:    []string{artifact},
			packages: nil,
			want:     false,
		},
		{
			name: "matches a later split package",
			files: []string{
				"/w/to_be_moved/extra-x86-64-v3/gitea-1.27.1-1-x86_64.pkg.tar.zst",
				artifact,
			},
			packages: []string{testkit.RabbitmqBase, testkit.RabbitmqAdm},
			want:     true,
		},
		{
			name:     "another pkgname sharing the prefix",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/linux-lts-6.12.1-1.1-x86_64.pkg.tar.zst"},
			packages: []string{testkit.Linux},
			want:     false,
		},
		{
			name:     "a debug package of the pkgname",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/linux-debug-6.12.1-1.1-x86_64.pkg.tar.zst"},
			packages: []string{testkit.Linux},
			want:     false,
		},
		{
			name:     "only the second package of a split row",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/pyqt6-sip-1.0-1.1-x86_64.pkg.tar.zst"},
			packages: []string{"pyqt6", "pyqt6-sip"},
			want:     true,
		},
		{
			name: "a stray file next to a real one",
			files: []string{
				"/w/to_be_moved/extra-x86-64-v3/notes.pkg.tar.zst",
				artifact,
			},
			packages: []string{testkit.RabbitmqAdm},
			want:     true,
		},
		{
			name:     "an any package",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/rabbitmqadmin-1:2.32.0-1-any.pkg.tar.zst"},
			packages: []string{testkit.RabbitmqAdm},
			want:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := waitingMatches(tt.files, tt.packages); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
