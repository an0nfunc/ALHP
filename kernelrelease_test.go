package main

import (
	"slices"
	"testing"
)

// pkgrels shared by the kernel release tests, named like the build-number ones.
const (
	pkgrel1Sub1 = "1.1"
	pkgrel1Sub2 = "1.2"
	pkgrel2Sub1 = "2.1"
)

func TestPinKernelRelease(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		in      string
		pkgrel  string
		want    string
		pinned  bool
		wantErr bool
	}{
		{
			name:   "arch kernel line",
			in:     "  echo \"-$pkgrel\" > localversion.10-pkgrel\n",
			pkgrel: "2",
			want:   "  echo \"-2\" > localversion.10-pkgrel\n",
			pinned: true,
		},
		{
			name:   "braced reference",
			in:     "echo \"-${pkgrel}\" > localversion.10-pkgrel\n",
			pkgrel: "2",
			want:   "echo \"-2\" > localversion.10-pkgrel\n",
			pinned: true,
		},
		{
			name:   "upstream pkgrel with a build number",
			in:     "echo \"-$pkgrel\" > localversion.10-pkgrel\n",
			pkgrel: pkgrel1Sub1,
			want:   "echo \"-1.1\" > localversion.10-pkgrel\n",
			pinned: true,
		},
		{
			name:   "every occurrence on every localversion line",
			in:     "echo \"$pkgrel-$pkgrel\" > localversion\necho \"-$pkgrel\" >> localversion.20\n",
			pkgrel: "3",
			want:   "echo \"3-3\" > localversion\necho \"-3\" >> localversion.20\n",
			pinned: true,
		},
		{
			name:   "pkgrel and localversion on separate lines",
			in:     "pkgrel=2.1\necho \"$pkgname-$pkgver-$pkgrel\"\nrm -f localversion*\n",
			pkgrel: "2",
			want:   "pkgrel=2.1\necho \"$pkgname-$pkgver-$pkgrel\"\nrm -f localversion*\n",
		},
		{
			name:   "longer variable name",
			in:     "echo \"-$pkgrel_suffix\" > localversion.10-pkgrel\n",
			pkgrel: "2",
			want:   "echo \"-$pkgrel_suffix\" > localversion.10-pkgrel\n",
		},
		{
			name:   "build host marked when pinned",
			in:     "export KBUILD_BUILD_HOST=archlinux\necho \"-$pkgrel\" > localversion.10-pkgrel\n",
			pkgrel: "2",
			want:   "export KBUILD_BUILD_HOST=alhp\necho \"-2\" > localversion.10-pkgrel\n",
			pinned: true,
		},
		{
			name:   "build host kept when not pinned",
			in:     "export KBUILD_BUILD_HOST=archlinux\nbuild() { make; }\n",
			pkgrel: "2",
			want:   "export KBUILD_BUILD_HOST=archlinux\nbuild() { make; }\n",
		},
		{
			name:    "malformed upstream pkgrel",
			in:      "echo \"-$pkgrel\" > localversion.10-pkgrel\n",
			pkgrel:  "1a",
			wantErr: true,
		},
		{
			name:   "malformed upstream pkgrel without a localversion line",
			in:     "build() { make; }\n",
			pkgrel: "1a",
			want:   "build() { make; }\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, pinned, err := pinKernelRelease(tc.in, tc.pkgrel)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("pinKernelRelease(%q, %q): expected an error, got %q", tc.in, tc.pkgrel, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("pinKernelRelease(%q, %q): %v", tc.in, tc.pkgrel, err)
			}
			if got != tc.want || pinned != tc.pinned {
				t.Errorf("pinKernelRelease(%q, %q) = %q, %v; want %q, %v", tc.in, tc.pkgrel, got, pinned, tc.want, tc.pinned)
			}
		})
	}
}

func TestUnpinnedKernelReleases(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		releases    []string
		buildPkgrel string
		want        []string
	}{
		{"carries build number", []string{"7.3.6-arch1-2.1"}, pkgrel2Sub1, []string{"7.3.6-arch1-2.1"}},
		{"upstream release", []string{"7.3.6-arch1-2"}, pkgrel2Sub1, nil},
		{"build number before a suffix", []string{"6.18.66-1.1-lts"}, pkgrel1Sub1, []string{"6.18.66-1.1-lts"}},
		{"upstream release with a suffix", []string{"6.18.66-1-lts"}, pkgrel1Sub1, nil},
		{"upstream pkgrel with its own build number", []string{"7.3.6-arch1-1.1"}, pkgrel1Sub2, nil},
		{"build number only inside the version", []string{"6.1.1-1-lts"}, pkgrel1Sub1, nil},
		{"only the unpinned of several", []string{"7.3.6-zen1-2.1-zen", "7.3.6-zen1-2-zen"}, pkgrel2Sub1, []string{"7.3.6-zen1-2.1-zen"}},
		{"several unpinned come back sorted", []string{"7.3.6-rt5-2.1-rt", "7.3.6-hardened1-2.1-hardened", "6.18.66-2.1-lts"}, pkgrel2Sub1,
			[]string{"6.18.66-2.1-lts", "7.3.6-hardened1-2.1-hardened", "7.3.6-rt5-2.1-rt"}},
		{"no kernel image", nil, pkgrel2Sub1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			releases := make(map[string]struct{}, len(tc.releases))
			for _, r := range tc.releases {
				releases[r] = struct{}{}
			}

			if got := unpinnedKernelReleases(releases, tc.buildPkgrel); !slices.Equal(got, tc.want) {
				t.Errorf("unpinnedKernelReleases(%v, %q) = %v, want %v", tc.releases, tc.buildPkgrel, got, tc.want)
			}
		})
	}
}
