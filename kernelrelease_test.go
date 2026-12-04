package main

import "testing"

// pkgrels shared by the kernel release tests, named like the build-number ones.
const (
	pkgrel1Sub1 = "1.1"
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
