// Package diskspace measures free disk space and how much a running build uses.
package diskspace

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"syscall"

	"github.com/c2h5oh/datasize"
)

// blockSize is the unit of Stat_t.Blocks, whatever the filesystem's own is.
const blockSize = 512

// Free returns the space left to unprivileged processes on path's filesystem.
func Free(path string) (datasize.ByteSize, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, fmt.Errorf("error reading free space of %s: %w", path, err)
	}
	return datasize.ByteSize(stat.Bavail) * datasize.ByteSize(stat.Bsize), nil //nolint:gosec
}

// Usage returns the space allocated below dirs. Files that are gone or unreadable
// are left out, since a build changes its tree while it is walked.
func Usage(dirs ...string) datasize.ByteSize {
	type inode struct{ dev, ino uint64 }
	var (
		sum  datasize.ByteSize
		seen = make(map[inode]struct{})
	)
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(_ string, entry fs.DirEntry, err error) error {
			if err != nil {
				return nil //nolint:nilerr
			}
			info, err := entry.Info()
			if err != nil {
				return nil //nolint:nilerr
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return nil
			}
			if stat.Nlink > 1 && !entry.IsDir() {
				key := inode{stat.Dev, stat.Ino}
				if _, counted := seen[key]; counted {
					return nil
				}
				seen[key] = struct{}{}
			}
			sum += datasize.ByteSize(stat.Blocks) * blockSize //nolint:gosec
			return nil
		})
	}
	return sum
}
