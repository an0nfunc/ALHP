// Package proc measures and kills whole process trees.
package proc

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/c2h5oh/datasize"
	"github.com/prometheus/procfs"
	log "github.com/sirupsen/logrus"
)

func getDescendantPIDs(rootPID int) ([]int, error) {
	// children is keyed by parent so the walk below is O(processes) instead of
	// re-scanning every process once per descendant found
	children := map[int][]int{}
	var descendants []int

	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}

	for _, entry := range procEntries {
		if !entry.IsDir() || entry.Name()[0] < '0' || entry.Name()[0] > '9' {
			continue
		}
		pidStr := entry.Name()
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}

		statusPath := filepath.Join("/proc", pidStr, "status")
		data, err := os.ReadFile(statusPath)
		if err != nil {
			continue
		}

		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.HasPrefix(line, "PPid:") {
				fields := strings.Fields(line)
				if len(fields) == 2 {
					ppid, _ := strconv.Atoi(fields[1])
					children[ppid] = append(children[ppid], pid)
				}
			}
		}
	}

	// copied rather than aliased: the walk appends to queue, which would otherwise
	// write into the map's own backing array
	queue := append([]int(nil), children[rootPID]...)
	for len(queue) > 0 {
		pid := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		descendants = append(descendants, pid)
		queue = append(queue, children[pid]...)
	}

	return descendants, nil
}

type MemStats struct {
	RSS  int64
	Swap int64
}

func getMemoryStats(pid int) (MemStats, error) {
	statusPath := fmt.Sprintf("/proc/%d/status", pid)
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return MemStats{}, err
	}

	stats := MemStats{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseInt(fields[1], 10, 64)
				stats.RSS = kb
			}
		}
		if strings.HasPrefix(line, "VmSwap:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseInt(fields[1], 10, 64)
				stats.Swap = kb
			}
		}
	}

	return stats, nil
}

// clockTick is the kernel's USER_HZ, the unit of the CPU times in /proc/<pid>/stat.
// Linux hardcodes this to 100 on every supported architecture. procfs knows the same
// value but only exposes it for a process' own time, not for its reaped children.
const clockTick = 100

// getCPUTime returns the CPU time consumed by pid, including the time of the children
// it has already reaped. Counting reaped children is what keeps the sum over a process
// tree non-decreasing as build steps come and go: when a process is reaped its time
// moves into its parent's cutime/cstime rather than disappearing.
func getCPUTime(pid int) (time.Duration, error) {
	proc, err := procfs.NewProc(pid)
	if err != nil {
		return 0, err
	}

	stat, err := proc.Stat()
	if err != nil {
		return 0, err
	}

	ticks := int64(stat.UTime) + int64(stat.STime) + int64(stat.CUTime) + int64(stat.CSTime) //nolint:gosec
	return time.Duration(ticks) * time.Second / clockTick, nil
}

// cgroupRoot is where the unified cgroup hierarchy is mounted.
const cgroupRoot = "/sys/fs/cgroup"

// getCgroup returns the unified cgroup pid is in, or "" on a host without one.
func getCgroup(pid int) (string, error) {
	proc, err := procfs.NewProc(pid)
	if err != nil {
		return "", err
	}

	cgroups, err := proc.Cgroups()
	if err != nil {
		return "", err
	}

	for _, cgroup := range cgroups {
		if cgroup.HierarchyID == 0 {
			return cgroup.Path, nil
		}
	}

	return "", nil
}

// getCgroupMemory returns the memory charged to a cgroup (anonymous, tmpfs and swap,
// in kB). Page cache is left out, since the kernel drops it under pressure.
func getCgroupMemory(root, cgroup string) (int64, error) {
	dir := filepath.Join(root, cgroup)
	stat, err := os.ReadFile(filepath.Join(dir, "memory.stat"))
	if err != nil {
		return 0, err
	}

	swap, err := os.ReadFile(filepath.Join(dir, "memory.swap.current"))
	if err != nil {
		return 0, err
	}

	total, err := strconv.ParseInt(strings.TrimSpace(string(swap)), 10, 64)
	if err != nil {
		return 0, err
	}

	for line := range strings.SplitSeq(string(stat), "\n") {
		key, value, _ := strings.Cut(line, " ")
		if key != "anon" && key != "shmem" {
			continue
		}

		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return 0, err
		}
		total += n
	}

	return total / int64(datasize.KB), nil
}

// treeMemory returns the memory of a process tree, given the summed RSS+swap of its
// processes per cgroup and the cgroup ALHP itself runs in.
//
// The sum counts a shared page once per process, so it can exceed what the host has.
// The cgroup systemd-nspawn creates for a build counts it once and replaces the sum.
// ALHP's cgroup and the root hold more than the build, so processes in those (sudo,
// makechrootpkg) keep the sum, as does a cgroup whose memory can't be read.
func treeMemory(resident map[string]int64, own string, charged func(cgroup string) (int64, error)) int64 {
	var memory int64
	for cgroup, sum := range resident {
		if cgroup != own && cgroup != "" && cgroup != "/" {
			if m, err := charged(cgroup); err == nil {
				sum = m
			}
		}
		memory += sum
	}

	return memory
}

// devtoolsSlice is where arch-nspawn starts its containers, each in a scope in the
// slice of the calling user.
const devtoolsSlice = "/devtools.slice/"

// buildSlice returns the slice the containers of a process tree run in, given the
// cgroups of its processes, or "" while there is no container.
func buildSlice(resident map[string]int64) string {
	for cgroup := range resident {
		rest, ok := strings.CutPrefix(cgroup, devtoolsSlice)
		if !ok {
			continue
		}
		if user, _, ok := strings.Cut(rest, "/"); ok {
			return devtoolsSlice + user
		}
	}

	return ""
}

// OOMKills returns how many processes in slice the kernel has killed for lack of
// memory, including those in scopes that are gone.
func OOMKills(slice string) (int64, error) {
	return oomKills(cgroupRoot, slice)
}

func oomKills(root, cgroup string) (int64, error) {
	events, err := os.ReadFile(filepath.Join(root, cgroup, "memory.events"))
	if err != nil {
		return 0, err
	}

	for line := range strings.SplitSeq(string(events), "\n") {
		if key, value, _ := strings.Cut(line, " "); key == "oom_kill" {
			return strconv.ParseInt(value, 10, 64)
		}
	}

	return 0, fmt.Errorf("no oom_kill in memory.events of %s", cgroup)
}

// Sample is one measurement of a process tree.
type Sample struct {
	// Memory includes swap, in kB
	Memory int64
	CPU    time.Duration
	// Slice is what OOMKills takes, "" while the tree has no container
	Slice string
}

// SampleTree measures rootPID and all its descendants. A process that vanished
// mid-sample contributes nothing.
func SampleTree(rootPID int) Sample {
	descendants, err := getDescendantPIDs(rootPID)
	if err != nil {
		log.Errorf("failed to get descendants: %v", err)
	}

	var sample Sample
	resident := make(map[string]int64)
	for _, pid := range append(descendants, rootPID) {
		// cgroup before memory: a process that exits between the two reads adds nothing
		if cgroup, err := getCgroup(pid); err == nil {
			if stats, err := getMemoryStats(pid); err == nil {
				resident[cgroup] += stats.RSS + stats.Swap
			}
		}

		if t, err := getCPUTime(pid); err == nil {
			sample.CPU += t
		}
	}

	own, err := getCgroup(os.Getpid())
	if err != nil {
		log.Errorf("failed to get own cgroup: %v", err)
	}

	sample.Slice = buildSlice(resident)
	sample.Memory = treeMemory(resident, own, func(cgroup string) (int64, error) {
		return getCgroupMemory(cgroupRoot, cgroup)
	})
	return sample
}

// KillGroup builds a cmd.Cancel function that SIGKILLs the entire process
// group of cmd. It requires SysProcAttr.Setpgid, which makes the group id equal to
// the child's pid; signaling the pid alone would leave nested containers running.
// Unlike the default Cancel, which goes through os.Process and so is protected
// against pid reuse, this signals a raw pid. Cmd.Wait reaps the child before it
// resolves the cancel handshake, so a cancel landing in that window signals a
// released pid; that needs a full pid wraparound inside a microsecond to bite.
//
// Only works when ALHP itself runs as root. makechrootpkg elevates via sudo, so
// the whole build tree is root-owned; signaling it from an unprivileged ALHP
// returns EPERM and kills nothing. That is why network-isolated builds route
// cancellation through the alhp-netns helper instead, which does the killing as
// root. This path remains for build.network_isolation: false.
func KillGroup(cmd *exec.Cmd) func() error {
	return func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
