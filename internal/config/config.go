// Package config holds the settings read from config.yaml.
package config

import (
	"time"

	"github.com/c2h5oh/datasize"
	log "github.com/sirupsen/logrus"
)

// Conf mirrors config.yaml.
type Conf struct {
	Arch         string
	Repos, March []string
	StateRepo    string `yaml:"state_repo"`
	// SigningKeys are full fingerprints. The first signs, all are accepted when
	// checking, so packages signed with an old key stay valid after a key change.
	SigningKeys []string `yaml:"signing_keys"`
	Basedir     struct {
		Repo, Work, Debug string
	}
	DB struct {
		Driver    string
		ConnectTo string `yaml:"connect_to"`
	} `yaml:"db"`
	Build struct {
		Makej       int
		MemoryLimit datasize.ByteSize `yaml:"memory_limit"`
		// SoloMemoryLimit lets a package over MemoryLimit build, with nothing next to
		// it, up to this peak. Below MemoryLimit, or unset, it has no effect.
		SoloMemoryLimit datasize.ByteSize `yaml:"solo_memory_limit"`
		// MinFreeSpace is how much must stay free on the work dir's filesystem for
		// another build to start next to running ones. 0 disables the check.
		MinFreeSpace datasize.ByteSize `yaml:"min_free_space"`
		// ServerNames are host names of this server. The public addresses they resolve to
		// are replaced in build output.
		ServerNames []string `yaml:"server_names"`
		// StallTimeout is how long a build may produce neither output nor CPU work
		// before it is killed. time.ParseDuration string, "0" disables.
		StallTimeout string `yaml:"stall_timeout"`
		// SilenceTimeout is how long a build may produce no output at all, however
		// much CPU it burns, before it is killed. time.ParseDuration string, "0"
		// disables.
		SilenceTimeout string `yaml:"silence_timeout"`
		// Timeout is an absolute wall-clock cap per build, a backstop for hangs that
		// keep burning CPU. time.ParseDuration string, "0" (the default) disables.
		Timeout string `yaml:"timeout"`
		// NetworkIsolation runs each build in its own network namespace via the
		// alhp-netns helper. A pointer because nil must mean enabled: config is
		// unmarshaled into a nil *Conf at startup, where an absent key would leave a
		// plain bool false, but into the existing non-nil one on SIGUSR1 reload,
		// where yaml merges rather than zeroes. The two sites would disagree.
		NetworkIsolation *bool `yaml:"network_isolation"`
	}
	Logging struct {
		Level string
	}
	Blacklist struct {
		Packages, Repo []string
		LTO            []string `yaml:"lto"`
	}
	Housekeeping struct {
		Interval                 string
		SignatureRecheckInterval string `yaml:"signature_recheck_interval"`
		StuckBuiltTimeout        string `yaml:"stuck_built_timeout"`
	}
	ReleaseSets struct {
		Mode     string
		Interval string
		BurstGap string `yaml:"burst_gap"`
		Lookback string
	} `yaml:"release_sets"`
	Prebuild struct {
		Levels       []string
		Slice        string
		MaxBuildTime string `yaml:"max_build_time"`
		Keep         string
	} `yaml:"prebuild"`
	MaxCloneRetries uint64 `yaml:"max_clone_retries"`
	Metrics         struct {
		Port uint32
	}
}

// Duration parses raw, the value of the setting called name. An empty,
// invalid or negative one gives def.
func Duration(raw string, def time.Duration, name string) time.Duration {
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		log.Warningf("invalid %s %q, falling back to %s: %v", name, raw, def, err)
		return def
	}
	if d < 0 {
		log.Warningf("negative %s %q, falling back to %s", name, raw, def)
		return def
	}
	return d
}
