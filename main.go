package main

import (
	"flag"

	"somegit.dev/ALHP/ALHP.GO/internal/builder"
)

func main() {
	var o builder.Options
	flag.BoolVar(&o.Journal, "journal", false, "Log to systemd journal instead of stdout")
	flag.IntVar(&o.Interval, "interval", 5, "How often svn2git should be checked in minutes (default: 5)")
	flag.StringVar(&o.ConfigFile, "config", "config.yaml", "set config file name/path")
	flag.Parse()

	builder.Run(o)
}
