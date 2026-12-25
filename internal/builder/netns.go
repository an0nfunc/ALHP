package builder

// networkIsolationEnabled reports whether builds run in their own network
// namespace. Absent config means enabled; see Conf.Build.NetworkIsolation for why
// the field is a pointer.
func networkIsolationEnabled() bool {
	return conf.Build.NetworkIsolation == nil || *conf.Build.NetworkIsolation
}
