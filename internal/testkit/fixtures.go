package testkit

const (
	Pkgbase = "foo"
	MarchV2 = "x86-64-v2"
	MarchV3 = "x86-64-v3"
)

const Glibc = "glibc"

const (
	Libpng     = "libpng"
	LibpngFile = "extra-x86_64/" + Libpng
	Giflib     = "giflib"
	LibpngV1   = "1.6.50-1"
	LibpngV2   = "1.6.50-2"
	LibpngV3   = "1.6.51-1"
)

// a soname consumer and the provider released with it
const (
	Consumer = "bar"
	Provider = "libfoo"
)

const OtherFile = "other-1.0-1.1-x86_64.pkg.tar.zst"

const (
	RabbitmqBase = "rabbitmq"
	RabbitmqAdm  = "rabbitmqadmin"
	Linux        = "linux"
)

// Tag is the tag the tests clone and fetch.
const Tag = "1-1"

const (
	MarchV4   = "x86-64-v4"
	RepoCore  = "core"
	RepoExtra = "extra"

	Python      = "python"
	PythonFoo   = "python-foo"
	AuthorAlice = "alice@archlinux.org"
	AuthorBob   = "bob@archlinux.org"

	// VersionTarget is the version a release set asks for.
	VersionTarget = "1.0-2"
	// VersionOld and VersionNew are ALHP versions just below it and at it.
	VersionOld = "1.0-1.1"
	VersionNew = "1.0-2.1"
)
