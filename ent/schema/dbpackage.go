package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// DBPackage holds the schema definition for the DbPackage entity.
type DBPackage struct {
	ent.Schema
}

// Fields of the DBPackage.
func (DBPackage) Fields() []ent.Field {
	return []ent.Field{
		field.String("pkgbase").NotEmpty().Immutable(),
		field.Strings("packages").Optional(),
		field.Enum("status").Values("skipped", "failed", "built", "queued", "delayed", "building",
			"latest", "signing", "unknown").Default("unknown").Optional(),
		field.String("skip_reason").Optional(),
		field.Enum("repository").Values("extra", "core", "multilib"),
		field.String("march").NotEmpty().Immutable(),
		field.String("version").Optional(),
		field.String("repo_version").Optional(),
		field.Time("build_time_start").Optional(),
		field.Time("updated").Optional(),
		field.Enum("lto").Values("enabled", "unknown", "disabled", "auto_disabled").Default("unknown").Optional(),
		// The version of the last build that published. A purge clears
		// repo_version and leaves this alone, making it the only record
		// seedBuildNo can recover a purged row from, so dropping it or ceasing
		// to write it reopens the filename reuse seeding exists to prevent.
		field.String("last_version_build").Optional(),
		// Highest version this row ever built, with the trailing pkgrel
		// component increasePkgRel owns stripped off, since upstream pkgrel 1
		// and 1.1 both publish into 1.N and share a filename namespace.
		field.String("max_version_base").Optional(),
		// Build number of the last build attempt. Only ever increments within
		// one max_version_base; together they keep published filenames unique,
		// see nextBuildNo.
		field.Int("build_no").Default(0).Optional(),
		field.Time("last_verified").Optional(),
		field.Enum("debug_symbols").Values("available", "unknown", "not_available").Default("unknown").Optional(),
		field.Int64("max_rss").Optional().Nillable(),
		// Peak disk use of the last successful build in kB, raised when a later one runs
		// out of space. Unlike max_rss it is kept when a build fails, so that the next
		// one can be planned for.
		field.Int64("max_disk").Optional().Nillable(),
		field.Int64("u_time").Optional().Nillable(),
		field.Int64("s_time").Optional().Nillable(),
		field.Int64("io_in").Optional().Nillable(),
		field.Int64("io_out").Optional().Nillable(),
		field.String("tag_rev").Optional().Nillable(),
		field.Strings("sonames").Optional(),
		// Whether sonames was recorded against an index that included the sync
		// file lists. Rows without it are re-baselined, and their entries are
		// only judged against provides while the file lists are unavailable.
		field.Bool("sonames_files").Default(false),
		// Wall time of the last successful build in seconds, which decides
		// whether a version is worth building ahead of its release.
		field.Int64("build_duration").Optional().Nillable(),
	}
}

// Indexes of the DBPackage. Not unique: a duplicate already in the table would
// fail the startup migration. Leads with pkgbase for the per-package lookups
// and matches the order alhp-web pages /packages in.
func (DBPackage) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("pkgbase", "repository", "march"),
	}
}

// Edges of the DBPackage.
func (DBPackage) Edges() []ent.Edge {
	return nil
}
