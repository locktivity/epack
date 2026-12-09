// Package version provides shared version information for epack.
// Variables are set at build time via ldflags. A build without them, such
// as go install github.com/locktivity/epack/cmd/epack@v0.14.0, reads the
// version and commit Go records in the binary instead.
package version

import (
	"runtime/debug"
	"strings"
)

// Build-time variables - set via ldflags:
//
//	-ldflags "-X github.com/locktivity/epack/internal/version.Version=1.0.0 \
//	          -X github.com/locktivity/epack/internal/version.Commit=abc123 \
//	          -X github.com/locktivity/epack/internal/version.BuildDate=2026-01-01"
var (
	// Version is the semantic version of epack.
	Version = "dev"

	// Commit is the git commit SHA.
	Commit = "unknown"

	// BuildDate is the date the binary was built.
	BuildDate = "unknown"
)

func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		Version, Commit = fromBuildInfo(info, Version, Commit)
	}
}

// fromBuildInfo fills in what the linker left unset: the module version Go
// records for go install module@version (without its "v", as release builds
// set it), and the commit Go records for a build from a git checkout. A
// version or commit set at link time is kept.
func fromBuildInfo(info *debug.BuildInfo, version, commit string) (string, string) {
	if version != "dev" {
		return version, commit
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		version = strings.TrimPrefix(v, "v")
	}
	if commit == "unknown" {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				commit = s.Value
			}
		}
	}
	return version, commit
}
