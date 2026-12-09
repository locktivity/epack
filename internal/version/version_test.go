package version

import (
	"runtime/debug"
	"testing"
)

// A go install ...@v0.14.0 build used to print "epack version dev".
func TestFromBuildInfo(t *testing.T) {
	installed := &debug.BuildInfo{Main: debug.Module{Path: "github.com/locktivity/epack", Version: "v0.14.0"}}
	checkout := &debug.BuildInfo{
		Main:     debug.Module{Path: "github.com/locktivity/epack", Version: "(devel)"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "b614683abc"}},
	}
	tests := []struct {
		name              string
		info              *debug.BuildInfo
		version, commit   string
		wantVer, wantComm string
	}{
		{"go install at a tag", installed, "dev", "unknown", "0.14.0", "unknown"},
		{"build from a checkout", checkout, "dev", "unknown", "dev", "b614683abc"},
		{"release build keeps its link-time values", installed, "0.14.0", "f00d", "0.14.0", "f00d"},
		{"no module version", &debug.BuildInfo{}, "dev", "unknown", "dev", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, c := fromBuildInfo(tt.info, tt.version, tt.commit)
			if v != tt.wantVer || c != tt.wantComm {
				t.Errorf("fromBuildInfo() = %q, %q; want %q, %q", v, c, tt.wantVer, tt.wantComm)
			}
		})
	}
}
