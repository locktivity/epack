package collector

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/platform"
)

// collect and collector run with no stream in epack.yaml used to run every
// collector, with all its API calls, and only then fail to build the pack.
func TestCollectAndRunAndBuild_NoStreamFailsBeforeAnyCollectorRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script collectors need a POSIX shell")
	}
	for _, tc := range []struct {
		name string
		run  func(dir string, cfg *config.JobConfig) error
	}{
		{name: "collect", run: func(dir string, cfg *config.JobConfig) error {
			_, err := Collect(context.Background(), cfg, CollectOpts{WorkDir: dir, OutputPath: filepath.Join(dir, "collect.epack")})
			return err
		}},
		{name: "collector run", run: func(dir string, cfg *config.JobConfig) error {
			_, err := RunAndBuild(context.Background(), cfg, RunAndBuildOpts{WorkDir: dir, OutputPath: filepath.Join(dir, "run.epack")})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := runnerTestDirInCwd(t)
			ran := filepath.Join(dir, "ran")
			script := filepath.Join(dir, "tls")
			body := "#!/bin/sh\necho ran > '" + ran + "'\necho '{\"ok\":true}'\n"
			if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
			digest, err := sync.ComputeDigest(script)
			if err != nil {
				t.Fatal(err)
			}
			lf := lockfile.New()
			lf.Collectors["tls"] = lockfile.LockedCollector{
				Kind:      "external",
				Platforms: map[string]componenttypes.LockedPlatform{platform.Key(runtime.GOOS, runtime.GOARCH): {Digest: digest}},
			}
			if err := lf.Save(filepath.Join(dir, lockfile.FileName)); err != nil {
				t.Fatal(err)
			}
			cfg := &config.JobConfig{Collectors: map[string]config.CollectorConfig{"tls": {Binary: script}}}

			err = tc.run(dir, cfg)
			if err == nil {
				t.Fatal("want an error for a config with no stream")
			}
			if !strings.Contains(err.Error(), "stream is required") || !strings.Contains(err.Error(), "Add stream: <org>/<name>/<env> to epack.yaml") {
				t.Errorf("error = %q, want it to say the stream is required and how to add one", err)
			}
			if _, statErr := os.Stat(ran); statErr == nil {
				t.Error("the collector ran before the missing stream was reported")
			}
		})
	}
}
