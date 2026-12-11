package collector

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/platform"
)

// sleepingProject writes two pinned script collectors, alpha and beta, that
// each append start, sleep a second, and append end to the returned log.
func sleepingProject(t *testing.T) (dir string, cfg *config.JobConfig, logPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("script collectors need a POSIX shell")
	}
	dir = runnerTestDirInCwd(t) // LockFile.Save refuses paths outside the working directory
	logPath = filepath.Join(dir, "timeline.log")
	cfg = &config.JobConfig{Stream: "acme/prod", Collectors: map[string]config.CollectorConfig{}}
	lf := lockfile.New()
	platformKey := platform.Key(runtime.GOOS, runtime.GOARCH)
	for _, name := range []string{"alpha", "beta"} {
		script := filepath.Join(dir, name)
		body := fmt.Sprintf(`#!/bin/sh
echo start >> '%[1]s'
/bin/sleep 1
echo end >> '%[1]s'
echo '{"type":"epack_result","protocol_version":1,"artifacts":[{"data":{"ok":true}}]}'
`, logPath)
		if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		digest, err := sync.ComputeDigest(script)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Collectors[name] = config.CollectorConfig{Binary: script}
		lf.Collectors[name] = lockfile.LockedCollector{
			Kind:      "external",
			Platforms: map[string]componenttypes.LockedPlatform{platformKey: {Digest: digest}},
		}
	}
	if err := lf.Save(filepath.Join(dir, lockfile.FileName)); err != nil {
		t.Fatal(err)
	}
	return dir, cfg, logPath
}

// collect --parallel 1 and collector run --parallel 1 used to run every
// collector at once: both workflows copied Frozen, Only and Timeout into
// the runner's options and dropped Parallel.
func TestCollectAndRunAndBuild_ParallelOneRunsOneCollectorAtATime(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(dir string, cfg *config.JobConfig, secure SecureRunOptions) error
	}{
		{name: "collect", run: func(dir string, cfg *config.JobConfig, secure SecureRunOptions) error {
			_, err := Collect(context.Background(), cfg, CollectOpts{Secure: secure, WorkDir: dir, OutputPath: filepath.Join(dir, "collect.epack")})
			return err
		}},
		{name: "collector run", run: func(dir string, cfg *config.JobConfig, secure SecureRunOptions) error {
			_, err := RunAndBuild(context.Background(), cfg, RunAndBuildOpts{Secure: secure, WorkDir: dir, OutputPath: filepath.Join(dir, "run.epack")})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, cfg, logPath := sleepingProject(t)
			if err := tc.run(dir, cfg, SecureRunOptions{Parallel: 1}); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if want := "start\nend\nstart\nend\n"; string(got) != want {
				t.Errorf("timeline = %q, want %q: the collectors overlapped", got, want)
			}
		})
	}
}
