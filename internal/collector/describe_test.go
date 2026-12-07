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

func TestDescribeRunsTheVerifiedBinaryWithDescribe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows")
	}
	dir := runnerTestDirInCwd(t)
	script := filepath.Join(dir, "collector")
	body := `#!/bin/sh
if [ "$1" = "--describe" ] && [ -z "$OKTA_TOKEN" ]; then
  echo '{"schema": "evidencepack/collector-manifest@v1", "collector": {"name": "test"}}'
  exit 0
fi
exit 9
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	digest, err := sync.ComputeDigest(script)
	if err != nil {
		t.Fatal(err)
	}
	lf := lockfile.New()
	lf.Collectors["test"] = lockfile.LockedCollector{
		Kind:      "external",
		Platforms: map[string]componenttypes.LockedPlatform{platform.Key(runtime.GOOS, runtime.GOARCH): {Digest: digest}},
	}
	lockPath := filepath.Join(dir, lockfile.FileName)
	if err := lf.Save(lockPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OKTA_TOKEN", "secret")
	cfg := &config.JobConfig{Collectors: map[string]config.CollectorConfig{
		"test": {Binary: script, Secrets: nil},
	}}
	r := &Runner{BaseDir: filepath.Join(dir, ".epack"), LockfilePath: lockPath}
	out, err := r.Describe(context.Background(), cfg, "test", RunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"evidencepack/collector-manifest@v1"`) {
		t.Errorf("output = %q", out)
	}

	if err := os.WriteFile(script, []byte(body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Describe(context.Background(), cfg, "test", RunOptions{}); err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Errorf("a binary that no longer matches its digest: %v", err)
	}
	if _, err := r.Describe(context.Background(), cfg, "other", RunOptions{}); err == nil {
		t.Error("a collector the config does not name is not an error")
	}
}
