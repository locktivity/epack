package collector

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/platform"
	"github.com/locktivity/epack/pack"
)

// subsetProject writes two pinned script collectors, tls and email-dns, and a
// lockfile that records a version and commit for each, the way epack install
// would for source collectors.
func subsetProject(t *testing.T) (dir string, cfg *config.JobConfig, digests map[string]string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("script collectors need a POSIX shell")
	}
	dir = runnerTestDirInCwd(t) // LockFile.Save refuses paths outside the working directory
	cfg = &config.JobConfig{Stream: "acme/prod", Collectors: map[string]config.CollectorConfig{}}
	lf := lockfile.New()
	platformKey := platform.Key(runtime.GOOS, runtime.GOARCH)
	digests = map[string]string{}
	for _, name := range []string{"tls", "email-dns"} {
		script := filepath.Join(dir, name)
		body := `#!/bin/sh
echo '{"type":"epack_result","protocol_version":1,"artifacts":[{"data":{"ok":true}}]}'
`
		if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		digest, err := sync.ComputeDigest(script)
		if err != nil {
			t.Fatal(err)
		}
		digests[name] = digest
		cfg.Collectors[name] = config.CollectorConfig{Binary: script}
		lf.Collectors[name] = lockfile.LockedCollector{
			Kind:      "external",
			Version:   "v0.3.3",
			Commit:    "baa461a0000000000000000000000000000000" + name[:2],
			Platforms: map[string]componenttypes.LockedPlatform{platformKey: {Digest: digest}},
		}
	}
	if err := lf.Save(filepath.Join(dir, lockfile.FileName)); err != nil {
		t.Fatal(err)
	}
	return dir, cfg, digests
}

func packSources(t *testing.T, path string) []pack.Source {
	t.Helper()
	p, err := pack.Open(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer func() { _ = p.Close() }()
	return p.Manifest().Sources
}

// epack collector run --only tls used to build a pack with "sources": [],
// while epack collect recorded each collector's version, commit and digest.
func TestRunAndBuild_OnlyRecordsTheSameSourcesAsCollect(t *testing.T) {
	dir, cfg, digests := subsetProject(t)
	only := []string{"tls"}

	runPath := filepath.Join(dir, "run.epack")
	if _, err := RunAndBuild(context.Background(), cfg, RunAndBuildOpts{
		Secure:     SecureRunOptions{Only: only},
		WorkDir:    dir,
		OutputPath: runPath,
	}); err != nil {
		t.Fatalf("RunAndBuild() error = %v", err)
	}

	collectPath := filepath.Join(dir, "collect.epack")
	if _, err := Collect(context.Background(), cfg, CollectOpts{
		Secure:     SecureRunOptions{Only: only},
		WorkDir:    dir,
		OutputPath: collectPath,
	}); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	got := packSources(t, runPath)
	if len(got) != 1 {
		t.Fatalf("collector run sources = %+v, want one for tls", got)
	}
	s := got[0]
	if s.Name != "tls" || s.Version != "v0.3.3" || s.Commit == "" || s.BinaryDigest != digests["tls"] {
		t.Errorf("collector run source = %+v, want tls v0.3.3 with its commit and digest %s", s, digests["tls"])
	}
	if want := packSources(t, collectPath); !reflect.DeepEqual(got, want) {
		t.Errorf("collector run sources = %+v, collect sources = %+v; want them equal", got, want)
	}
}
