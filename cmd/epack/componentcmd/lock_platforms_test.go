//go:build components

package componentcmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/platform"
	"github.com/locktivity/epack/internal/testutil/testhome"
	"github.com/spf13/cobra"
)

var releasePlatforms = []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64"}

// releaseRegistry serves releases with a binary for every platform, resolves
// each range to newest[source], and records the ranges it resolved.
type releaseRegistry struct {
	newest   map[string]string
	resolved []string
}

func (r *releaseRegistry) Name() string { return "test" }

func (r *releaseRegistry) ResolveVersion(_ context.Context, source, _ string) (string, error) {
	r.resolved = append(r.resolved, source)
	return r.newest[source], nil
}

func (r *releaseRegistry) FetchRelease(_ context.Context, _, version string) (*sync.ReleaseInfo, error) {
	return &sync.ReleaseInfo{Version: version, Commit: "commit-" + version}, nil
}

func (r *releaseRegistry) DownloadAsset(_ context.Context, url, destPath string) error {
	return os.WriteFile(destPath, []byte(url), 0o600)
}

func (r *releaseRegistry) FindBinaryAsset(release *sync.ReleaseInfo, componentName, goos, goarch string) (*sync.AssetInfo, error) {
	name := fmt.Sprintf("%s-%s-%s", componentName, goos, goarch)
	return &sync.AssetInfo{Name: name, URL: "https://releases.test/" + release.Version + "/" + name}, nil
}

func (r *releaseRegistry) FindSigstoreBundle(release *sync.ReleaseInfo, binaryAssetName string) (*sync.AssetInfo, error) {
	name := binaryAssetName + ".sigstore.json"
	return &sync.AssetInfo{Name: name, URL: "https://releases.test/" + release.Version + "/" + name}, nil
}

type acceptingVerifier struct{}

func (acceptingVerifier) Verify(_, _ string, expected *sync.ExpectedIdentity) (*sync.SigstoreResult, error) {
	return &sync.SigstoreResult{
		Issuer:              "https://token.actions.githubusercontent.com",
		SourceRepositoryURI: expected.SourceRepositoryURI,
		SourceRepositoryRef: expected.SourceRepositoryRef,
	}, nil
}

// serveReleases points lock, update, install and sync at the registry.
func serveReleases(t *testing.T, registry *releaseRegistry) {
	t.Helper()
	oldLocker, oldSyncer := newLocker, newSyncer
	t.Cleanup(func() { newLocker, newSyncer = oldLocker, oldSyncer })
	newLocker = func(workDir string) *sync.Locker {
		locker := sync.NewLockerWithRegistry(registry, workDir)
		locker.Verifier = acceptingVerifier{}
		return locker
	}
	newSyncer = func(workDir string) *sync.Syncer {
		syncer := sync.NewSyncerWithRegistry(registry, workDir)
		syncer.Verifier = acceptingVerifier{}
		return syncer
	}
}

const tlsSource = "locktivity/epack-collector-tls"

// tlsProject writes an epack.yaml with the TLS collector and the given
// platforms line, serves its releases, and moves into the project.
func tlsProject(t *testing.T, platformsLine string) (string, *releaseRegistry) {
	t.Helper()
	testhome.Isolate(t)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := "stream: acme/prod\n" + platformsLine + "collectors:\n  tls:\n    source: " + tlsSource + "@^0.3\n"
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	registry := &releaseRegistry{newest: map[string]string{tlsSource: "v0.3.3"}}
	serveReleases(t, registry)
	return dir, registry
}

func execute(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	var err error
	stdout := captureStdout(t, func() { err = cmd.Execute() })
	return stdout, err
}

func mustExecute(t *testing.T, cmd *cobra.Command, args ...string) string {
	t.Helper()
	stdout, err := execute(t, cmd, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", cmd.Name(), strings.Join(args, " "), err, stdout)
	}
	return stdout
}

// lockedTLS returns the version and sorted platforms the lockfile holds for tls.
func lockedTLS(t *testing.T, dir string) (string, []string) {
	t.Helper()
	lf, err := lockfile.Load(filepath.Join(dir, lockfile.FileName))
	if err != nil {
		t.Fatalf("loading lockfile: %v", err)
	}
	entry, ok := lf.GetCollector("tls")
	if !ok {
		t.Fatal("tls is not in the lockfile")
	}
	platforms := make([]string, 0, len(entry.Platforms))
	for plat := range entry.Platforms {
		platforms = append(platforms, plat)
	}
	slices.Sort(platforms)
	return entry.Version, platforms
}

func thisMachine() string { return platform.Key(runtime.GOOS, runtime.GOARCH) }

// otherPlatforms returns two platforms that aren't this machine, sorted.
func otherPlatforms() []string {
	var others []string
	for _, plat := range releasePlatforms {
		if plat != thisMachine() && len(others) < 2 {
			others = append(others, plat)
		}
	}
	return others
}

func platformsLine(platforms []string) string {
	return "platforms: [" + strings.Join(platforms, ", ") + "]\n"
}

// epack lock used to lock only this machine, though epack.yaml listed
// platforms, so the next install, collect or run locked again.
func TestLock_LocksThePlatformsTheConfigLists(t *testing.T) {
	configured := otherPlatforms()
	dir, _ := tlsProject(t, platformsLine(configured))

	mustExecute(t, newLockCommand())

	if _, platforms := lockedTLS(t, dir); !slices.Equal(platforms, configured) {
		t.Errorf("lock locked %v, want the configured %v", platforms, configured)
	}
}

func TestLock_PlatformFlagWinsOverConfig(t *testing.T) {
	configured := otherPlatforms()
	dir, _ := tlsProject(t, platformsLine(configured))

	mustExecute(t, newLockCommand(), "--platform", thisMachine())

	if _, platforms := lockedTLS(t, dir); !slices.Equal(platforms, []string{thisMachine()}) {
		t.Errorf("lock --platform %s locked %v", thisMachine(), platforms)
	}
}

func TestUpdate_LocksThePlatformsTheConfigLists(t *testing.T) {
	configured := otherPlatforms()
	dir, _ := tlsProject(t, platformsLine(configured))

	mustExecute(t, newUpdateCommand())

	if _, platforms := lockedTLS(t, dir); !slices.Equal(platforms, configured) {
		t.Errorf("update locked %v, want the configured %v", platforms, configured)
	}
}

// epack install collector|tool|remote locked only this machine.
func TestInstallComponentLock_LocksThePlatformsTheConfigLists(t *testing.T) {
	configured := otherPlatforms()
	dir, _ := tlsProject(t, platformsLine(configured))
	cfg, err := config.Load(filepath.Join(dir, "epack.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := lockInstallComponents(context.Background(), dir, cfg); err != nil {
		t.Fatalf("lockInstallComponents: %v", err)
	}

	if _, platforms := lockedTLS(t, dir); !slices.Equal(platforms, configured) {
		t.Errorf("install collector locked %v, want the configured %v", platforms, configured)
	}
}

// When the lockfile already covered this machine, install --platform and
// install --all-platforms printed "All dependencies installed" and locked
// nothing. They lock now, and keep each pin: a newer release in range
// doesn't move it.
func TestInstall_PlatformFlagsLockACurrentLockfileAndKeepPins(t *testing.T) {
	dir, registry := tlsProject(t, "")
	mustExecute(t, newInstallCommand())
	if version, platforms := lockedTLS(t, dir); version != "v0.3.3" || !slices.Equal(platforms, []string{thisMachine()}) {
		t.Fatalf("install locked tls@%s %v, want v0.3.3 for this machine", version, platforms)
	}

	registry.newest[tlsSource] = "v0.3.4"
	registry.resolved = nil

	others := otherPlatforms()
	mustExecute(t, newInstallCommand(), "--platform", strings.Join(others, ","))
	version, platforms := lockedTLS(t, dir)
	want := append([]string{thisMachine()}, others...)
	slices.Sort(want)
	if version != "v0.3.3" || !slices.Equal(platforms, want) {
		t.Errorf("install --platform locked tls@%s %v, want v0.3.3 %v", version, platforms, want)
	}

	mustExecute(t, newInstallCommand(), "--all-platforms")
	version, platforms = lockedTLS(t, dir)
	if version != "v0.3.3" || !slices.Equal(platforms, releasePlatforms) {
		t.Errorf("install --all-platforms locked tls@%s %v, want v0.3.3 %v", version, platforms, releasePlatforms)
	}

	if len(registry.resolved) != 0 {
		t.Errorf("a platform flag resolved the range of %v", registry.resolved)
	}
}

func TestInstall_PlatformFlagThatAddsNothingLeavesTheLockfile(t *testing.T) {
	dir, _ := tlsProject(t, "")
	mustExecute(t, newInstallCommand())
	before, err := os.ReadFile(filepath.Join(dir, lockfile.FileName))
	if err != nil {
		t.Fatal(err)
	}

	stdout := mustExecute(t, newInstallCommand(), "--platform", thisMachine())

	after, err := os.ReadFile(filepath.Join(dir, lockfile.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Errorf("lockfile changed:\n%s\nwant:\n%s", after, before)
	}
	if strings.Contains(stdout, "Lockfile was updated") {
		t.Errorf("install says the lockfile was updated, though nothing changed:\n%s", stdout)
	}
}

// --all-platforms used to win over --platform and rewrite the lockfile's
// platform set without a word.
func TestLockAndInstall_RefuseAllPlatformsWithPlatform(t *testing.T) {
	for _, newCmd := range []func() *cobra.Command{newLockCommand, newInstallCommand} {
		dir, _ := tlsProject(t, "")
		cmd := newCmd()
		_, err := execute(t, cmd, "--all-platforms", "--platform", "linux/amd64")
		if err == nil || !strings.Contains(err.Error(), "cannot combine --all-platforms with --platform") {
			t.Errorf("%s --all-platforms --platform error = %v", cmd.Name(), err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, lockfile.FileName)); !os.IsNotExist(statErr) {
			t.Errorf("%s wrote a lockfile before refusing the flags", cmd.Name())
		}
	}
}

// install --frozen never locks, so it used to drop --platform and
// --all-platforms.
func TestInstall_RefusesFrozenWithPlatformFlags(t *testing.T) {
	for _, flags := range [][]string{{"--all-platforms"}, {"--platform", "linux/amd64"}} {
		tlsProject(t, "")
		_, err := execute(t, newInstallCommand(), append([]string{"--frozen"}, flags...)...)
		if err == nil || !strings.Contains(err.Error(), "cannot combine --frozen with "+flags[0]) {
			t.Errorf("install --frozen %s error = %v", strings.Join(flags, " "), err)
		}
	}
}

// --no-refresh used to win, and the error then said to run with --refresh.
func TestInstallComponent_RefusesRefreshWithNoRefresh(t *testing.T) {
	tlsProject(t, "")
	_, err := execute(t, newInstallCollectorCommand(), "tls", "--refresh", "--no-refresh")
	if err == nil || !strings.Contains(err.Error(), "cannot combine --refresh with --no-refresh") {
		t.Errorf("install collector --refresh --no-refresh error = %v", err)
	}
}
