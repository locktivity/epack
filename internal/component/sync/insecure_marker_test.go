package sync

import (
	"context"
	stderrors "errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/digest"
	"github.com/locktivity/epack/internal/platform"
)

type rejectingVerifier struct{}

func (rejectingVerifier) Verify(_, _ string, _ *ExpectedIdentity) (*SigstoreResult, error) {
	return nil, fmt.Errorf("signature rejected")
}

// markedCollectorInstall sets up a collector that an earlier
// --insecure-skip-verify sync installed. Its binary matches the lockfile
// digest and its install directory holds the insecure marker.
func markedCollectorInstall(t *testing.T) (*Syncer, *pinRegistry, *config.JobConfig, string) {
	t.Helper()
	dir, err := os.MkdirTemp(".", "insecure_marker_test_*")
	if err != nil {
		t.Fatalf("creating test dir: %v", err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatalf("resolving test dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	registry := &pinRegistry{}
	syncer := NewSyncerWithRegistry(registry, dir)
	syncer.Verifier = acceptingVerifier{}

	// pinRegistry downloads write the asset URL as the file body.
	asset, _ := registry.FindBinaryAsset(&ReleaseInfo{Version: "v1.0.0"}, "github", runtime.GOOS, runtime.GOARCH)
	content := []byte(asset.URL)

	lf := lockfile.New()
	lf.Collectors["github"] = lockfile.LockedCollector{
		Source:  "github.com/owner/repo",
		Version: "v1.0.0",
		Platforms: map[string]componenttypes.LockedPlatform{
			platform.Key(runtime.GOOS, runtime.GOARCH): {Digest: digest.FromBytes(content).String()},
		},
	}
	if err := lf.Save(syncer.LockfilePath); err != nil {
		t.Fatalf("saving lockfile: %v", err)
	}

	installPath, installDir, err := computeInstallPaths(syncer.BaseDir, collectorAccessor{}, "github", "v1.0.0")
	if err != nil {
		t.Fatalf("install paths: %v", err)
	}
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		t.Fatalf("creating install dir: %v", err)
	}
	if err := os.WriteFile(installPath, content, 0o755); err != nil {
		t.Fatalf("writing binary: %v", err)
	}
	if err := WriteInsecureMarker(installDir); err != nil {
		t.Fatalf("writing marker: %v", err)
	}

	cfg := &config.JobConfig{
		Collectors: map[string]config.CollectorConfig{
			"github": {Source: "owner/repo@v1.0.0"},
		},
	}
	return syncer, registry, cfg, installDir
}

func TestSyncFrozenRefusesInsecureInstall(t *testing.T) {
	syncer, _, cfg, installDir := markedCollectorInstall(t)

	_, err := syncer.Sync(context.Background(), cfg, SyncOpts{Secure: SyncSecureOptions{Frozen: true}})

	var e *errors.Error
	if !stderrors.As(err, &e) || e.Code != errors.InsecureInstall {
		t.Fatalf("Sync(--frozen) error = %v, want %s", err, errors.InsecureInstall)
	}
	if !HasInsecureMarker(installDir) {
		t.Error("frozen sync removed the insecure marker")
	}
}

func TestSyncWithSkipVerifyKeepsInsecureMarker(t *testing.T) {
	syncer, registry, cfg, installDir := markedCollectorInstall(t)

	results, err := syncer.Sync(context.Background(), cfg, SyncOpts{Unsafe: SyncUnsafeOverrides{SkipVerify: true}})
	if err != nil {
		t.Fatalf("Sync(--insecure-skip-verify) error: %v", err)
	}
	if results[0].Installed || len(registry.fetched) != 0 {
		t.Errorf("Installed = %v, fetched = %v; want the existing install kept", results[0].Installed, registry.fetched)
	}
	if !HasInsecureMarker(installDir) {
		t.Error("insecure sync removed the insecure marker")
	}
}

func TestSyncReverifiesInsecureInstall(t *testing.T) {
	for name, opts := range map[string]SyncOpts{
		"plain":  {},
		"locked": {Secure: SyncSecureOptions{Locked: true}},
	} {
		t.Run(name, func(t *testing.T) {
			syncer, registry, cfg, installDir := markedCollectorInstall(t)

			results, err := syncer.Sync(context.Background(), cfg, opts)
			if err != nil {
				t.Fatalf("Sync() error: %v", err)
			}
			if !results[0].Installed || len(registry.fetched) != 1 {
				t.Errorf("Installed = %v, fetched = %v; want one Sigstore-checked reinstall", results[0].Installed, registry.fetched)
			}
			if HasInsecureMarker(installDir) {
				t.Error("insecure marker still present after the Sigstore check passed")
			}
		})
	}
}

func TestSyncKeepsInsecureMarkerWhenSigstoreFails(t *testing.T) {
	syncer, _, cfg, installDir := markedCollectorInstall(t)
	syncer.Verifier = rejectingVerifier{}

	if _, err := syncer.Sync(context.Background(), cfg, SyncOpts{}); err == nil {
		t.Fatal("Sync() expected the Sigstore failure")
	}
	if !HasInsecureMarker(installDir) {
		t.Error("insecure marker removed although the Sigstore check failed")
	}
}
