package userconfig

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/component/sync"
)

// memoryRegistry serves one unsigned utility release from memory.
type memoryRegistry struct{}

func (memoryRegistry) Name() string { return "memory" }

func (memoryRegistry) ResolveVersion(context.Context, string, string) (string, error) {
	return "v1.0.0", nil
}

func (memoryRegistry) FetchRelease(_ context.Context, _, version string) (*sync.ReleaseInfo, error) {
	return &sync.ReleaseInfo{Version: version}, nil
}

func (memoryRegistry) DownloadAsset(_ context.Context, _, destPath string) error {
	return os.WriteFile(destPath, []byte("#!/bin/sh\nexit 0\n"), 0o600)
}

func (memoryRegistry) FindBinaryAsset(_ *sync.ReleaseInfo, name, _, _ string) (*sync.AssetInfo, error) {
	return &sync.AssetInfo{Name: name, URL: "https://example.invalid/" + name}, nil
}

func (memoryRegistry) FindSigstoreBundle(*sync.ReleaseInfo, string) (*sync.AssetInfo, error) {
	return nil, errors.New("no bundle")
}

// freshHome points HOME at an empty directory, with no ~/.epack.
func freshHome(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("EPACK_STRICT_PRODUCTION", "")
	return home
}

// utility install failed on a machine with no ~/.epack/bin: it created the
// install folder inside bin without creating bin first.
func TestUtilityInstall_FreshHome(t *testing.T) {
	home := freshHome(t)

	syncer := &UtilitySyncer{Registry: memoryRegistry{}}
	result, err := syncer.Install(context.Background(), "viewer", "example/epack-util-viewer@v1.0.0", InstallOpts{
		Unsafe: UnsafeInstallOverrides{SkipVerify: true},
	})
	if err != nil {
		t.Fatalf("Install() on a fresh HOME: %v", err)
	}
	if _, err := os.Stat(result.Path); err != nil {
		t.Errorf("the utility was not installed: %v", err)
	}
	lf, err := LoadUtilitiesLock()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lf.GetUtility("viewer"); !ok {
		t.Error("utilities.lock does not list viewer")
	}
	if runtime.GOOS != "windows" {
		for _, dir := range []string{filepath.Join(home, DirName), filepath.Join(home, DirName, BinDir)} {
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o755 {
				t.Errorf("%s mode = %o, want 755", dir, got)
			}
		}
	}
}

func TestUtilityInstall_RefusesSymlinkedBinDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink refusal is not enforced on Windows")
	}
	home := freshHome(t)
	elsewhere := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, DirName), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(home, DirName, BinDir)); err != nil {
		t.Fatal(err)
	}

	syncer := &UtilitySyncer{Registry: memoryRegistry{}}
	_, err := syncer.Install(context.Background(), "viewer", "example/epack-util-viewer@v1.0.0", InstallOpts{
		Unsafe: UnsafeInstallOverrides{SkipVerify: true},
	})
	if err == nil {
		t.Fatal("Install() wrote through a symlinked ~/.epack/bin")
	}
	entries, _ := os.ReadDir(elsewhere)
	if len(entries) != 0 {
		t.Errorf("Install() wrote %d entries through the symlink", len(entries))
	}
}

func TestUtilitiesLockSave_FreshHome(t *testing.T) {
	home := freshHome(t)

	if err := NewUtilitiesLock().Save(); err != nil {
		t.Fatalf("Save() on a fresh HOME: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, DirName, UtilitiesLockFile)); err != nil {
		t.Errorf("utilities.lock was not written: %v", err)
	}
}

func TestUtilitiesLockSave_RefusesSymlinkedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink refusal is not enforced on Windows")
	}
	home := freshHome(t)
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(home, DirName)); err != nil {
		t.Fatal(err)
	}

	err := NewUtilitiesLock().Save()
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("Save() error = %v, want a symlink refusal", err)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, UtilitiesLockFile)); !os.IsNotExist(err) {
		t.Errorf("Save() wrote through the symlink: %v", err)
	}
}
