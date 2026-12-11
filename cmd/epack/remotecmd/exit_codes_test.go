//go:build components

package remotecmd

import (
	"crypto/sha256"
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/pack/builder"
	"github.com/spf13/cobra"
)

func exitCodeOf(t *testing.T, root *cobra.Command) int {
	t.Helper()
	err := root.Execute()
	if err == nil {
		return 0
	}
	var typed *errors.Error
	if !stderrors.As(err, &typed) {
		t.Fatalf("error %v (%T) carries no exit code", err, err)
	}
	return typed.Exit
}

func buildPack(t *testing.T, path string) {
	t.Helper()
	b := builder.New("acme/prod")
	if err := b.AddBytes("artifacts/okta.json", []byte(`{"users": 12}`)); err != nil {
		t.Fatalf("AddBytes: %v", err)
	}
	if err := b.Build(path); err != nil {
		t.Fatalf("Build: %v", err)
	}
}

func sha256File(t *testing.T, path string) (digest string, size int64) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), int64(len(data))
}

// push's help says a pack that is malformed or can't be opened exits 2, but
// a real push used to exit 1 for it; only --dry-run exited 2.
func TestPush_ExitCodes(t *testing.T) {
	isolateHome(t)
	writeRemoteProject(t)
	packs := t.TempDir()
	notZip := filepath.Join(packs, "bad.epack")
	if err := os.WriteFile(notZip, []byte("not a zip"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	good := filepath.Join(packs, "evidence.epack")
	buildPack(t, good)

	tests := []struct {
		name string
		pack string
		want int
	}{
		{name: "pack is not a zip", pack: notZip, want: ExitMalformedPack},
		{name: "pack fails its integrity check", pack: writeTamperedPack(t), want: ExitMalformedPack},
		{name: "pack not found", pack: filepath.Join(packs, "missing.epack"), want: 1},
		{name: "adapter is not installed", pack: good, want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, _, _ := rootCommand(newPushCommand(), "locktivity", tt.pack)
			if got := exitCodeOf(t, root); got != tt.want {
				t.Errorf("exit code = %d, want %d", got, tt.want)
			}
		})
	}
}

// writePullProject writes a project whose remote "mock" is a pinned adapter
// script that serves file:// downloads from store, and makes it the working
// directory.
func writePullProject(t *testing.T, store, script string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	adapterPath := filepath.Join(dir, "mock-adapter")
	if err := os.WriteFile(adapterPath, []byte(script), 0o755); err != nil {
		t.Fatalf("writing adapter: %v", err)
	}
	sum := sha256.Sum256([]byte(script))
	config := fmt.Sprintf(`stream: acme/prod
remotes:
  mock:
    binary: %s
    adapter: mock
    transport:
      file_root: %s
`, adapterPath, store)
	lock := fmt.Sprintf(`schema_version: 1
remotes:
  mock:
    kind: external
    platforms:
      %s/%s:
        digest: sha256:%s
`, runtime.GOOS, runtime.GOARCH, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte(config), 0o644); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "epack.lock.yaml"), []byte(lock), 0o644); err != nil {
		t.Fatalf("writing lockfile: %v", err)
	}
	t.Chdir(dir)
	return dir
}

func pullAdapter(prepareResult string) string {
	return `#!/bin/sh
case "$1" in
  --capabilities)
    echo '{"name":"mock","kind":"remote_adapter","deploy_protocol_version":1,"version":"1.0.0","features":{"prepare_finalize":true,"pull":true}}'
    ;;
  pull.prepare)
    echo '` + prepareResult + `'
    ;;
  pull.finalize)
    echo '{"ok":true,"type":"pull.finalize.result","request_id":"r1","confirmed":true}'
    ;;
  *)
    echo '{"ok":false,"type":"error","request_id":"r1","error":{"code":"unsupported","message":"unsupported command"}}'
    exit 1
    ;;
esac
`
}

func pullPrepareResult(url, digest string, size int64) string {
	return fmt.Sprintf(`{"ok":true,"type":"pull.prepare.result","request_id":"r1","download":{"method":"GET","url":"%s"},"pack":{"digest":"%s","size_bytes":%d,"stream":"acme/prod","release_id":"rel_1","version":"v1"},"finalize_token":"ft"}`, url, digest, size)
}

// pull's help says a pack that fails verification exits 2, but a digest
// mismatch or a failed integrity check used to exit 1.
func TestPull_ExitCodes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script adapters are not available on Windows")
	}
	isolateHome(t)
	store, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	good := filepath.Join(store, "evidence.epack")
	buildPack(t, good)
	tamperedData, err := os.ReadFile(writeTamperedPack(t))
	if err != nil {
		t.Fatalf("read tampered pack: %v", err)
	}
	tampered := filepath.Join(store, "tampered.epack")
	if err := os.WriteFile(tampered, tamperedData, 0o600); err != nil {
		t.Fatalf("write tampered pack: %v", err)
	}
	goodDigest, goodSize := sha256File(t, good)
	tamperedDigest, tamperedSize := sha256File(t, tampered)
	otherDigest := "sha256:" + hex.EncodeToString(make([]byte, sha256.Size))

	tests := []struct {
		name    string
		prepare string
		want    int
	}{
		{name: "pack fails its integrity check", prepare: pullPrepareResult("file://"+tampered, tamperedDigest, tamperedSize), want: ExitVerificationFailed},
		{name: "digest mismatch", prepare: pullPrepareResult("file://"+good, otherDigest, goodSize), want: ExitVerificationFailed},
		{name: "adapter refuses", prepare: `{"ok":false,"type":"error","request_id":"r1","error":{"code":"not_found","message":"no release"}}`, want: 1},
		{name: "verified pack", prepare: pullPrepareResult("file://"+good, goodDigest, goodSize), want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writePullProject(t, store, pullAdapter(tt.prepare))
			root, _, stderr := rootCommand(newPullCommand(), "mock", "-o", filepath.Join(dir, "out.epack"))
			if got := exitCodeOf(t, root); got != tt.want {
				t.Errorf("exit code = %d, want %d\n%s", got, tt.want, stderr.String())
			}
		})
	}
}
