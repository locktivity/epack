package execsafe

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/locktivity/epack/internal/digest"
)

func TestVerifiedBinaryFDCleanupRemovesSealedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("verified binary execution fails closed on windows")
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", t.TempDir())

	content := []byte("test binary content")
	binaryPath := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(binaryPath, content, 0o755); err != nil {
		t.Fatalf("writing binary: %v", err)
	}

	execPath, cleanup, err := VerifiedBinaryFD(binaryPath, digest.FromBytes(content).String())
	if err != nil {
		t.Fatalf("VerifiedBinaryFD() error: %v", err)
	}
	sealedDir := filepath.Dir(execPath)
	if info, err := os.Stat(sealedDir); err != nil || info.Mode().Perm() != 0o500 {
		t.Fatalf("sealed dir mode = %v, err = %v; want 0500", info.Mode().Perm(), err)
	}

	cleanup()

	if _, err := os.Stat(sealedDir); !os.IsNotExist(err) {
		t.Errorf("sealed dir %s still exists after cleanup (stat err: %v)", sealedDir, err)
	}
}

func TestVerifiedBinaryFDRemovesCopyOnDigestMismatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("verified binary execution fails closed on windows")
	}
	tmp := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", tmp)

	binaryPath := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(binaryPath, []byte("test binary content"), 0o755); err != nil {
		t.Fatalf("writing binary: %v", err)
	}

	if _, _, err := VerifiedBinaryFD(binaryPath, digest.FromBytes([]byte("other")).String()); err == nil {
		t.Fatal("VerifiedBinaryFD() expected digest mismatch")
	}

	left, err := filepath.Glob(filepath.Join(tmp, "epack-exec-*"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(left) != 0 {
		t.Errorf("temp copies left after mismatch: %v", left)
	}
}
