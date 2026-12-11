package sign

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// On a machine where nothing had created ~/.epack yet, saving the machine
// key failed with "opening base directory".
func TestSavePrivateKey_CreatesMissingParentFolders(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := MarshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "home", ".epack", "keys", "locktivity.pem")
	if err := SavePrivateKey(path, privPEM); err != nil {
		t.Fatalf("SavePrivateKey = %v, want the folders created", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("keys folder mode = %o, want 700", info.Mode().Perm())
	}
}

func TestSavePrivateKey_RefusesASymlinkedKeysFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink protection is limited on Windows")
	}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := MarshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	elsewhere := filepath.Join(root, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	epackDir := filepath.Join(root, "home", ".epack")
	if err := os.MkdirAll(epackDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(epackDir, "keys")); err != nil {
		t.Fatal(err)
	}
	if err := SavePrivateKey(filepath.Join(epackDir, "keys", "locktivity.pem"), privPEM); err == nil {
		t.Fatal("SavePrivateKey followed a symlinked keys folder")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("wrote %d files through the symlink", len(entries))
	}
}
