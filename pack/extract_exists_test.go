package pack

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The existing-file error carried a hint naming the Force field, which the
// CLI passed on to people who set it with --force.
func TestExtract_ExistingFileIsErrArtifactExists(t *testing.T) {
	packPath := createTestPackMulti(t, "test/extract-exists", map[string][]byte{
		"artifacts/a.json": []byte(`{"a": 1}`),
		"artifacts/b.json": []byte(`{"b": 2}`),
		"artifacts/c.json": []byte(`{"c": 3}`),
	})
	p, err := Open(packPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = p.Close() }()

	outputDir := t.TempDir()
	existing := filepath.Join(outputDir, "artifacts", "b.json")
	if err := os.MkdirAll(filepath.Dir(existing), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existing, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := p.Extract(ExtractOptions{OutputDir: outputDir, All: true})
	if !errors.Is(err, ErrArtifactExists) {
		t.Fatalf("Extract error = %v, want ErrArtifactExists", err)
	}
	if result != nil {
		t.Errorf("Extract result = %+v, want nil with the error", result)
	}
	if !strings.Contains(err.Error(), existing) || strings.Contains(err.Error(), "Force") {
		t.Errorf("error = %q, want the path and no hint", err)
	}

	// Artifacts are written in pack order, and the run stops at the first
	// that exists: what came before stays, the rest are not written.
	if got, _ := os.ReadFile(filepath.Join(outputDir, "artifacts", "a.json")); string(got) != `{"a": 1}` {
		t.Errorf("a.json = %q, want it written before the conflict", got)
	}
	if got, _ := os.ReadFile(existing); string(got) != "old" {
		t.Errorf("b.json = %q, want it left as it was", got)
	}
	if _, err := os.Stat(filepath.Join(outputDir, "artifacts", "c.json")); !os.IsNotExist(err) {
		t.Errorf("c.json was written after the conflict (stat err = %v)", err)
	}
}
