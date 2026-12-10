package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
)

// extractConflictPack builds a pack of a.json, b.json and c.json and an
// output folder that already holds a different b.json.
func extractConflictPack(t *testing.T) (packPath, outDir string) {
	t.Helper()
	packPath = createTestPackForExtract(t, "acme/prod", map[string][]byte{
		"artifacts/a.json": []byte(`{"a": 1}`),
		"artifacts/b.json": []byte(`{"b": 2}`),
		"artifacts/c.json": []byte(`{"c": 3}`),
	})
	outDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(outDir, "artifacts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "artifacts", "b.json"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	return packPath, outDir
}

// The overwrite error said "use Force=true to overwrite", the Go field,
// and didn't say that the artifacts written before the conflict stay.
func TestExtract_ExistingFileNamesForceFlagAndWhatWasKept(t *testing.T) {
	packPath, outDir := extractConflictPack(t)
	out = output.New(&bytes.Buffer{}, &bytes.Buffer{}, output.Options{NoColor: true})
	extractOutput = outDir
	extractAll, extractFilter, extractForce, extractDryRun = true, "", false, false
	defer func() { extractAll = false }()

	err := runExtract(nil, []string{packPath})
	if err == nil {
		t.Fatal("runExtract succeeded over an existing file")
	}
	// The temp path in the message can come back redacted, so only the
	// wording is checked here; pack's own test checks the path.
	msg := err.Error()
	for _, want := range []string{
		"failed to extract artifacts: file already exists: ",
		"(use --force to overwrite)",
		"Artifacts extracted before it stay on disk. The rest were not extracted.",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error = %q, want it to contain %q", msg, want)
		}
	}
	if strings.Contains(msg, "Force=true") {
		t.Errorf("error = %q still names Force=true", msg)
	}
	if _, err := os.Stat(filepath.Join(outDir, "artifacts", "a.json")); err != nil {
		t.Errorf("a.json, before the conflict, is not on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "artifacts", "c.json")); !os.IsNotExist(err) {
		t.Errorf("c.json, after the conflict, was written (stat err = %v)", err)
	}

	extractForce = true
	defer func() { extractForce = false }()
	if err := runExtract(nil, []string{packPath}); err != nil {
		t.Fatalf("runExtract --force: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(outDir, "artifacts", "b.json")); string(got) != `{"b": 2}` {
		t.Errorf("--force left b.json = %q", got)
	}
}
