package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
)

// runExtractForSelection runs epack extract with --json and returns the
// artifact paths it extracted, or would extract when dryRun is set.
func runExtractForSelection(t *testing.T, packPath string, paths []string, all bool, filter string, dryRun bool) []string {
	t.Helper()
	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, JSON: true})
	outDir := filepath.Join(t.TempDir(), "out")
	extractOutput = outDir
	extractAll = all
	extractFilter = filter
	extractForce = false
	extractDryRun = dryRun
	defer func() { extractAll, extractFilter, extractDryRun = false, "", false }()

	if err := runExtract(nil, append([]string{packPath}, paths...)); err != nil {
		t.Fatalf("runExtract(dry-run=%v) error = %v", dryRun, err)
	}
	if strings.HasPrefix(stdout.String(), "No artifacts") {
		return nil
	}
	var result struct {
		Extracted    []string `json:"extracted"`
		WouldExtract []string `json:"would_extract"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("parse output %q: %v", stdout.String(), err)
	}
	got := result.WouldExtract
	for _, extracted := range result.Extracted {
		rel, err := filepath.Rel(outDir, extracted)
		if err != nil {
			t.Fatalf("Rel: %v", err)
		}
		got = append(got, filepath.ToSlash(rel))
	}
	slices.Sort(got)
	return got
}

// The dry run had its own selection, so it previewed different artifacts
// than the real run wrote.
func TestExtract_DryRunSelectsWhatTheRealRunWrites(t *testing.T) {
	packPath := createTestPackForExtract(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json":         []byte(`{"users": 12}`),
		"artifacts/github.json":       []byte(`{"repos": 4}`),
		"artifacts/access-review.txt": []byte("reviewed\n"),
	})

	tests := []struct {
		name   string
		paths  []string
		all    bool
		filter string
		want   []string
	}{
		{name: "all and filter", all: true, filter: "*.txt", want: []string{"artifacts/access-review.txt"}},
		{name: "full path filter", filter: "artifacts/*.txt", want: []string{"artifacts/access-review.txt"}},
		{name: "base name filter", filter: "*.json", want: []string{"artifacts/github.json", "artifacts/okta.json"}},
		{name: "path and filter", paths: []string{"artifacts/okta.json"}, filter: "*.txt", want: nil},
		{name: "path", paths: []string{"artifacts/okta.json"}, want: []string{"artifacts/okta.json"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dry := runExtractForSelection(t, packPath, tt.paths, tt.all, tt.filter, true)
			real := runExtractForSelection(t, packPath, tt.paths, tt.all, tt.filter, false)
			if !slices.Equal(dry, tt.want) {
				t.Errorf("dry run selected %v, want %v", dry, tt.want)
			}
			if !slices.Equal(real, tt.want) {
				t.Errorf("real run wrote %v, want %v", real, tt.want)
			}
		})
	}
}

// A bad --filter pattern errored in the dry run but matched nothing and
// exited 0 in the real run.
func TestExtract_InvalidFilterFailsInBothModes(t *testing.T) {
	packPath := createTestPackForExtract(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json": []byte(`{"users": 12}`),
	})
	out = output.New(&bytes.Buffer{}, &bytes.Buffer{}, output.Options{NoColor: true})
	defer func() { extractFilter, extractDryRun = "", false }()

	for _, dryRun := range []bool{false, true} {
		outDir := filepath.Join(t.TempDir(), "out")
		extractOutput = outDir
		extractAll = false
		extractFilter = "["
		extractForce = false
		extractDryRun = dryRun

		err := runExtract(nil, []string{packPath})
		if err == nil || !strings.Contains(err.Error(), `invalid --filter pattern "["`) {
			t.Errorf("dry-run=%v: error = %v, want invalid --filter pattern", dryRun, err)
		}
		if _, statErr := os.Stat(outDir); !os.IsNotExist(statErr) {
			t.Errorf("dry-run=%v: created %s before failing", dryRun, outDir)
		}
	}
}
