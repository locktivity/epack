package cmd

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
)

// extract --json printed "No artifacts to extract" when nothing matched.
func TestExtract_JSONWhenNothingMatches(t *testing.T) {
	packPath := createTestPackForExtract(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json": []byte(`{"users": 12}`),
	})
	tests := []struct {
		dryRun bool
		list   string
	}{
		{dryRun: false, list: "extracted"},
		{dryRun: true, list: "would_extract"},
	}
	for _, tt := range tests {
		var stdout bytes.Buffer
		out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, JSON: true})
		extractOutput = filepath.Join(t.TempDir(), "out")
		extractAll, extractFilter, extractForce, extractDryRun = false, "*.csv", false, tt.dryRun
		err := runExtract(nil, []string{packPath})
		extractFilter, extractDryRun = "", false
		if err != nil {
			t.Fatalf("dry-run=%v: %v", tt.dryRun, err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("dry-run=%v stdout is not JSON: %v\n%s", tt.dryRun, err, stdout.String())
		}
		if string(doc[tt.list]) != "[]" || string(doc["count"]) != "0" {
			t.Errorf("dry-run=%v: %s = %s, count = %s, want [] and 0", tt.dryRun, tt.list, doc[tt.list], doc["count"])
		}
	}
}
