package cmd

import (
	"bytes"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
)

// extract listed the written files as absolute paths when -o was relative,
// and as artifact paths when it was absolute.
func TestExtract_RelativeOutputListsArtifactPaths(t *testing.T) {
	packPath := createTestPackForExtract(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json": []byte(`{"users": 12}`),
	})
	t.Chdir(t.TempDir())

	for _, dir := range []string{"out1", "."} {
		var stdout bytes.Buffer
		out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})
		extractOutput, extractAll, extractFilter, extractForce, extractDryRun = dir, true, "", false, false
		err := runExtract(nil, []string{packPath})
		extractOutput, extractAll = ".", false
		if err != nil {
			t.Fatalf("-o %s: %v", dir, err)
		}

		want := "Extracted 1 artifact(s) to " + dir + "\n  artifacts/okta.json\n"
		if got := stdout.String(); got != want {
			t.Errorf("-o %s output = %q, want %q", dir, got, want)
		}
	}
}
