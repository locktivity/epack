package cmd

import (
	"bytes"
	stderrors "errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/cli/output"
)

// extractDryRunTamperedPack returns a pack and a copy of it whose
// artifacts/okta.json no longer matches the manifest.
func extractDryRunTamperedPack(t *testing.T) (good, tampered string) {
	t.Helper()
	good = createTestPackForExtract(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json":   []byte(`{"users": 12}`),
		"artifacts/github.json": []byte(`{"repos": 4}`),
	})
	return good, tamperPackArtifact(t, good, "artifacts/okta.json", []byte(`{"users": 13}`))
}

func extractDryRunIntegrityRun(t *testing.T, packPath string, dryRun, jsonOut bool) (string, error) {
	t.Helper()
	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, JSON: jsonOut})
	extractOutput = filepath.Join(t.TempDir(), "out")
	extractAll, extractFilter, extractForce, extractDryRun = true, "", false, dryRun
	defer func() { extractAll, extractDryRun = false, false }()

	err := runExtract(nil, []string{packPath})
	return stdout.String(), err
}

// extract --dry-run used to list a tampered pack's artifacts and exit 0,
// while the real extract refused it.
func TestExtract_DryRunChecksIntegrity(t *testing.T) {
	good, tampered := extractDryRunTamperedPack(t)

	for _, jsonOut := range []bool{false, true} {
		name := "human"
		if jsonOut {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			dryOut, dryErr := extractDryRunIntegrityRun(t, tampered, true, jsonOut)
			_, realErr := extractDryRunIntegrityRun(t, tampered, false, jsonOut)

			if realErr == nil {
				t.Fatal("the real extract accepted the tampered pack")
			}
			if dryErr == nil {
				t.Fatalf("the dry run accepted the tampered pack and printed:\n%s", dryOut)
			}
			if dryErr.Error() != realErr.Error() {
				t.Errorf("dry run error = %q, want the real extract's %q", dryErr, realErr)
			}
			var dry, real *errors.Error
			if !stderrors.As(dryErr, &dry) || !stderrors.As(realErr, &real) || dry.ExitCode() != real.ExitCode() {
				t.Errorf("dry run exit code differs from the real extract's: %v, %v", dryErr, realErr)
			}
			if dryOut != "" {
				t.Errorf("dry run printed %q, want nothing", dryOut)
			}

			goodOut, err := extractDryRunIntegrityRun(t, good, true, jsonOut)
			if err != nil {
				t.Fatalf("dry run of the good pack: %v", err)
			}
			if !strings.Contains(goodOut, "artifacts/okta.json") || !strings.Contains(goodOut, "artifacts/github.json") {
				t.Errorf("dry run of the good pack printed %q, want both artifacts", goodOut)
			}
		})
	}
}
