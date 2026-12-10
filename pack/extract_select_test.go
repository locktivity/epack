package pack

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type selectionCase struct {
	name    string
	opts    ExtractOptions
	want    []string
	wantErr string
}

func selectionCases() []selectionCase {
	return []selectionCase{
		{name: "paths", opts: ExtractOptions{Paths: []string{"artifacts/okta.json"}}, want: []string{"artifacts/okta.json"}},
		{name: "all", opts: ExtractOptions{All: true}, want: []string{"artifacts/access-review.txt", "artifacts/github.json", "artifacts/okta.json"}},
		{name: "filter on base name", opts: ExtractOptions{Filter: "*.txt"}, want: []string{"artifacts/access-review.txt"}},
		{name: "filter on full path", opts: ExtractOptions{Filter: "artifacts/*.txt"}, want: []string{"artifacts/access-review.txt"}},
		{name: "filter narrows all", opts: ExtractOptions{All: true, Filter: "*.txt"}, want: []string{"artifacts/access-review.txt"}},
		{name: "filter narrows paths", opts: ExtractOptions{Paths: []string{"artifacts/okta.json", "artifacts/access-review.txt"}, Filter: "*.txt"}, want: []string{"artifacts/access-review.txt"}},
		{name: "filter excludes the named path", opts: ExtractOptions{Paths: []string{"artifacts/okta.json"}, Filter: "*.txt"}, want: nil},
		{name: "all with paths", opts: ExtractOptions{All: true, Paths: []string{"artifacts/okta.json"}}, want: []string{"artifacts/access-review.txt", "artifacts/github.json", "artifacts/okta.json"}},
		{name: "invalid filter", opts: ExtractOptions{Filter: "["}, wantErr: "invalid filter pattern"},
		{name: "invalid filter with all", opts: ExtractOptions{All: true, Filter: "["}, wantErr: "invalid filter pattern"},
		{name: "missing path", opts: ExtractOptions{Paths: []string{"artifacts/nope.json"}}, wantErr: "artifact not found"},
	}
}

func createSelectionTestPack(t *testing.T) *Pack {
	t.Helper()
	packPath := createTestPackMulti(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json":         []byte(`{"users": 12}`),
		"artifacts/github.json":       []byte(`{"repos": 4}`),
		"artifacts/access-review.txt": []byte("reviewed\n"),
	})
	p, err := Open(packPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// Extract took All before Filter and Filter before Paths, so --all ignored
// --filter, a filter ignored named paths, and a bad pattern matched nothing.
func TestExtract_SelectionRule(t *testing.T) {
	p := createSelectionTestPack(t)

	for _, tt := range selectionCases() {
		t.Run(tt.name, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "out")
			opts := tt.opts
			opts.OutputDir = outDir

			result, err := p.Extract(opts)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Extract() error = %v, want %q", err, tt.wantErr)
				}
				if _, statErr := os.Stat(outDir); !os.IsNotExist(statErr) {
					t.Errorf("Extract() created %s before failing", outDir)
				}
				return
			}
			if err != nil {
				t.Fatalf("Extract() error = %v", err)
			}
			var got []string
			for _, extracted := range result.Extracted {
				rel, err := filepath.Rel(outDir, extracted)
				if err != nil {
					t.Fatalf("Rel: %v", err)
				}
				got = append(got, filepath.ToSlash(rel))
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("Extract() wrote %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSelectArtifacts(t *testing.T) {
	p := createSelectionTestPack(t)

	for _, tt := range selectionCases() {
		t.Run(tt.name, func(t *testing.T) {
			selected, err := p.SelectArtifacts(tt.opts)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("SelectArtifacts() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SelectArtifacts() error = %v", err)
			}
			var got []string
			for _, a := range selected {
				got = append(got, a.Path)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("SelectArtifacts() = %v, want %v", got, tt.want)
			}
		})
	}
}
