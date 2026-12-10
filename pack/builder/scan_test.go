package builder

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// AddArtifacts used to add nothing and return nil for a SourcePath that
// matched no files, so a typo built an empty pack.
func TestAddArtifacts_SourceMatchingNothingFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "okta.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, src := range []string{"nope.json", "*.csv"} {
		b := New("acme/prod")
		err := b.AddArtifacts([]ArtifactSource{{SourcePath: filepath.Join(dir, src)}})
		if err == nil || !strings.Contains(err.Error(), "no files matching") {
			t.Errorf("AddArtifacts(%s) error = %v, want no files matching", src, err)
		}
	}
}

func TestExpandFileSource(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"okta.json", "github.json", "report[1].txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name string
		src  ArtifactSource
		want []string
	}{
		{name: "file, no dest", src: ArtifactSource{SourcePath: filepath.Join(dir, "okta.json")}, want: []string{"artifacts/okta.json"}},
		{name: "file, dest without prefix", src: ArtifactSource{SourcePath: filepath.Join(dir, "okta.json"), DestPath: "idp/okta.json"}, want: []string{"artifacts/idp/okta.json"}},
		{name: "file, dest with prefix", src: ArtifactSource{SourcePath: filepath.Join(dir, "okta.json"), DestPath: "artifacts/idp.json"}, want: []string{"artifacts/idp.json"}},
		{name: "glob, no dest", src: ArtifactSource{SourcePath: filepath.Join(dir, "*.json")}, want: []string{"artifacts/github.json", "artifacts/okta.json"}},
		{name: "glob, dest folder", src: ArtifactSource{SourcePath: filepath.Join(dir, "*.json"), DestPath: "all/"}, want: []string{"artifacts/all/github.json", "artifacts/all/okta.json"}},
		{name: "glob with one match, dest", src: ArtifactSource{SourcePath: filepath.Join(dir, "*.txt"), DestPath: "review.txt"}, want: []string{"artifacts/review.txt"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files, err := ExpandFileSource(tt.src)
			if err != nil {
				t.Fatalf("ExpandFileSource() error = %v", err)
			}
			var got []string
			for _, f := range files {
				got = append(got, f.DestPath)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("ExpandFileSource() dests = %v, want %v", got, tt.want)
			}
		})
	}

	if _, err := ExpandFileSource(ArtifactSource{SourcePath: "["}); err == nil || !strings.Contains(err.Error(), "invalid glob pattern") {
		t.Errorf("ExpandFileSource([) error = %v, want invalid glob pattern", err)
	}
}
