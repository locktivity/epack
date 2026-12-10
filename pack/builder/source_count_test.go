package builder

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/locktivity/epack/pack"
)

func TestAddSourceWithOptions_RecordsArtifactCount(t *testing.T) {
	b := New("acme/prod")
	b.AddSourceWithOptions("github", "1.0.0", SourceOptions{Artifacts: 2})
	b.AddSourceWithOptions("aws", "1.0.0", SourceOptions{})
	if err := b.AddBytes("artifacts/github.json", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(t.TempDir(), "evidence.epack")
	if err := b.Build(packPath); err != nil {
		t.Fatalf("Build() error = %v", err)
	}

	p, err := pack.Open(packPath)
	if err != nil {
		t.Fatalf("pack.Open() error = %v", err)
	}
	defer func() { _ = p.Close() }()
	got, err := json.Marshal(p.Manifest().Sources)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"name":"github","version":"1.0.0","artifacts":2},{"name":"aws","version":"1.0.0"}]`
	if string(got) != want {
		t.Errorf("sources = %s, want %s", got, want)
	}
}
