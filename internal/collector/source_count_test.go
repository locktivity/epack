package collector

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/locktivity/epack/internal/component/config"
)

// sourceCounts returns each source's sources[].artifacts from the pack's
// manifest, or "-" for a source without one.
func sourceCounts(t *testing.T, packPath string) map[string]string {
	t.Helper()
	data, err := json.Marshal(packSources(t, packPath))
	if err != nil {
		t.Fatal(err)
	}
	var sources []map[string]json.RawMessage
	if err := json.Unmarshal(data, &sources); err != nil {
		t.Fatal(err)
	}
	counts := map[string]string{}
	for _, s := range sources {
		var name string
		if err := json.Unmarshal(s["name"], &name); err != nil {
			t.Fatal(err)
		}
		counts[name] = "-"
		if raw, ok := s["artifacts"]; ok {
			counts[name] = string(raw)
		}
	}
	return counts
}

// epack collect wrote no sources[].artifacts, so epack list sources -l showed
// "-" for every collector.
func TestBuildPack_RecordsEachCollectorsArtifactCount(t *testing.T) {
	results := []RunResult{
		{Collector: "alpha", Success: true, Output: []byte(`{"type":"epack_result","protocol_version":1,"artifacts":[
{"data":{"ok":true}},
{"path":"artifacts/alpha/extra.json","data":{"ok":true}},
{"path":"artifacts/alpha/third.json","data":{"ok":true}}]}`)},
		{Collector: "beta", Success: true, Output: []byte(`{"ok":true}`)},
	}
	packPath := filepath.Join(t.TempDir(), "evidence.epack")
	if err := BuildPack(&config.JobConfig{Stream: "acme/prod"}, nil, results, packPath); err != nil {
		t.Fatal(err)
	}

	got := sourceCounts(t, packPath)
	want := map[string]string{"alpha": "3", "beta": "1"}
	if len(got) != len(want) || got["alpha"] != want["alpha"] || got["beta"] != want["beta"] {
		t.Errorf("source artifact counts = %v, want %v", got, want)
	}
}

func TestCollect_RecordsEachCollectorsArtifactCount(t *testing.T) {
	dir, cfg, _ := subsetProject(t)
	packPath := filepath.Join(dir, "collect.epack")
	if _, err := Collect(context.Background(), cfg, CollectOpts{WorkDir: dir, OutputPath: packPath}); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	got := sourceCounts(t, packPath)
	if len(got) != 2 || got["tls"] != "1" || got["email-dns"] != "1" {
		t.Errorf("source artifact counts = %v, want tls and email-dns with 1 each", got)
	}
}
