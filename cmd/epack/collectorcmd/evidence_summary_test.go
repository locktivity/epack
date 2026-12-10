//go:build components

package collectorcmd

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/collector"
	"github.com/locktivity/epack/internal/component/config"
)

// epack collect listed every artifact under "(other)": the summary matched
// artifacts to collectors through the manifest's sources, which never list
// their artifacts.
func TestPrintCollectResults_ListsEachArtifactUnderItsCollector(t *testing.T) {
	results := []collector.RunResult{
		{Collector: "alpha", Success: true, Output: []byte(`{"type":"epack_result","protocol_version":1,"artifacts":[
{"data":{"ok":true}},
{"path":"artifacts/alpha/extra.json","data":{"ok":true}}]}`)},
		{Collector: "beta", Success: true, Output: []byte(`{"ok":true}`)},
	}
	packPath := filepath.Join(t.TempDir(), "evidence.epack")
	if err := collector.BuildPack(&config.JobConfig{Stream: "acme/prod"}, nil, results, packPath); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	if err := printCollectResults(output.New(&stdout, io.Discard, output.Options{NoColor: true}), &collector.CollectWorkflowResult{
		PackPath:         packPath,
		Stream:           "acme/prod",
		CollectorResults: results,
	}, time.Second); err != nil {
		t.Fatal(err)
	}

	got := stdout.String()
	for _, want := range []string{
		"\n  alpha\n    • alpha.json\n    • extra.json\n",
		"\n  beta\n    • beta.json\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary = %q, want %q", got, want)
		}
	}
	if strings.Contains(got, "(other)") {
		t.Errorf("summary = %q, want no artifact under (other)", got)
	}
}

func TestArtifactCollectors(t *testing.T) {
	got := artifactCollectors([]collector.RunResult{
		{Collector: "github", Success: true, Output: []byte(`{"type":"epack_result","protocol_version":1,"artifacts":[
{"path":"artifacts/github/posture.json","data":{}},
{"data":{}}]}`)},
		{Collector: "aws", Success: true, Output: []byte(`{}`)},
		{Collector: "okta", Success: false},
	})
	want := map[string]string{
		"artifacts/github/posture.json": "github",
		"artifacts/github_1.json":       "github",
		"artifacts/aws.json":            "aws",
	}
	if len(got) != len(want) {
		t.Fatalf("artifactCollectors() = %v, want %v", got, want)
	}
	for path, name := range want {
		if got[path] != name {
			t.Errorf("artifactCollectors()[%q] = %q, want %q", path, got[path], name)
		}
	}
}
