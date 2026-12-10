package cmd

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/collector"
	"github.com/locktivity/epack/internal/component/config"
)

// listSourcesCountPack builds a pack the way epack collect does, from alpha
// with two artifacts and beta with one.
func listSourcesCountPack(t *testing.T) string {
	t.Helper()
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
	return packPath
}

// listSourcesCountRows runs list sources -l and returns each row's fields.
func listSourcesCountRows(t *testing.T, packPath string) [][]string {
	t.Helper()
	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})
	listLong, listFilter = true, ""
	defer func() { listLong = false }()
	if err := runListSources(nil, []string{packPath}); err != nil {
		t.Fatalf("runListSources: %v", err)
	}
	var rows [][]string
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		rows = append(rows, strings.Fields(line))
	}
	return rows
}

// list sources -l showed "-" under ARTIFACTS for every collector, since
// epack collect never recorded the count.
func TestListSourcesLong_ShowsArtifactCount(t *testing.T) {
	got := listSourcesCountRows(t, listSourcesCountPack(t))
	want := [][]string{
		{"NAME", "VERSION", "ARTIFACTS"},
		{"alpha", "-", "2"},
		{"beta", "-", "1"},
	}
	if len(got) != len(want) {
		t.Fatalf("rows = %q, want %q", got, want)
	}
	for i := range want {
		if strings.Join(got[i], " ") != strings.Join(want[i], " ") {
			t.Errorf("row %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestListSourcesLong_NoCountShowsDash(t *testing.T) {
	for _, row := range listSourcesCountRows(t, listSourcesPack(t))[1:] {
		if last := row[len(row)-1]; last != "-" {
			t.Errorf("row %q: ARTIFACTS = %q, want -", row, last)
		}
	}
}
