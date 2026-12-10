package cmd

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/exitmap"
	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack/builder"
)

// listSourcesPack builds a pack with the sources okta, okta-sso and github.
func listSourcesPack(t *testing.T) string {
	t.Helper()
	b := builder.New("acme/prod")
	b.AddSource("okta", "1.2.0")
	b.AddSource("okta-sso", "")
	b.AddSource("github", "0.4.0")
	if err := b.AddBytes("artifacts/okta.json", []byte(`{}`)); err != nil {
		t.Fatalf("AddBytes: %v", err)
	}
	packPath := filepath.Join(t.TempDir(), "evidence.epack")
	if err := b.Build(packPath); err != nil {
		t.Fatalf("Build: %v", err)
	}
	return packPath
}

func runListSourcesFiltered(t *testing.T, filter string, jsonMode bool) (string, error) {
	t.Helper()
	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, JSON: jsonMode})
	listLong, listFilter = false, filter
	defer func() { listFilter = "" }()
	err := runListSources(nil, []string{listSourcesPack(t)})
	return stdout.String(), err
}

// list attestations -l used to be accepted and print the same as without it.
func TestListFlags_RegisteredWhereTheyWork(t *testing.T) {
	tests := []struct {
		cmd  string
		flag string
		want bool
	}{
		{"artifacts", "long", true},
		{"artifacts", "filter", true},
		{"attestations", "long", false},
		{"attestations", "filter", true},
		{"sources", "long", true},
		{"sources", "filter", true},
	}
	for _, tt := range tests {
		c, _, err := listCmd.Find([]string{tt.cmd})
		if err != nil {
			t.Fatalf("list %s: %v", tt.cmd, err)
		}
		if got := c.Flags().Lookup(tt.flag) != nil; got != tt.want {
			t.Errorf("list %s has --%s = %v, want %v", tt.cmd, tt.flag, got, tt.want)
		}
	}
	if strings.Contains(listAttestationsCmd.Long, " -l ") {
		t.Errorf("list attestations help still shows -l:\n%s", listAttestationsCmd.Long)
	}
	if usage := listSourcesCmd.Flags().Lookup("filter").Usage; !strings.Contains(usage, "name") {
		t.Errorf("list sources --filter usage = %q, want it to say it matches source names", usage)
	}
}

// list sources --filter used to list every source.
func TestListSources_Filter(t *testing.T) {
	got, err := runListSourcesFiltered(t, "okta*", false)
	if err != nil {
		t.Fatalf("runListSources: %v", err)
	}
	if want := "okta:1.2.0\nokta-sso\n"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}

	got, err = runListSourcesFiltered(t, "github", true)
	if err != nil {
		t.Fatalf("runListSources --json: %v", err)
	}
	var sources []map[string]any
	if err := json.Unmarshal([]byte(got), &sources); err != nil {
		t.Fatalf("stdout is not a JSON array (%v): %s", err, got)
	}
	if len(sources) != 1 || sources[0]["name"] != "github" {
		t.Errorf("--json sources = %v, want only github", sources)
	}

	got, err = runListSourcesFiltered(t, "aws*", false)
	if err != nil || got != "No sources found\n" {
		t.Errorf("no match: stdout = %q, err = %v; want No sources found", got, err)
	}
}

func TestListSources_InvalidFilterFails(t *testing.T) {
	_, err := runListSourcesFiltered(t, "[", false)
	if msg, code := exitmap.ToExit(err); code == 0 || !strings.Contains(msg, "invalid filter pattern") {
		t.Errorf("exit = %d, %q; want an invalid filter pattern error", code, msg)
	}
}
