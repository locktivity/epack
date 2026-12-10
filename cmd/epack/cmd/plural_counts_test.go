package cmd

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/mapping"
	"github.com/locktivity/epack/pack"
	"github.com/locktivity/epack/pack/builder"
)

// pluralCountsMappingPack builds a pack with one control mapping artifact
// that carries n entries.
func pluralCountsMappingPack(t *testing.T, n int) *pack.Pack {
	t.Helper()
	var doc strings.Builder
	doc.WriteString("schema_version: 1.0.0\nprofile:\n  id: soc2\nmappings:\n")
	for i := range n {
		fmt.Fprintf(&doc, "  - control: CC%d\n    evidence:\n      artifact: artifacts/a.json\n", i)
	}
	b := builder.New("acme/prod")
	if err := b.AddBytes("artifacts/a.json", []byte(`{"a": 1}`)); err != nil {
		t.Fatal(err)
	}
	if err := b.AddBytesWithOptions("artifacts/mapping.json", []byte(doc.String()), builder.ArtifactOptions{Schema: mapping.Schema}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mapped.epack")
	if err := b.Build(path); err != nil {
		t.Fatal(err)
	}
	p, err := pack.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// inspect used to print "1 entries", and the summary "1 artifacts  1 attestations".
func TestInspect_CountsMatchTheirNouns(t *testing.T) {
	for _, tt := range []struct {
		n           int
		wantEntries string
		wantSummary string
	}{
		{n: 1, wantEntries: "  artifacts/mapping.json  1 entry  against soc2\n", wantSummary: "  1 artifact  1 attestation\n"},
		{n: 2, wantEntries: "  artifacts/mapping.json  2 entries  against soc2\n", wantSummary: "  2 artifacts  2 attestations\n"},
	} {
		t.Run(fmt.Sprint(tt.n), func(t *testing.T) {
			var stdout bytes.Buffer
			w := output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})
			p := pluralCountsMappingPack(t, tt.n)

			printInspectMappings(w, p, p.Manifest().Artifacts)
			if !strings.Contains(stdout.String(), tt.wantEntries) {
				t.Errorf("mappings = %q, want %q", stdout.String(), tt.wantEntries)
			}

			stdout.Reset()
			manifest := pack.Manifest{Stream: "acme/prod", PackDigest: "sha256:" + strings.Repeat("a", 64), Artifacts: make([]pack.Artifact, tt.n)}
			printInspectSummary(w, manifest, make([]string, tt.n))
			if !strings.HasSuffix(stdout.String(), tt.wantSummary) {
				t.Errorf("summary = %q, want it to end %q", stdout.String(), tt.wantSummary)
			}
		})
	}
}

// merge used to print "Merging 1 packs" and "Merged 1 packs".
func TestMerge_PackCountMatchesItsNoun(t *testing.T) {
	for _, tt := range []struct {
		n    int
		want []string
	}{
		{n: 1, want: []string{"Merging 1 pack into ", "Merged 1 pack into "}},
		{n: 2, want: []string{"Merging 2 packs into ", "Merged 2 packs into "}},
	} {
		t.Run(fmt.Sprint(tt.n), func(t *testing.T) {
			resetMergeFlags(t)
			mergeStream = "acme/all"
			var sources []string
			for i := range tt.n {
				sources = append(sources, createTestPack(t, fmt.Sprintf("acme/s%d", i), map[string][]byte{
					fmt.Sprintf("artifacts/s%d.json", i): []byte(`{}`),
				}))
			}
			var stdout bytes.Buffer
			out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, Verbose: true})

			if err := runMerge(nil, append([]string{filepath.Join(t.TempDir(), "merged.epack")}, sources...)); err != nil {
				t.Fatalf("runMerge: %v", err)
			}
			for _, want := range tt.want {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("merge printed %q, want %q", stdout.String(), want)
				}
			}
		})
	}
}

func TestJobs_TimeAgoCountsMatchTheirNouns(t *testing.T) {
	now := time.Now()
	for ago, want := range map[time.Duration]string{
		time.Minute + time.Second:    "1 minute ago",
		2*time.Minute + time.Second:  "2 minutes ago",
		time.Hour + time.Second:      "1 hour ago",
		2*time.Hour + time.Second:    "2 hours ago",
		24*time.Hour + time.Second:   "1 day ago",
		2*24*time.Hour + time.Second: "2 days ago",
	} {
		if got := formatTimeAgo(now.Add(-ago)); got != want {
			t.Errorf("formatTimeAgo(%s ago) = %q, want %q", ago, got, want)
		}
	}
}
