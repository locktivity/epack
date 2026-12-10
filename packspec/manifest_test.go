package packspec_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/locktivity/epack/pack"
)

// specSampleDir is the evidence-pack spec's samples/v1.1.0, copied unchanged.
const specSampleDir = "testdata/spec_sample_v1.1.0"

func readSpecSampleManifest(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(specSampleDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// zipSpecSample writes a pack holding manifest and the sample's artifacts.
func zipSpecSample(t *testing.T, manifest []byte) string {
	t.Helper()
	packPath := filepath.Join(t.TempDir(), "sample.epack")
	f, err := os.Create(packPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	write := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	write("manifest.json", manifest)
	for _, rel := range []string{
		"artifacts/aws/iam-summary.json",
		"artifacts/github/branch-protection.json",
		"artifacts/github/org-settings.json",
	} {
		data, err := os.ReadFile(filepath.Join(specSampleDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		// A Windows checkout may turn LF into CRLF; the manifest pins the LF bytes.
		write(rel, bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return packPath
}

// withoutSourceCounts returns manifest with every sources[].artifacts removed
// and nothing else changed, as a pack written before epack recorded the count.
func withoutSourceCounts(t *testing.T, manifest []byte) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(manifest, &m); err != nil {
		t.Fatal(err)
	}
	var sources []map[string]json.RawMessage
	if err := json.Unmarshal(m["sources"], &sources); err != nil {
		t.Fatal(err)
	}
	for _, s := range sources {
		delete(s, "artifacts")
	}
	raw, err := json.Marshal(sources)
	if err != nil {
		t.Fatal(err)
	}
	m["sources"] = raw
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sourcesJSON(t *testing.T, sources []pack.Source) string {
	t.Helper()
	data, err := json.Marshal(sources)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// openAndRoundTrip opens the pack, checks its integrity, and returns its
// sources as JSON after a write and a second parse.
func openAndRoundTrip(t *testing.T, packPath string) (opened, reparsed string) {
	t.Helper()
	p, err := pack.Open(packPath)
	if err != nil {
		t.Fatalf("pack.Open() error = %v", err)
	}
	defer func() { _ = p.Close() }()
	if err := p.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity() error = %v", err)
	}
	manifest := p.Manifest()
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	again, err := pack.ParseManifest(data)
	if err != nil {
		t.Fatalf("ParseManifest(marshaled manifest) error = %v", err)
	}
	copied := again.Copy()
	return sourcesJSON(t, manifest.Sources), sourcesJSON(t, copied.Sources)
}

// The spec types sources[].artifacts as an integer count. epack typed it as
// a list of paths, so pack.Open refused the spec's own sample.
func TestSourceArtifacts_OpensSpecSamplePack(t *testing.T) {
	opened, reparsed := openAndRoundTrip(t, zipSpecSample(t, readSpecSampleManifest(t)))

	want := `[{"name":"github","version":"1.1.0","artifacts":2},{"name":"aws","version":"1.0.0","artifacts":1}]`
	if opened != want {
		t.Errorf("sources = %s, want %s", opened, want)
	}
	if reparsed != want {
		t.Errorf("sources after a round trip = %s, want %s", reparsed, want)
	}
}

func TestSourceArtifacts_PackWithoutCountOpensAndOmitsIt(t *testing.T) {
	opened, reparsed := openAndRoundTrip(t, zipSpecSample(t, withoutSourceCounts(t, readSpecSampleManifest(t))))

	want := `[{"name":"github","version":"1.1.0"},{"name":"aws","version":"1.0.0"}]`
	if opened != want {
		t.Errorf("sources = %s, want %s", opened, want)
	}
	if reparsed != want {
		t.Errorf("sources after a round trip = %s, want %s", reparsed, want)
	}
}

// pack_digest covers only the artifact list (spec §5), so the same digest
// verifies a pack with the count and one without it.
func TestSourceArtifacts_PackDigestIgnoresSources(t *testing.T) {
	withCount, err := pack.ParseManifest(readSpecSampleManifest(t))
	if err != nil {
		t.Fatalf("ParseManifest(spec sample) error = %v", err)
	}
	withoutCount, err := pack.ParseManifest(withoutSourceCounts(t, readSpecSampleManifest(t)))
	if err != nil {
		t.Fatalf("ParseManifest(spec sample without counts) error = %v", err)
	}
	if withCount.PackDigest != withoutCount.PackDigest {
		t.Fatalf("pack_digest changed: %s vs %s", withCount.PackDigest, withoutCount.PackDigest)
	}
	for name, m := range map[string]*pack.Manifest{"with count": withCount, "without count": withoutCount} {
		got := pack.HashCanonicalList(pack.BuildCanonicalArtifactList(m))
		if got != m.PackDigest {
			t.Errorf("%s: computed pack_digest %s, manifest says %s", name, got, m.PackDigest)
		}
	}
	noSources := *withCount
	noSources.Sources = []pack.Source{}
	if got := pack.HashCanonicalList(pack.BuildCanonicalArtifactList(&noSources)); got != withCount.PackDigest {
		t.Errorf("pack_digest with no sources = %s, want %s", got, withCount.PackDigest)
	}
}

// A list in sources[].artifacts is not an integer. The spec's validators and
// evidence-pack-go refuse it, and so does epack.
func TestSourceArtifacts_ListIsRefused(t *testing.T) {
	manifest := []byte(`{
  "spec_version": "1.0",
  "stream": "acme-corp/prod",
  "generated_at": "2026-01-14T16:00:00Z",
  "pack_digest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "sources": [{"name": "github", "artifacts": ["artifacts/github/org-settings.json"]}],
  "artifacts": []
}`)
	if _, err := pack.ParseManifest(manifest); err == nil {
		t.Fatal("ParseManifest() accepted a list in sources[].artifacts")
	}
}
