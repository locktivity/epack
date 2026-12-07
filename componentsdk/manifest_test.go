package componentsdk

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/outputcheck"
)

var updateManifests = flag.Bool("update-manifests", false, "rewrite each testdata/manifests case's changes.json")

const manifestLevels = `{
  "trust": {"question": "Do they pass?", "summary": "Counts.", "access": ["read"]},
  "audit": {"question": "Where is the gap?", "summary": "Rows.", "access": []},
  "internal": {"question": "Who or what specifically?", "summary": "Every row.", "access": ["read.all"]}
}`

const manifestDetailed = `{
  "type": "object",
  "properties": {
    "mfa_required": {"type": "boolean", "x-epack-kind": "status", "x-epack-topic": "identity_access",
      "x-epack-label": "MFA required", "x-epack-summary": "Whether MFA is required."},
    "rows": {"type": "array", "x-epack-level": "audit", "items": {"type": "object", "properties": {
      "login": {"type": "string", "x-epack-kind": "identifier", "x-epack-topic": "context", "x-epack-personal": true}}}}
  }
}`

func manifestSpec() CollectorSpec {
	return CollectorSpec{
		Name: "demo", Version: "v1.2.3", Commit: "abc", Description: "Reads demo settings.",
		Schemas:      map[string][]byte{"artifacts/demo.json": []byte(manifestDetailed)},
		Writes:       []string{"evidencepack/tls@v1"},
		ConfigSchema: []byte(`{"type": "object", "properties": {"org": {"type": "string"}}}`),
		Levels:       []byte(manifestLevels),
	}
}

func TestDescribePrintsAManifestThatMatchesItsSchema(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := writeCollectorManifest(&out, &errOut, manifestSpec()); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	schema, err := outputcheck.Compile(ManifestSchemaJSON())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := outputcheck.Decode(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if findings := outputcheck.Validate(schema, "manifest", doc); len(findings) > 0 {
		t.Errorf("the manifest does not match its schema: %+v", findings)
	}
	m, err := ReadManifest(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if m.Collector.Version != "v1.2.3" || m.Description != "Reads demo settings." || len(m.Settings) == 0 {
		t.Errorf("manifest = %+v", m)
	}
	if _, ok := m.Schemas["evidencepack/tls@v1"]; !ok {
		t.Error("the manifest lacks the SDK's schema for a normalized type the collector writes")
	}
	levels, err := ParseLevels(m.Levels)
	if err != nil || levels[LevelInternal].Access[0] != "read.all" {
		t.Errorf("levels = %+v, %v", levels, err)
	}
}

func TestManifestFieldsLeaveOutFieldsAboveALevel(t *testing.T) {
	m, err := NewManifest(manifestSpec())
	if err != nil {
		t.Fatal(err)
	}
	pointers := func(level Level) []string {
		fields, err := m.Fields(level)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range fields {
			if f.Artifact == "artifacts/demo.json" {
				out = append(out, f.Pointer)
			}
		}
		return out
	}
	if got := strings.Join(pointers(LevelTrust), " "); got != "/mfa_required" {
		t.Errorf("trust fields = %s", got)
	}
	if got := strings.Join(pointers(LevelAudit), " "); got != "/mfa_required /rows/*/login" {
		t.Errorf("audit fields = %s", got)
	}
	if _, err := m.Fields("everything"); err == nil {
		t.Error("an unknown level is not an error")
	}
}

func TestNewManifestRejectsBadKeywordsAndLevels(t *testing.T) {
	spec := manifestSpec()
	spec.Schemas = map[string][]byte{"artifacts/demo.json": []byte(`{"type": "object", "properties": {"a": {"type": "integer", "x-epack-kind": "number"}}}`)}
	spec.Levels = []byte(`{"trust": {"question": "Do they pass?", "summary": "Counts.", "access": []}}`)
	_, err := NewManifest(spec)
	if err == nil {
		t.Fatal("NewManifest accepted a bad kind and missing levels")
	}
	for _, want := range []string{`artifacts/demo.json /properties/a: x-epack-kind "number"`, "audit is missing", "internal is missing"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	var errOut bytes.Buffer
	if code := writeCollectorManifest(io.Discard, &errOut, spec); code != 1 || !strings.Contains(errOut.String(), "audit is missing") {
		t.Errorf("--describe exit %d, stderr %q", code, errOut.String())
	}
}

func TestParseLevelsRequiresExactlyTheThreeLevels(t *testing.T) {
	cases := map[string]string{
		`{"trust": {"question": "q", "summary": "s", "access": []}, "audit": {"question": "q", "summary": "s", "access": []}, "internal": {"question": "q", "summary": "s", "access": []}, "extra": {"question": "q", "summary": "s", "access": []}}`: `"extra" is not a level`,
		`{"trust": {"question": "", "summary": "s", "access": []}, "audit": {"question": "q", "summary": "s", "access": []}, "internal": {"question": "q", "summary": "s", "access": []}}`:                                                            "trust has no question",
		`{"trust": {"question": "q", "summary": "s"}, "audit": {"question": "q", "summary": "s", "access": []}, "internal": {"question": "q", "summary": "s", "access": [""]}}`:                                                                       "trust has no access list",
		`{"trust": {"question": "q", "summary": "s", "access": [], "scopes": []}}`: "unknown field",
	}
	for raw, want := range cases {
		if _, err := ParseLevels([]byte(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseLevels(%s) = %v, want %q", raw, err, want)
		}
	}
	if _, err := ParseLevels([]byte(manifestLevels)); err != nil {
		t.Error(err)
	}
}

// TestManifestComparisonsMatchTheirFixtures compares older.json with
// newer.json in each case under testdata/manifests and expects
// changes.json. The cases are plain JSON, so another implementation of the
// comparison can be tested against them too.
func TestManifestComparisonsMatchTheirFixtures(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("testdata", "manifests", "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			older := readManifestFile(t, filepath.Join(dir, "older.json"))
			newer := readManifestFile(t, filepath.Join(dir, "newer.json"))
			changes, err := CompareManifests(older, newer)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.MarshalIndent(changes, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			path := filepath.Join(dir, "changes.json")
			if *updateManifests {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var gotV, wantV any
			if err := json.Unmarshal(got, &gotV); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(want, &wantV); err != nil {
				t.Fatal(err)
			}
			if g, w := mustJSON(t, gotV), mustJSON(t, wantV); g != w {
				t.Errorf("changes differ from %s:\n got %s\nwant %s", path, g, w)
			}
		})
	}
}

func TestComparingAManifestWithItselfFindsNothing(t *testing.T) {
	m, err := NewManifest(manifestSpec())
	if err != nil {
		t.Fatal(err)
	}
	c, err := CompareManifests(m, m)
	if err != nil || !c.Empty() {
		t.Errorf("changes = %+v, %v", c, err)
	}
}

func readManifestFile(t *testing.T, path string) CollectorManifest {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ReadManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
