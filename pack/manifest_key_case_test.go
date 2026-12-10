package pack

import (
	"strings"
	"testing"
)

// encoding/json matched keys regardless of case, so a manifest holding both
// "size" and "Size", or "PATH" in place of "path", verified. A reader that
// follows the spec refuses both as unknown fields, and epack read whichever
// value came last.
func TestParseManifest_KeyNamesMatchExactly(t *testing.T) {
	base := string(manifestWithInteger("size", "1"))
	if _, err := ParseManifest([]byte(base)); err != nil {
		t.Fatalf("base manifest: %v", err)
	}
	tests := []struct {
		name, old, new, wantField string
	}{
		{"second size in another case", `"size":1}`, `"size":9,"Size":1}`, `"Size"`},
		{"path in upper case", `"path":"artifacts/a.json"`, `"PATH":"artifacts/a.json"`, `"PATH"`},
		{"top-level field in another case", `"stream":"acme/prod"`, `"Stream":"acme/prod"`, `"Stream"`},
		{"second top-level field in another case", `"stream":"acme/prod"`, `"stream":"acme/prod","STREAM":"acme/other"`, `"STREAM"`},
		{"nested provenance field in another case", `"source_packs":[`, `"Source_Packs":[`, `"Source_Packs"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(base, tt.old) {
				t.Fatalf("base manifest lacks %s", tt.old)
			}
			m, err := ParseManifest([]byte(strings.Replace(base, tt.old, tt.new, 1)))
			if err == nil {
				t.Fatalf("ParseManifest accepted the manifest; stream %q", m.Stream)
			}
			if !strings.Contains(err.Error(), "unknown field "+tt.wantField) {
				t.Errorf("error = %v, want it to name the field %s", err, tt.wantField)
			}
		})
	}
}

// Canonicalization turned invalid UTF-8 into U+FFFD, so two manifests that
// differed only in invalid bytes had the same manifest digest.
func TestParseManifest_InvalidUTF8Refused(t *testing.T) {
	base := string(manifestWithInteger("size", "1"))
	_, err := ParseManifest([]byte(strings.Replace(base, `"acme/prod"`, "\"acme/pr\xffod\"", 1)))
	if err == nil {
		t.Fatal("ParseManifest accepted a manifest holding invalid UTF-8")
	}
	if !strings.Contains(err.Error(), "invalid UTF-8") {
		t.Errorf("error = %v, want it to say invalid UTF-8", err)
	}
}
