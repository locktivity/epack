package pack

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/errors"
)

const numbersTestDigest = "1111111111111111111111111111111111111111111111111111111111111111"

// integerFields names each integer field in a manifest (spec §3.2).
var integerFields = []string{"size", "sources[].artifacts", "source_packs[].artifacts"}

// manifestWithInteger returns a valid merged manifest with num written, as
// raw JSON, into the named integer field. The other integer fields hold 1.
func manifestWithInteger(field, num string) []byte {
	size, sourceCount, sourcePackCount := "1", "", "1"
	switch field {
	case "size":
		size = num
	case "sources[].artifacts":
		sourceCount = `,"artifacts":` + num
	case "source_packs[].artifacts":
		sourcePackCount = num
	}
	return []byte(`{"spec_version":"1.0","stream":"acme/prod","generated_at":"2026-01-20T12:00:00Z",` +
		`"pack_digest":"sha256:` + numbersTestDigest + `",` +
		`"sources":[{"name":"github"` + sourceCount + `}],` +
		`"artifacts":[{"type":"embedded","path":"artifacts/a.json","digest":"sha256:` + numbersTestDigest + `","size":` + size + `}],` +
		`"provenance":{"type":"merged","merged_at":"2026-01-20T12:00:00Z","source_packs":[{"stream":"acme/other",` +
		`"pack_digest":"sha256:` + numbersTestDigest + `","manifest_digest":"` + numbersTestDigest + `","artifacts":` + sourcePackCount + `}]}}`)
}

func integerFieldValue(m *Manifest, field string) string {
	switch field {
	case "size":
		return m.Artifacts[0].Size.String()
	case "sources[].artifacts":
		return m.Sources[0].Artifacts.String()
	default:
		return m.Provenance.SourcePacks[0].Artifacts.String()
	}
}

// json.Number decodes a JSON string that holds a number, so "3" parsed as 3.
// The spec types these fields as integers, and its integer vectors refuse a
// quoted number.
func TestParseManifest_QuotedIntegerRefused(t *testing.T) {
	wantMsg := map[string]string{
		"size":                     `invalid size for artifact at index 0: "3" is a string, not a number`,
		"sources[].artifacts":      `invalid artifacts for source at index 0: "3" is a string, not a number`,
		"source_packs[].artifacts": `invalid artifacts for source pack at index 0: "3" is a string, not a number`,
	}
	for _, field := range integerFields {
		t.Run(field, func(t *testing.T) {
			_, err := ParseManifest(manifestWithInteger(field, `"3"`))
			if err == nil {
				t.Fatal("ParseManifest() accepted a quoted number")
			}
			if errors.CodeOf(err) != errors.InvalidManifest {
				t.Errorf("code = %q, want %q", errors.CodeOf(err), errors.InvalidManifest)
			}
			if err.Error() != wantMsg[field] {
				t.Errorf("error = %q, want %q", err.Error(), wantMsg[field])
			}
		})
	}
}

// Spec §3.2: readers accept any JSON number that evaluates to a whole number
// in range. epack refused an exponent in size, and kept the raw form in the
// other fields, so a count written 1e3 printed as 1e3.
func TestParseManifest_ExponentIntegerAcceptedAsPlainInteger(t *testing.T) {
	for _, num := range []string{"1e3", "1E3", "1e+3", "10e2", "1000e0", "1.0e3", "1.00e3", "1000"} {
		for _, field := range integerFields {
			t.Run(num+"_in_"+field, func(t *testing.T) {
				m, err := ParseManifest(manifestWithInteger(field, num))
				if err != nil {
					t.Fatalf("ParseManifest() error = %v", err)
				}
				if got := integerFieldValue(m, field); got != "1000" {
					t.Errorf("%s = %q, want 1000", field, got)
				}
			})
		}
	}
}

func TestParseManifest_InvalidIntegerRefused(t *testing.T) {
	for _, num := range []string{"1.5", "1.25", "-1", "-100", "-0.5", "1e-1", "1e-3", "9007199254740992", "9007199254740993", "1e100"} {
		for _, field := range integerFields {
			t.Run(num+"_in_"+field, func(t *testing.T) {
				_, err := ParseManifest(manifestWithInteger(field, num))
				if err == nil {
					t.Fatalf("ParseManifest() accepted %s in %s", num, field)
				}
				if errors.CodeOf(err) != errors.InvalidManifest {
					t.Errorf("code = %q, want %q (%v)", errors.CodeOf(err), errors.InvalidManifest, err)
				}
				if !strings.Contains(err.Error(), "must be a whole number from 0 to 9007199254740991, got "+num) {
					t.Errorf("error = %q, want it to name the value and the range", err.Error())
				}
			})
		}
	}
}

// The manifest digest is JCS over the raw manifest, so it must not move for
// any manifest epack already accepted. These were computed before readers
// learned to accept exponent forms.
func TestComputeManifestDigest_PinnedForAcceptedManifests(t *testing.T) {
	built := `{"spec_version":"1.0","stream":"acme/prod","generated_at":"2026-12-10T19:24:50Z",` +
		`"pack_digest":"sha256:a7ab84b16999c41b1cb6a7ecab18694b191daf3c39e972867902cc2cb74e783f",` +
		`"sources":[{"name":"github","version":"1.0"}],` +
		`"artifacts":[{"type":"embedded","path":"artifacts/a.json","digest":"sha256:e346432021b04179518d9614f3560ccd71354a4ee101ddcb893d6959a9d6301c","size":8},` +
		`{"type":"embedded","path":"artifacts/b.json","digest":"sha256:0eee11be080964e767484aaff2d7319899629d86105bdb57e042daad40d60da5","size":14}]}`
	withCount := strings.Replace(built, `"version":"1.0"}`, `"version":"1.0","artifacts":2}`, 1)
	withExponentCount := strings.Replace(built, `"version":"1.0"}`, `"version":"1.0","artifacts":2e0}`, 1)
	// The spec's manifest-digest/known-answer.json, single_artifact.
	knownAnswer := `{"spec_version":"1.0","stream":"test/known-answer","generated_at":"2026-01-20T12:00:00Z",` +
		`"pack_digest":"sha256:abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234","sources":[],` +
		`"artifacts":[{"type":"embedded","path":"artifacts/report.json","digest":"sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef","size":123}]}`

	tests := []struct {
		name     string
		manifest string
		want     string
	}{
		{"epack build", built, "sha256:d967fabc35cae68178e52f5af4b1c18965599eb21dbc55c116841baf80b603ff"},
		{"source count", withCount, "sha256:9e86e70ea3acf6325bce53e8c154ff9bbd17aff642b88e3a960b5db09d1fd696"},
		{"source count as exponent", withExponentCount, "sha256:9e86e70ea3acf6325bce53e8c154ff9bbd17aff642b88e3a960b5db09d1fd696"},
		{"spec known answer", knownAnswer, "sha256:1592888349a6e69f152c5d862efc738d6db9c49c2d69b30fc4876d4f200655b2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseManifest([]byte(tt.manifest)); err != nil {
				t.Fatalf("ParseManifest() error = %v", err)
			}
			_, got, err := ComputeManifestDigest([]byte(tt.manifest))
			if err != nil {
				t.Fatalf("ComputeManifestDigest() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("manifest digest = %s, want %s", got, tt.want)
			}
		})
	}
}

// A size written as an exponent opens, verifies against the artifact's real
// length, and signs the same manifest digest as the plain integer.
func TestOpen_ExponentSizeVerifiesWithCanonicalDigest(t *testing.T) {
	content := []byte(`{"a":true}`) // 10 bytes
	contentDigest := computeSHA256(content)
	packDigest := HashCanonicalList([]byte("artifacts/a.json\t" + contentDigest + "\n"))
	manifest := func(size string) []byte {
		return []byte(`{"spec_version":"1.0","stream":"acme/prod","generated_at":"2026-01-20T12:00:00Z",` +
			`"pack_digest":"` + packDigest + `","sources":[{"name":"github","artifacts":1e0}],` +
			`"artifacts":[{"type":"embedded","path":"artifacts/a.json","digest":"` + contentDigest + `","size":` + size + `}]}`)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{"manifest.json": manifest("1e1"), "artifacts/a.json": content} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(t.TempDir(), "exponent.epack")
	if err := os.WriteFile(packPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	p, err := Open(packPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer func() { _ = p.Close() }()
	if err := p.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity() error = %v", err)
	}
	if got := p.Manifest().Artifacts[0].Size.String(); got != "10" {
		t.Errorf("size = %q, want 10", got)
	}
	_, plainDigest, err := ComputeManifestDigest(bytes.Replace(manifest("10"), []byte(`"artifacts":1e0`), []byte(`"artifacts":1`), 1))
	if err != nil {
		t.Fatal(err)
	}
	if p.ManifestDigest() != plainDigest {
		t.Errorf("manifest digest = %s, want %s (the same manifest with plain integers)", p.ManifestDigest(), plainDigest)
	}
}

// Spec §3.2 and R-029: a fractional mantissa that evaluates to a whole
// number, such as 1.5e3, is an integer. epack refused it.
func TestParseManifest_FractionalMantissaAcceptedAsPlainInteger(t *testing.T) {
	for _, field := range integerFields {
		for num, want := range map[string]string{"1.5e3": "1500", "1.23e2": "123", "0.5e1": "5"} {
			t.Run(field+"/"+num, func(t *testing.T) {
				m, err := ParseManifest(manifestWithInteger(field, num))
				if err != nil {
					t.Fatalf("ParseManifest = %v, want %s accepted", err, num)
				}
				if got := integerFieldValue(m, field); got != want {
					t.Errorf("%s = %s, want %s", field, got, want)
				}
			})
		}
	}
}
