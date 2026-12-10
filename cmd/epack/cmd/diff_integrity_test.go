package cmd

import (
	"archive/zip"
	"bytes"
	stderrors "errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack"
)

// tamperPackArtifact copies a pack, replacing one artifact's bytes and
// leaving manifest.json as it was.
func tamperPackArtifact(t *testing.T, packPath, artifactPath string, content []byte) string {
	t.Helper()
	zr, err := zip.OpenReader(packPath)
	if err != nil {
		t.Fatalf("open %s: %v", packPath, err)
	}
	defer func() { _ = zr.Close() }()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open entry %s: %v", f.Name, err)
		}
		var data bytes.Buffer
		if _, err := data.ReadFrom(rc); err != nil {
			t.Fatalf("read entry %s: %v", f.Name, err)
		}
		_ = rc.Close()
		w, err := zw.Create(f.Name)
		if err != nil {
			t.Fatalf("create entry %s: %v", f.Name, err)
		}
		if f.Name == artifactPath {
			_, _ = w.Write(content)
		} else {
			_, _ = w.Write(data.Bytes())
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	tampered := filepath.Join(t.TempDir(), "tampered.epack")
	if err := os.WriteFile(tampered, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write tampered pack: %v", err)
	}
	return tampered
}

func diffIntegrityFixtures(t *testing.T) (good, tampered string) {
	t.Helper()
	good = createTestPack(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json":   []byte(`{"users": 12}`),
		"artifacts/github.json": []byte(`{"repos": 4}`),
	})
	tampered = tamperPackArtifact(t, good, "artifacts/okta.json", []byte(`{"users": 13}`))
	return good, tampered
}

// epack diff used to compare manifests only, so a pack whose artifact bytes
// no longer matched its manifest was reported as identical to the original.
func TestDiff_RefusesPackThatFailsIntegrity(t *testing.T) {
	good, tampered := diffIntegrityFixtures(t)

	tests := []struct {
		name     string
		args     []string
		artifact string
		json     bool
	}{
		{name: "summary, tampered second", args: []string{good, tampered}},
		{name: "summary, tampered first", args: []string{tampered, good}},
		{name: "summary json", args: []string{good, tampered}, json: true},
		{name: "artifact", args: []string{good, tampered}, artifact: "artifacts/okta.json"},
		{name: "untouched artifact", args: []string{good, tampered}, artifact: "artifacts/github.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout bytes.Buffer
			out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, JSON: tt.json})
			diffArtifact = tt.artifact
			diffContext = 3
			defer func() { diffArtifact = "" }()

			err := runDiff(nil, tt.args)
			if err == nil {
				t.Fatalf("runDiff() succeeded, output:\n%s", stdout.String())
			}
			msg := err.Error()
			if !strings.Contains(msg, tampered) || !strings.Contains(msg, "epack verify") {
				t.Errorf("error = %q, want it to name %s and suggest epack verify", msg, tampered)
			}
			var e *errors.Error
			if !stderrors.As(err, &e) || e.ExitCode() == 0 {
				t.Errorf("error %v has no nonzero exit code", err)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want nothing printed", stdout.String())
			}
		})
	}
}

// diff --artifact used to print the header and an empty body, then exit 0,
// when diff.Content reported an integrity error.
func TestDiffSingleArtifact_IntegrityErrorFails(t *testing.T) {
	good, tampered := diffIntegrityFixtures(t)
	p1, err := pack.Open(good)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = p1.Close() }()
	p2, err := pack.Open(tampered)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = p2.Close() }()

	var stdout bytes.Buffer
	w := output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})
	err = diffSingleArtifact(w, p1, p2, good, tampered, "artifacts/okta.json")
	if err == nil {
		t.Fatalf("diffSingleArtifact() succeeded, output:\n%s", stdout.String())
	}
	if code := errors.CodeOf(err); code != errors.DigestMismatch {
		t.Errorf("error code = %q, want %q", code, errors.DigestMismatch)
	}
	if !strings.Contains(err.Error(), tampered) {
		t.Errorf("error = %q, want it to name %s", err, tampered)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want no header before the error", stdout.String())
	}
}
