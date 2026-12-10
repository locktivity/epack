package cmd

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
)

// withSourceCount rewrites the okta source in packPath to carry count, as raw
// JSON, and returns the new pack's path.
func withSourceCount(t *testing.T, packPath, count string) string {
	t.Helper()
	zr, err := zip.OpenReader(packPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = zr.Close() }()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if f.Name == "manifest.json" {
			old := `"name":"okta","version":"1.2.0"}`
			if !bytes.Contains(data, []byte(old)) {
				t.Fatalf("manifest has no %s: %s", old, data)
			}
			data = bytes.Replace(data, []byte(old), []byte(`"name":"okta","version":"1.2.0","artifacts":`+count+`}`), 1)
		}
		w, err := zw.CreateHeader(&f.FileHeader)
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
	out := filepath.Join(t.TempDir(), "count.epack")
	if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

// A count written in exponent form printed as written, 1e3, in both the
// table and --json.
func TestListSourcesLong_ExponentCountPrintsAsInteger(t *testing.T) {
	packPath := withSourceCount(t, listSourcesPack(t), "1e3")

	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})
	listLong, listFilter = true, ""
	defer func() { listLong = false }()
	if err := runListSources(nil, []string{packPath}); err != nil {
		t.Fatalf("runListSources: %v", err)
	}
	var oktaRow []string
	for _, line := range strings.Split(stdout.String(), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "okta" {
			oktaRow = fields
		}
	}
	if strings.Join(oktaRow, " ") != "okta 1.2.0 1000" {
		t.Errorf("okta row = %q, want [okta 1.2.0 1000]\n%s", oktaRow, stdout.String())
	}

	stdout.Reset()
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, JSON: true})
	if err := runListSources(nil, []string{packPath}); err != nil {
		t.Fatalf("runListSources --json: %v", err)
	}
	if !strings.Contains(stdout.String(), `"artifacts": 1000`) && !strings.Contains(stdout.String(), `"artifacts":1000`) {
		t.Errorf("--json output does not show artifacts 1000:\n%s", stdout.String())
	}
}
