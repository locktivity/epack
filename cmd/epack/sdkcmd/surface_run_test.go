//go:build components

package sdkcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// surfaceModule writes a collector module with the given files beneath a
// new directory and returns its root.
func surfaceModule(t *testing.T, files map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files["go.mod"] = "module example.com/epack-collector-acme\n\ngo 1.22\n"
	for rel, body := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// runSurfaceCommand runs epack sdk surface and returns what it printed,
// which goes to os.Stdout rather than the command's writer.
func runSurfaceCommand(t *testing.T, args ...string) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	printed := make(chan string)
	go func() {
		data, _ := io.ReadAll(r)
		printed <- string(data)
	}()
	cmd := newSurfaceCommand()
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	runErr := cmd.Execute()
	_ = w.Close()
	os.Stdout = stdout
	return <-printed, runErr
}

const surfaceRecording = `{"name": "basic", "responses": [{"operation": "acme.a", "method": "GET", "url": "https://api.acme.test/a"}]}`

func TestSurface_OneOfEachCountIsSingular(t *testing.T) {
	root := surfaceModule(t, map[string]string{
		"one.json": `{"openapi": "3.0.0", "paths": {"/b": {"get": {"operationId": "b"}}, "/c": {"get": {"operationId": "c"}}, "/d": {"get": {"operationId": "d"}}, "/e": {"get": {"operationId": "e"}}}}`,
		"two.json": `{"openapi": "3.0.0", "paths": {"/a": {"get": {"operationId": "a"}}}}`,
		"docs/surface.yaml": `vendor: Acme
specs:
  - name: One
    file: one.json
  - name: Two
    file: two.json
not_collected:
  - title: Bees
    says: The collector does not read bees.
    operations: [b]
irrelevant:
  - title: Cees
    reason: Cees are cosmetic.
    operations: [c]
reads:
  - operations: [d]
    collector: acme.d
    when: the tenant has a d
`,
		"internal/collector/testdata/recordings/basic.json": surfaceRecording,
	})

	printed, err := runSurfaceCommand(t, "--write", "--check", root)
	if err == nil || err.Error() != "the surface check found 1 problem" {
		t.Errorf("error = %v, want the surface check found 1 problem", err)
	}
	printed = regexp.MustCompile(` +`).ReplaceAllString(printed, " ")
	for _, want := range []string{
		"Two: 1 operation\n",
		"Recorded requests: 1, from 1 collector operation\n",
		"Exercised: 1 operation\n",
		"Not collected: 1 operation in 1 item\n",
		"Irrelevant: 1 operation in 1 item\n",
		"Read, but no recording holds the call: 1 operation\n",
		"No verdict: 1 operation\n",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("output lacks %q:\n%s", want, printed)
		}
	}
	reference, err := os.ReadFile(filepath.Join(root, "docs", "coverage.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reference), "| Not collected | 1, in 1 item |") {
		t.Errorf("coverage reference lacks the singular item count:\n%s", reference)
	}
}

func TestSurfaceVerbose_SaysWhenItUsesTheCachedDescription(t *testing.T) {
	description := `{"openapi": "3.0.0", "paths": {"/a": {"get": {"operationId": "a"}}}}`
	sum := sha256.Sum256([]byte(description))
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(description))
	}))
	defer server.Close()
	cache, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CACHE_HOME", cache)
	root := surfaceModule(t, map[string]string{
		"docs/surface.yaml": "vendor: Acme\nspec:\n  name: Acme API\n  url: " + server.URL + "/openapi.json\n  sha256: " + hex.EncodeToString(sum[:]) + "\n",
		"internal/collector/testdata/recordings/basic.json": surfaceRecording,
	})

	printed, err := runSurfaceCommand(t, "-v", root)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 || !strings.Contains(printed, "Fetched Acme API to ") {
		t.Errorf("first run: %d requests, output:\n%s", hits, printed)
	}

	printed, err = runSurfaceCommand(t, "-v", root)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Errorf("second run made %d requests in all, want the cached copy used", hits)
	}
	if strings.Contains(printed, "Fetched") || !strings.Contains(printed, "Using the cached Acme API at ") {
		t.Errorf("second run output:\n%s", printed)
	}
}
