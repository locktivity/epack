//go:build components

package toolcmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/catalog"
)

func runToolCatalog(t *testing.T, args ...string) string {
	t.Helper()
	cmd := NewCommand()
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(append([]string{"catalog"}, args...))
	if err := cmd.Execute(); err != nil {
		t.Fatalf("epack tool catalog %s: %v", strings.Join(args, " "), err)
	}
	return stdout.String()
}

func TestCatalogSearch_OneToolIsSingular(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	err := catalog.WriteCatalog(&catalog.Catalog{
		SchemaVersion: 1,
		Source:        catalog.CatalogSource{Registry: "test"},
		Tools:         []catalog.CatalogComponent{{Name: "policy"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		"":       "Found 1 tool in catalog:",
		"policy": `Found 1 tool matching "policy":`,
	} {
		got := runToolCatalog(t, strings.Fields("search "+args)...)
		if first := strings.SplitN(got, "\n", 2)[0]; first != want {
			t.Errorf("epack tool catalog search %s first line = %q, want %q", args, first, want)
		}
	}
}

func TestCatalogRefresh_OneToolIsSingular(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"one"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"one"`)
		_, _ = w.Write([]byte(`{"schema_version": 1, "generated_at": "", "source": {}, "tools": [{"name": "policy"}]}`))
	}))
	defer server.Close()

	args := []string{"refresh", "--url", server.URL, "--insecure-allow-http"}
	if got := runToolCatalog(t, args...); got != "Fetching catalog... updated (1 tool)\n" {
		t.Errorf("first refresh = %q", got)
	}
	if got := runToolCatalog(t, args...); got != "Fetching catalog... not modified (1 tool cached)\n" {
		t.Errorf("second refresh = %q", got)
	}
}
