//go:build components

package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/catalog"
)

func catalogPluralFixture(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	err := catalog.WriteCatalog(&catalog.Catalog{
		SchemaVersion: 1,
		GeneratedAt:   "2026-12-10T00:00:00Z",
		Source:        catalog.CatalogSource{Registry: "test"},
		Collectors:    []catalog.CatalogComponent{{Name: "tls", Kind: catalog.KindCollector}},
		Tools:         []catalog.CatalogComponent{{Name: "policy", Kind: catalog.KindTool}, {Name: "ask", Kind: catalog.KindTool}},
		Utilities:     []catalog.CatalogComponent{{Name: "viewer", Kind: catalog.KindUtility}, {Name: "differ", Kind: catalog.KindUtility}},
	})
	if err != nil {
		t.Fatalf("WriteCatalog: %v", err)
	}
}

func catalogRun(t *testing.T, args ...string) string {
	t.Helper()
	cmd := newCatalogCommand()
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("epack catalog %s: %v", strings.Join(args, " "), err)
	}
	return stdout.String()
}

func TestUnifiedCatalogSearch_CountsAgreeWithTheirNouns(t *testing.T) {
	catalogPluralFixture(t)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"search", "tls"}, `Found 1 component matching "tls":`},
		{[]string{"search", "--kind", "collector"}, "Found 1 collector in catalog:"},
		{[]string{"search", "--kind", "tool"}, "Found 2 tools in catalog:"},
		{[]string{"search", "--kind", "utility"}, "Found 2 utilities in catalog:"},
		{[]string{"search", "--kind", "utility", "viewer"}, `Found 1 utility matching "viewer":`},
		{[]string{"search", "--kind", "utility", "nothing"}, `No utilities matching "nothing" found.`},
		{[]string{"search", "--kind", "remote"}, "No remotes in catalog."},
		{[]string{"search"}, "Found 5 components in catalog:"},
		{[]string{"search", "nothing"}, `No components matching "nothing" found.`},
	}
	for _, tc := range cases {
		got := catalogRun(t, tc.args...)
		if first := strings.SplitN(got, "\n", 2)[0]; first != tc.want {
			t.Errorf("epack catalog %s first line = %q, want %q", strings.Join(tc.args, " "), first, tc.want)
		}
	}
}

func TestUnifiedCatalogRefresh_CountAgreesWithItsNoun(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"one"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"one"`)
		_, _ = w.Write([]byte(`{"schema_version": 1, "generated_at": "", "source": {}, "collectors": [{"name": "tls", "kind": "collector"}]}`))
	}))
	defer server.Close()

	args := []string{"refresh", "--url", server.URL, "--insecure-allow-http"}
	if got := catalogRun(t, args...); got != "Fetching catalog... updated (1 component)\n" {
		t.Errorf("first refresh = %q", got)
	}
	if got := catalogRun(t, args...); got != "Fetching catalog... not modified (1 component cached)\n" {
		t.Errorf("second refresh = %q", got)
	}
}
