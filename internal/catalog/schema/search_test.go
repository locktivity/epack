package schema

import (
	"testing"

	"github.com/locktivity/epack/internal/componenttypes"
)

// epack catalog search --kind collector --json used to print
// "kind": "" for each result, since the registry's catalog leaves kind out
// of entries in its collectors array.
func TestSearchWithOptions_ResultsCarryTheirKind(t *testing.T) {
	cat := &Catalog{
		Tools:      []CatalogComponent{{Name: "validate"}},
		Collectors: []CatalogComponent{{Name: "okta"}, {Name: "tls"}},
		Remotes:    []CatalogComponent{{Name: "locktivity"}},
	}
	for _, kind := range []componenttypes.ComponentKind{componenttypes.KindCollector, componenttypes.KindTool, componenttypes.KindRemote} {
		results := cat.SearchWithOptions("", SearchOptions{Kind: kind})
		if len(results) == 0 {
			t.Fatalf("no %s results", kind)
		}
		for _, r := range results {
			if r.Component.Kind != kind {
				t.Errorf("%s %q has kind %q", kind, r.Component.Name, r.Component.Kind)
			}
		}
	}
	for _, r := range cat.SearchAll("") {
		if r.Component.Kind == "" {
			t.Errorf("SearchAll result %q has no kind", r.Component.Name)
		}
	}
	if cat.Collectors[0].Kind != "" {
		t.Error("searching changed the catalog's own entries")
	}
}
