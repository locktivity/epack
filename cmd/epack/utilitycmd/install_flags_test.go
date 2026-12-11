//go:build components

package utilitycmd

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/catalog"
)

// seedCatalog caches a catalog that lists the utility viewer, under a fresh
// HOME, so install finds it without the network.
func seedCatalog(t *testing.T) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("EPACK_STRICT_PRODUCTION", "")
	if err := catalog.WriteCatalog(&catalog.Catalog{
		SchemaVersion: 1,
		GeneratedAt:   "2026-12-10T00:00:00Z",
		Source:        catalog.CatalogSource{Registry: "test"},
		Utilities: []catalog.CatalogComponent{
			{Name: "viewer", RepoURL: "https://github.com/example/epack-utility-viewer", Latest: "v1.0.0"},
		},
	}); err != nil {
		t.Fatal(err)
	}
}

// --insecure-trust-on-first skips Sigstore exactly as --insecure-skip-verify
// does, so it is deprecated in favor of that flag.
func TestInstallCommand_TrustOnFirstIsDeprecated(t *testing.T) {
	seedCatalog(t)
	root, _, out := newUtilityRootForTest()
	root.SetArgs([]string{"utility", "install", "viewer", "--insecure-trust-on-first", "--dry-run"})

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("epack utility install --insecure-trust-on-first --dry-run: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "--insecure-trust-on-first has been deprecated, use --insecure-skip-verify") {
		t.Errorf("output = %q, want a deprecation notice that names --insecure-skip-verify", out.String())
	}
	if !insecureTrustOnFirst {
		t.Error("the deprecated flag stopped working")
	}
	for _, install := range []string{newInstallCommand().Flags().Lookup("insecure-trust-on-first").Deprecated, NewInstallUtilityCommand().Flags().Lookup("insecure-trust-on-first").Deprecated} {
		if install == "" {
			t.Error("--insecure-trust-on-first isn't marked deprecated on every install command")
		}
	}
}

// The examples used to name viewer and exporter, which the catalog doesn't
// publish.
func TestUtilityHelp_UsesAPlaceholderName(t *testing.T) {
	helps := map[string]string{
		"utility":         NewCommand().Long,
		"utility install": newInstallCommand().Long,
		"install utility": NewInstallUtilityCommand().Long,
		"utility remove":  newRemoveCommand().Long,
	}
	for command, long := range helps {
		for _, unpublished := range []string{"viewer", "exporter"} {
			if strings.Contains(long, unpublished) {
				t.Errorf("epack %s help names the unpublished utility %q", command, unpublished)
			}
		}
		if !strings.Contains(long, "<name>") {
			t.Errorf("epack %s help has no <name> placeholder", command)
		}
	}
}
