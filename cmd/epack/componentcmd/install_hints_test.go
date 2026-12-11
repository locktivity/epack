//go:build components

package componentcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/catalog"
	"github.com/locktivity/epack/internal/component/semver"
	"github.com/locktivity/epack/internal/testutil/testhome"
	"github.com/spf13/cobra"
)

// catalogProject writes epack.yaml with the given collectors block and a
// cached catalog with one tool, collector and remote, and moves into it.
func catalogProject(t *testing.T, collectors string) {
	t.Helper()
	testhome.Isolate(t)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := "stream: acme/prod\ncollectors:\n" + collectors
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	err = catalog.WriteCatalog(&catalog.Catalog{
		SchemaVersion: 1,
		Tools:         []catalog.CatalogComponent{{Name: "validate", Kind: "tool", RepoURL: "https://github.com/locktivity/epack-tool-validate", Latest: "v0.2.4"}},
		Collectors:    []catalog.CatalogComponent{{Name: "tls", Kind: "collector", RepoURL: "https://github.com/" + tlsSource, Latest: "v0.3.3"}},
		Remotes:       []catalog.CatalogComponent{{Name: "locktivity", Kind: "remote", RepoURL: "https://github.com/locktivity/epack-remote-locktivity", Latest: "v0.3.0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

// epack install tool used to name the deprecated `epack tool catalog`, and
// collectors and remotes got no hint at all.
func TestInstallComponent_NotFoundNamesCatalogSearchForEveryKind(t *testing.T) {
	for _, tc := range []struct {
		cmd  func() *cobra.Command
		kind string
	}{
		{newInstallToolCommand, "tool"},
		{newInstallCollectorCommand, "collector"},
		{newInstallRemoteCommand, "remote"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			catalogProject(t, "  tls:\n    source: "+tlsSource+"@^0.3\n")

			_, err := execute(t, tc.cmd(), "nosuchthing", "--no-refresh")

			if err == nil {
				t.Fatalf("install %s nosuchthing succeeded", tc.kind)
			}
			want := "Try: epack catalog search --kind " + tc.kind + " nosuchthing"
			if !strings.Contains(err.Error(), want) {
				t.Errorf("install %s nosuchthing error = %q, want %q", tc.kind, err, want)
			}
			if strings.Contains(err.Error(), "epack tool catalog") {
				t.Errorf("install %s nosuchthing error names the deprecated epack tool catalog: %q", tc.kind, err)
			}
		})
	}
}

// For an exact pin, epack install said "To update: epack update tls", and
// update never moves an exact pin.
func TestInstallComponent_ExactPinSaysHowToWidenIt(t *testing.T) {
	catalogProject(t, "  tls:\n    source: "+tlsSource+"@v0.3.2\n")

	stdout := mustExecute(t, newInstallCollectorCommand(), "tls", "--no-refresh")

	want := "tls is pinned to v0.3.2 in epack.yaml. Change it to a range such as @^0.3, then run epack update tls"
	if !strings.Contains(stdout, want) {
		t.Errorf("install collector tls with an exact pin should say %q:\n%s", want, stdout)
	}
	if strings.Contains(stdout, "To update: epack update tls") {
		t.Errorf("install collector tls with an exact pin still says update moves it:\n%s", stdout)
	}
}

func TestInstallComponent_RangeKeepsTheUpdateHint(t *testing.T) {
	catalogProject(t, "  tls:\n    source: "+tlsSource+"@^0.3\n")

	stdout := mustExecute(t, newInstallCollectorCommand(), "tls", "--no-refresh")

	if !strings.Contains(stdout, "To update: epack update tls") {
		t.Errorf("install collector tls with a range should say how to update:\n%s", stdout)
	}
	if strings.Contains(stdout, "not applied") || strings.Contains(stdout, "pinned") {
		t.Errorf("install collector tls with a range and no @version says too much:\n%s", stdout)
	}
}

// epack install collector tls@v0.3.3 on an installed tls said only that it
// was installed, and left the version asked for unapplied without a word.
func TestInstallComponent_SaysWhenTheRequestedVersionWasNotApplied(t *testing.T) {
	for _, configured := range []string{"v0.3.2", "^0.3"} {
		t.Run(configured, func(t *testing.T) {
			catalogProject(t, "  tls:\n    source: "+tlsSource+"@"+configured+"\n")

			stdout := mustExecute(t, newInstallCollectorCommand(), "tls@v0.3.3", "--no-refresh")

			if !strings.Contains(stdout, "tls@v0.3.3 was not applied") {
				t.Errorf("install collector tls@v0.3.3 should say the version wasn't applied:\n%s", stdout)
			}
			if !strings.Contains(stdout, tlsSource+"@"+configured) {
				t.Errorf("install collector tls@v0.3.3 should show the configured source:\n%s", stdout)
			}
			if strings.Contains(stdout, "To update: epack update tls") {
				t.Errorf("update doesn't apply the requested version, but the hint says to run it alone:\n%s", stdout)
			}
		})
	}
}

func TestInstallComponent_RequestMatchingTheConfigIsNotReported(t *testing.T) {
	catalogProject(t, "  tls:\n    source: "+tlsSource+"@^0.3\n")

	stdout := mustExecute(t, newInstallCollectorCommand(), "tls@^0.3", "--no-refresh")

	if strings.Contains(stdout, "not applied") {
		t.Errorf("install collector tls@^0.3 matches epack.yaml but says it wasn't applied:\n%s", stdout)
	}
}

func TestSuggestedRange(t *testing.T) {
	for pin, want := range map[string]string{
		"v0.3.2": "^0.3",
		"0.3.2":  "^0.3",
		"v1.4.0": "^1.4",
		"v0.0.7": "~0.0",
	} {
		c, err := semver.ParseConstraint(pin)
		if err != nil {
			t.Fatal(err)
		}
		if got := suggestedRange(c); got != want {
			t.Errorf("suggestedRange(%q) = %q, want %q", pin, got, want)
		}
	}
}
