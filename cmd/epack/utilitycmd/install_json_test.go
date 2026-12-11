//go:build components

package utilitycmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/platform"
	"github.com/locktivity/epack/internal/userconfig"
	"github.com/spf13/cobra"
)

// installJSONRegistry serves viewer v1.0.0 from memory, with no Sigstore
// bundle, so only an --insecure-skip-verify install gets through.
type installJSONRegistry struct{}

func (installJSONRegistry) Name() string { return "test" }

func (installJSONRegistry) ResolveVersion(context.Context, string, string) (string, error) {
	return "v1.0.0", nil
}

func (installJSONRegistry) FetchRelease(_ context.Context, _, version string) (*sync.ReleaseInfo, error) {
	return &sync.ReleaseInfo{Version: version}, nil
}

func (installJSONRegistry) DownloadAsset(_ context.Context, _, destPath string) error {
	return os.WriteFile(destPath, []byte("#!/bin/sh\nexit 0\n"), 0o600)
}

func (installJSONRegistry) FindBinaryAsset(_ *sync.ReleaseInfo, name, _, _ string) (*sync.AssetInfo, error) {
	return &sync.AssetInfo{Name: name, URL: "https://example.invalid/" + name}, nil
}

func (installJSONRegistry) FindSigstoreBundle(*sync.ReleaseInfo, string) (*sync.AssetInfo, error) {
	return nil, errors.New("no bundle")
}

// installJSONRoot mounts both utility install commands under a root with
// the real root's --json flag, installing from installJSONRegistry.
func installJSONRoot(t *testing.T, args ...string) (root *cobra.Command, stdout, stderr *bytes.Buffer) {
	t.Helper()
	seedCatalog(t)
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	previous := newUtilitySyncer
	newUtilitySyncer = func() *userconfig.UtilitySyncer {
		return &userconfig.UtilitySyncer{Registry: installJSONRegistry{}}
	}
	t.Cleanup(func() { newUtilitySyncer = previous })

	root = &cobra.Command{Use: "epack", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().Bool("json", false, "output in JSON format")
	root.AddCommand(NewCommand())
	install := &cobra.Command{Use: "install"}
	install.AddCommand(NewInstallUtilityCommand())
	root.AddCommand(install)
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetArgs(args)
	return root, stdout, stderr
}

// utility install used to print its plain text under --json.
func TestUtilityInstall_JSONPrintsTheInstall(t *testing.T) {
	for _, command := range [][]string{{"utility", "install"}, {"install", "utility"}} {
		t.Run(strings.Join(command, " "), func(t *testing.T) {
			root, stdout, stderr := installJSONRoot(t, append(command, "viewer", "--insecure-skip-verify", "--json")...)

			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatalf("epack %s viewer --json: %v\n%s", strings.Join(command, " "), err, stderr.String())
			}
			var doc map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
				t.Fatalf("stdout is not one JSON document: %v\n%s", err, stdout.String())
			}
			var keys []string
			for key := range doc {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			if got, want := strings.Join(keys, ","), "name,path,platform,verified,version"; got != want {
				t.Errorf("keys = %s, want %s", got, want)
			}
			wantPath, _ := userconfig.UtilityInstallPath("viewer", "v1.0.0")
			if doc["name"] != "viewer" || doc["version"] != "v1.0.0" || doc["verified"] != false ||
				doc["platform"] != platform.Key(runtime.GOOS, runtime.GOARCH) || doc["path"] != wantPath {
				t.Errorf("JSON = %v, want viewer v1.0.0 at %s, unverified", doc, wantPath)
			}
			if _, err := os.Stat(wantPath); err != nil {
				t.Errorf("the utility was not installed: %v", err)
			}
			if !strings.Contains(stderr.String(), "Installing viewer...") {
				t.Errorf("stderr = %q, want the progress line", stderr.String())
			}
		})
	}
}

func TestUtilityInstall_HumanOutputUnchanged(t *testing.T) {
	root, stdout, _ := installJSONRoot(t, "utility", "install", "viewer", "--insecure-skip-verify")

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("epack utility install viewer: %v", err)
	}
	for _, want := range []string{"Installing viewer...", "Installed viewer@v1.0.0 (UNVERIFIED)", "Run with: epack utility viewer"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout = %q, want %q", stdout.String(), want)
		}
	}
}

// --dry-run has no JSON form, so it is refused under --json, as
// install <kind> --dry-run --json is.
func TestUtilityInstall_DryRunRefusesJSON(t *testing.T) {
	for _, command := range [][]string{{"utility", "install"}, {"install", "utility"}} {
		t.Run(strings.Join(command, " "), func(t *testing.T) {
			root, stdout, _ := installJSONRoot(t, append(command, "viewer", "--dry-run", "--json")...)

			err := root.ExecuteContext(context.Background())
			if err == nil || !strings.Contains(err.Error(), "--dry-run has no JSON output") {
				t.Fatalf("error = %v, want --dry-run refused under --json", err)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want nothing", stdout.String())
			}
		})
	}
}
