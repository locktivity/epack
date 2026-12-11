//go:build components

package utilitycmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/testutil/testhome"
	"github.com/locktivity/epack/internal/userconfig"
)

func runUtilityList(t *testing.T, args ...string) string {
	t.Helper()
	var stdout bytes.Buffer
	cmd := newListCommand()
	cmd.SetArgs(args)
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("utility list %v: %v", args, err)
	}
	return stdout.String()
}

type utilityListJSON struct {
	Utilities []struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		Source   string `json:"source"`
		Verified bool   `json:"verified"`
	} `json:"utilities"`
}

// utility list --json printed the plain-text hint when nothing was
// installed, and the hint named a source argument install doesn't take.
func TestUtilityList_Empty(t *testing.T) {
	testhome.Isolate(t)

	got := runUtilityList(t, "--json")
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatalf("--json output is not JSON: %v\n%s", err, got)
	}
	if string(doc["utilities"]) != "[]" {
		t.Errorf("utilities = %s, want []", doc["utilities"])
	}

	text := runUtilityList(t)
	if !strings.Contains(text, "Install with: epack utility install <name>\n") {
		t.Errorf("empty hint = %q", text)
	}
}

func TestUtilityList_JSON(t *testing.T) {
	home := testhome.Isolate(t)
	lock := "schema_version: 1\nutilities:\n  viewer:\n    source: \"locktivity/epack-utility-viewer\"\n    version: v1.0.0\n    verification:\n      status: verified\n    platforms: {}\n"
	if err := os.MkdirAll(filepath.Join(home, userconfig.DirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, userconfig.DirName, userconfig.UtilitiesLockFile), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}

	got := runUtilityList(t, "--json")
	var doc utilityListJSON
	if err := json.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatalf("--json output is not JSON: %v\n%s", err, got)
	}
	if len(doc.Utilities) != 1 {
		t.Fatalf("utilities = %+v", doc.Utilities)
	}
	u := doc.Utilities[0]
	if u.Name != "viewer" || u.Version != "v1.0.0" || u.Source != "locktivity/epack-utility-viewer" || !u.Verified {
		t.Errorf("utility = %+v", u)
	}
}
