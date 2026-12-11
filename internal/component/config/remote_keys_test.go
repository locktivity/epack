package config

import (
	"os"
	"path/filepath"
	"testing"
)

// A remote's verify block was parsed and never read, so it was removed.
// Load ignores keys it doesn't know, so files that still have one load.
func TestLoad_IgnoresKeysARemoteDoesNotHave(t *testing.T) {
	for name, key := range map[string]string{
		"removed verify block": "verify:\n      pack: false\n      strict: true",
		"key epack never had":  "not_a_field: true",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "epack.yaml")
			yaml := "remotes:\n  locktivity:\n    source: locktivity/epack-remote-locktivity@^0.1.0\n    target:\n      workspace: myorg\n    " + key + "\n"
			if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("Load() = %v, want the file to load", err)
			}
			if got := cfg.Remotes["locktivity"].Target.Workspace; got != "myorg" {
				t.Fatalf("remote workspace = %q, want myorg", got)
			}
		})
	}
}
