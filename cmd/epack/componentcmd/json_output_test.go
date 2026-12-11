//go:build components

package componentcmd

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/testutil/testhome"
	"github.com/spf13/cobra"
)

// externalCollectorProject writes an epack.yaml with one external collector,
// which lock and sync handle without the network, and moves into it, since
// the lockfile is only saved inside the working directory.
func externalCollectorProject(t *testing.T) {
	t.Helper()
	testhome.Isolate(t)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "fake-collector")
	if err := os.WriteFile(binary, []byte("not run\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	config := "stream: acme/prod\ncollectors:\n  fake:\n    binary: " + binary + "\n"
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
}

// runJSON runs the command with --json and returns its stdout, which must be
// one JSON document.
func runJSON(t *testing.T, cmd *cobra.Command, args ...string) map[string]json.RawMessage {
	t.Helper()
	cmd.Flags().Bool("json", false, "")
	cmd.SetArgs(append(args, "--json"))
	var err error
	stdout := captureStdout(t, func() { err = cmd.Execute() })
	if err != nil {
		t.Fatalf("%s: %v\nstdout: %s", cmd.Name(), err, stdout)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("%s --json stdout is not one JSON document: %v\n%s", cmd.Name(), err, stdout)
	}
	return doc
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	done := make(chan string)
	go func() {
		data, _ := io.ReadAll(reader)
		done <- string(data)
	}()
	defer func() { os.Stdout = previous }()
	fn()
	_ = writer.Close()
	return <-done
}

// keysOf returns the keys of each object in the JSON array.
func keysOf(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("not an array of objects: %s", raw)
	}
	if len(items) == 0 {
		t.Fatalf("empty array: %s", raw)
	}
	var keys []string
	for key := range items[0] {
		keys = append(keys, key)
	}
	return keys
}

func wantKeys(t *testing.T, label string, got []string, want ...string) {
	t.Helper()
	have := map[string]bool{}
	for _, key := range got {
		have[key] = true
	}
	for _, key := range want {
		if !have[key] {
			t.Errorf("%s keys = %v, want %q", label, got, key)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%s keys = %v, want exactly %v", label, got, want)
	}
}

var (
	lockKeys = []string{"name", "kind", "version", "platforms", "is_new", "updated", "removed", "kept"}
	syncKeys = []string{"name", "kind", "version", "platform", "installed", "verified", "skipped"}
)

// With --json, stdout used to start with "Locking dependencies..." and
// carry Go field names, so jq and json.load failed.
func TestLockSyncUpdateJSONIsOneDocumentWithSnakeCaseKeys(t *testing.T) {
	externalCollectorProject(t)

	locked := runJSON(t, newLockCommand())
	wantKeys(t, "locked", keysOf(t, locked["locked"]), lockKeys...)

	synced := runJSON(t, newSyncCommand())
	wantKeys(t, "synced", keysOf(t, synced["synced"]), syncKeys...)

	updated := runJSON(t, newUpdateCommand())
	wantKeys(t, "updated", keysOf(t, updated["updated"]), lockKeys...)
}

// install never checked --json and printed only text.
func TestInstallJSONListsLockedAndSynced(t *testing.T) {
	externalCollectorProject(t)
	runJSON(t, newLockCommand())

	for _, args := range [][]string{nil, {"--frozen"}} {
		doc := runJSON(t, newInstallCommand(), args...)
		if string(doc["locked"]) != "[]" {
			t.Errorf("install %v locked = %s, want []", args, doc["locked"])
		}
		wantKeys(t, "synced", keysOf(t, doc["synced"]), syncKeys...)
	}
}

func TestInstallComponentDryRunRefusesJSON(t *testing.T) {
	externalCollectorProject(t)
	cmd := newInstallCollectorCommand()
	cmd.Flags().Bool("json", false, "")
	cmd.SetArgs([]string{"tls", "--dry-run", "--json", "--no-refresh"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	var err error
	stdout := captureStdout(t, func() { err = cmd.Execute() })
	if err == nil || !strings.Contains(err.Error(), "--dry-run") {
		t.Fatalf("install collector --dry-run --json error = %v, stdout = %q", err, stdout)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing", stdout)
	}
}
