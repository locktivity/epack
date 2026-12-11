//go:build components

package remotecmd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// writeWhoamiRemotes writes a project with one mock adapter per remote,
// each answering whoami as signed in or not, and changes into it.
func writeWhoamiRemotes(t *testing.T, signedIn map[string]bool) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script adapters are not available on Windows")
	}
	isolateHome(t)
	projectDir := t.TempDir()
	names := make([]string, 0, len(signedIn))
	for name := range signedIn {
		names = append(names, name)
	}
	sort.Strings(names)

	var config, lock strings.Builder
	config.WriteString("stream: test/stream\nremotes:\n")
	lock.WriteString("schema_version: 1\nremotes:\n")
	for _, name := range names {
		identity := `{"authenticated":false}`
		if signedIn[name] {
			identity = `{"authenticated":true,"subject":"` + name + `@example.com"}`
		}
		script := `#!/bin/sh
case "$1" in
  --capabilities)
    echo '{"name":"` + name + `","kind":"remote_adapter","deploy_protocol_version":1,"version":"1.0.0","features":{"prepare_finalize":true,"whoami":true}}'
    ;;
  auth.whoami)
    echo '{"ok":true,"type":"auth.whoami.result","identity":` + identity + `}'
    ;;
  *)
    echo '{"ok":false,"error":{"code":"unknown_command"}}'
    exit 1
    ;;
esac
`
		adapterPath := filepath.Join(projectDir, name+"-adapter")
		if err := os.WriteFile(adapterPath, []byte(script), 0o755); err != nil {
			t.Fatalf("writing adapter: %v", err)
		}
		sum := sha256.Sum256([]byte(script))
		fmt.Fprintf(&config, "  %s:\n    binary: %s\n    adapter: %s\n", name, adapterPath, name)
		fmt.Fprintf(&lock, "  %s:\n    kind: external\n    platforms:\n      %s/%s:\n        digest: sha256:%s\n", name, runtime.GOOS, runtime.GOARCH, hex.EncodeToString(sum[:]))
	}
	if err := os.WriteFile(filepath.Join(projectDir, "epack.yaml"), []byte(config.String()), 0o644); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "epack.lock.yaml"), []byte(lock.String()), 0o644); err != nil {
		t.Fatalf("writing lockfile: %v", err)
	}
	t.Chdir(projectDir)
}

// whoami told a signed-out user to run 'epack push', which needs a pack and
// doesn't sign in.
func TestRunWhoami_SignedOutPointsAtRemoteLogin(t *testing.T) {
	writeWhoamiRemotes(t, map[string]bool{"staging": false})

	cmd, stdout, stderr := rootCommand(newWhoamiCommand(), "staging")
	if err := cmd.Execute(); err != nil {
		t.Fatalf("whoami: %v\nstderr: %s", err, stderr.String())
	}
	got := stdout.String()
	if !strings.Contains(got, "epack remote login staging") {
		t.Errorf("output does not name epack remote login staging:\n%s", got)
	}
	if strings.Contains(got, "epack push") {
		t.Errorf("output still names epack push:\n%s", got)
	}
}

// With several remotes, whoami listed the signed-out ones and said nothing
// about how to sign in.
func TestRunWhoami_SeveralRemotesHintAtRemoteLogin(t *testing.T) {
	tests := []struct {
		name     string
		signedIn map[string]bool
		want     string
	}{
		{name: "one signed out", signedIn: map[string]bool{"prod": true, "staging": false}, want: "epack remote login staging\n"},
		{name: "several signed out", signedIn: map[string]bool{"prod": false, "staging": false}, want: "epack remote login <remote>\n"},
		{name: "all signed in", signedIn: map[string]bool{"prod": true, "staging": true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeWhoamiRemotes(t, tt.signedIn)

			cmd, stdout, stderr := rootCommand(newWhoamiCommand())
			if err := cmd.Execute(); err != nil {
				t.Fatalf("whoami: %v\nstderr: %s", err, stderr.String())
			}
			got := stdout.String()
			if !strings.Contains(got, "Authentication Status") {
				t.Fatalf("expected the several-remotes listing:\n%s", got)
			}
			if tt.want == "" {
				if strings.Contains(got, "remote login") {
					t.Errorf("hint printed with every remote signed in:\n%s", got)
				}
				return
			}
			if strings.Count(got, "remote login") != 1 || !strings.Contains(got, tt.want) {
				t.Errorf("want one hint line ending %q, got:\n%s", tt.want, got)
			}
		})
	}
}
