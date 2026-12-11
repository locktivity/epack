//go:build components

package remotecmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/userconfig"
)

// Every key subcommand said "as in: epack key create locktivity" when no
// remote could be chosen.
func TestKeyCommands_NoRemoteHintNamesTheSubcommand(t *testing.T) {
	for _, sub := range []string{"create", "list", "rotate"} {
		t.Run(sub, func(t *testing.T) {
			isolateHome(t)
			t.Chdir(t.TempDir())

			root, _, _ := rootCommand(NewKeyCommand(), sub)
			err := root.Execute()
			if err == nil {
				t.Fatal("expected an error with no remote to choose")
			}
			if want := "as in: epack key " + sub + " locktivity"; !strings.Contains(err.Error(), want) {
				t.Errorf("error = %q, want it to contain %q", err, want)
			}
		})
	}
}

// A project with several remotes dropped the error that said so, and then
// fell back to the remote last signed in to, or to the generic hint.
func TestKeyCommands_SeveralRemotesInTheProjectAskWhichOne(t *testing.T) {
	for _, defaultRemote := range []string{"", "prod"} {
		for _, sub := range []string{"create", "list", "rotate"} {
			t.Run(sub+"/default="+defaultRemote, func(t *testing.T) {
				isolateHome(t)
				if defaultRemote != "" {
					if err := userconfig.SetDefaultRemote(defaultRemote); err != nil {
						t.Fatalf("SetDefaultRemote: %v", err)
					}
				}
				dir := t.TempDir()
				// The adapters don't exist, so nothing can reach a real remote.
				missing := filepath.Join(dir, "no-such-adapter")
				config := "stream: test/stream\nremotes:\n" +
					"  prod:\n    binary: " + missing + "\n    adapter: prod\n" +
					"  staging:\n    binary: " + missing + "\n    adapter: staging\n"
				if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte(config), 0o644); err != nil {
					t.Fatal(err)
				}
				t.Chdir(dir)

				root, _, _ := rootCommand(NewKeyCommand(), sub)
				err := root.Execute()
				if err == nil {
					t.Fatal("expected an error naming the several remotes")
				}
				msg := err.Error()
				if !strings.Contains(msg, "several remotes (prod, staging)") {
					t.Errorf("error = %q, want it to say the project names several remotes", msg)
				}
				if want := "epack key " + sub + " prod"; !strings.Contains(msg, want) {
					t.Errorf("error = %q, want it to show %q", msg, want)
				}
				if strings.Contains(msg, "--remote") {
					t.Errorf("error = %q names --remote, which key commands don't have", msg)
				}
			})
		}
	}
}
