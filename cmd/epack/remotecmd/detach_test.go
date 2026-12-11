//go:build components

package remotecmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// detachChildEnv makes this test binary stand in for the epack binary that
// push --detach and pull --detach start, and print the arguments it got.
const (
	detachChildEnv  = "EPACK_REMOTECMD_TEST_DETACH_CHILD"
	detachChildDone = "detached child done"
)

func TestMain(m *testing.M) {
	if os.Getenv(detachChildEnv) == "1" && len(os.Args) > 1 && (os.Args[1] == "push" || os.Args[1] == "pull") {
		for _, arg := range os.Args[1:] {
			fmt.Println(arg)
		}
		fmt.Println(detachChildDone)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// The detached child's arguments used to be rebuilt from a fixed list, so
// any flag missing from the list, such as --insecure-allow-unpinned or the
// global flags, was dropped. Every flag the command has must reach the child.
func TestDetach_ForwardsEveryFlag(t *testing.T) {
	tests := []struct {
		name       string
		newCommand func() *cobra.Command
		positional []string
	}{
		{name: "push", newCommand: newPushCommand, positional: []string{"locktivity", "evidence.epack"}},
		{name: "pull", newCommand: newPullCommand, positional: []string{"locktivity"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			t.Setenv(detachChildEnv, "1")
			t.Cleanup(func() { tt.newCommand() })
			if err := os.WriteFile("evidence.epack", []byte("pack"), 0o600); err != nil {
				t.Fatalf("write pack: %v", err)
			}

			cmd := tt.newCommand()
			root, _, stderr := rootCommand(cmd)
			args := append([]string{cmd.Name()}, tt.positional...)
			var want []string
			addFlag := func(f *pflag.Flag) {
				switch f.Name {
				case "detach", "dry-run", "help":
					return
				}
				want = append(want, f.Name)
				if f.Value.Type() == "bool" {
					args = append(args, "--"+f.Name)
				} else {
					args = append(args, "--"+f.Name+"=v-"+f.Name)
				}
			}
			cmd.Flags().VisitAll(addFlag)
			root.PersistentFlags().VisitAll(addFlag)
			root.SetArgs(append(args, "--detach"))

			if err := root.Execute(); err != nil {
				t.Fatalf("%s --detach: %v\n%s", tt.name, err, stderr.String())
			}
			childArgs := waitForDetachedChild(t, dir)
			for _, name := range want {
				if !hasFlag(childArgs, name) {
					t.Errorf("detached child is missing --%s; it got %q", name, childArgs)
				}
			}
			if hasFlag(childArgs, "detach") {
				t.Errorf("detached child got --detach: %q", childArgs)
			}
		})
	}
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == "--"+name || strings.HasPrefix(arg, "--"+name+"=") {
			return true
		}
	}
	return false
}

// waitForDetachedChild returns the arguments the detached child printed to
// its job log.
func waitForDetachedChild(t *testing.T, dir string) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		logs, _ := filepath.Glob(filepath.Join(dir, ".epack", "jobs", "*.log"))
		if len(logs) == 1 {
			data, _ := os.ReadFile(logs[0])
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if lines[len(lines)-1] == detachChildDone {
				return lines[:len(lines)-1]
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("detached child did not finish; logs %v", logs)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
