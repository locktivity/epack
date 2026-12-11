//go:build components

package collectorcmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/exitmap"
	"github.com/spf13/cobra"
)

func newCollectorRootForTest(args ...string) (*cobra.Command, *bytes.Buffer) {
	root := &cobra.Command{Use: "epack", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(NewCommand())
	root.AddCommand(&cobra.Command{Use: "lock", Run: func(*cobra.Command, []string) {}})
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs(args)
	return root, &buf
}

// epack collector lock used to print the group help and exit 0, so a script
// that followed the old hints "succeeded" without locking anything.
func TestCollectorCommand_RefusesUnknownSubcommand(t *testing.T) {
	root, _ := newCollectorRootForTest("collector", "lock")

	err := root.Execute()
	if err == nil {
		t.Fatal("epack collector lock succeeded, want an unknown command error")
	}
	msg, code := exitmap.ToExit(err)
	if code == 0 {
		t.Errorf("exit = 0, want nonzero")
	}
	if !strings.HasPrefix(msg, `unknown command "lock" for "epack collector"`) {
		t.Errorf("error = %q, want cobra's unknown command message", msg)
	}
	if !strings.Contains(msg, "\tepack lock") {
		t.Errorf("error = %q, want it to suggest epack lock", msg)
	}
}

func TestCollectorCommand_BarePrintsHelp(t *testing.T) {
	for _, args := range [][]string{{"collector"}, {"collector", "help"}} {
		root, buf := newCollectorRootForTest(args...)

		if err := root.Execute(); err != nil {
			t.Fatalf("epack %s: %v", strings.Join(args, " "), err)
		}
		if !strings.Contains(buf.String(), "epack collector run") {
			t.Errorf("epack %s output = %q, want the collector group help", strings.Join(args, " "), buf.String())
		}
	}
}
