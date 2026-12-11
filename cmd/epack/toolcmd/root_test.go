//go:build components

package toolcmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// newToolRootForTest mounts the tool command under a root with two of the
// real root's persistent flags.
func newToolRootForTest() (*cobra.Command, *bytes.Buffer) {
	root := &cobra.Command{Use: "epack", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().Bool("no-color", false, "disable colored output")
	root.PersistentFlags().BoolP("quiet", "q", false, "suppress non-essential output")
	root.AddCommand(NewCommand())
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	return root, &buf
}

// tool --help used to fail with: invalid tool name "--help".
func TestToolCommand_HelpFlagPrintsHelp(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		t.Run(flag, func(t *testing.T) {
			root, buf := newToolRootForTest()
			root.SetArgs([]string{"tool", flag})

			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatalf("epack tool %s: %v", flag, err)
			}
			if !strings.Contains(buf.String(), "INVOCATION STYLES") {
				t.Errorf("epack tool %s printed %q, want the tool help", flag, buf.String())
			}
		})
	}
}

// A global flag before the tool name used to be taken as the tool name.
// Flags after the name, even ones epack knows, belong to the tool.
func TestToolCommand_GlobalFlagsBeforeToolName(t *testing.T) {
	argsPath := filepath.Join(t.TempDir(), "args.txt")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--capabilities\" ]; then\n" +
		"  echo '{\"name\":\"scan\",\"version\":\"1.0.0\",\"protocol_version\":1,\"requires_pack\":false}'\n" +
		"  exit 0\n" +
		"fi\n" +
		"printf '%s\\n' \"$@\" > '" + argsPath + "'\n"

	tests := []struct {
		name    string
		args    []string
		setFlag string
	}{
		{name: "before tool", args: []string{"--no-color", "tool", "scan", "--no-color", "-h"}, setFlag: "no-color"},
		{name: "before the name", args: []string{"tool", "-q", "scan", "--no-color", "-h"}, setFlag: "quiet"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupPinnedTool(t, []byte(script))
			_ = os.Remove(argsPath)
			root, buf := newToolRootForTest()
			root.SetArgs(tt.args)

			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatalf("epack %s: %v\n%s", strings.Join(tt.args, " "), err, buf.String())
			}
			if got, _ := root.PersistentFlags().GetBool(tt.setFlag); !got {
				t.Errorf("--%s was not set on the root", tt.setFlag)
			}
			data, err := os.ReadFile(argsPath)
			if err != nil {
				t.Fatalf("the tool did not run: %v\n%s", err, buf.String())
			}
			got := strings.Fields(string(data))
			if want := []string{"--no-color", "-h"}; !reflect.DeepEqual(got, want) {
				t.Errorf("tool args = %q, want %q", got, want)
			}
		})
	}
}
