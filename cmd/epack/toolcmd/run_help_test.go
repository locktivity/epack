//go:build components

package toolcmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/locktivity/epack/pack/builder"
	"github.com/spf13/cobra"
)

// runHelpArgsRecorder sets up the pinned tool scan, which writes its
// arguments, one per line, to the returned file.
func runHelpArgsRecorder(t *testing.T, requiresPack bool) string {
	t.Helper()
	argsPath := filepath.Join(t.TempDir(), "args.txt")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--capabilities\" ]; then\n" +
		"  echo '{\"name\":\"scan\",\"version\":\"1.0.0\",\"protocol_version\":1,\"requires_pack\":" + strconv.FormatBool(requiresPack) + "}'\n" +
		"  exit 0\n" +
		"fi\n" +
		"printf '%s\\n' \"$@\" > '" + argsPath + "'\n"
	setupPinnedTool(t, []byte(script))
	return argsPath
}

// runHelpRoot mounts scan as a top-level command, as epack does for a tool
// configured in epack.yaml.
func runHelpRoot(args ...string) (*cobra.Command, *bytes.Buffer) {
	root := &cobra.Command{Use: "epack", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().Bool("no-color", false, "disable colored output")
	root.AddCommand(NewRunCommand("scan", "Run the scan tool"))
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs(args)
	return root, &buf
}

// epack <tool> --help used to run the tool with --help, so a tool that
// doesn't handle it failed or did something else.
func TestRunCommand_HelpFlagPrintsWrapperHelp(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		t.Run(flag, func(t *testing.T) {
			argsPath := runHelpArgsRecorder(t, false)
			root, buf := runHelpRoot("scan", flag)

			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatalf("epack scan %s: %v\n%s", flag, err, buf.String())
			}
			if _, err := os.Stat(argsPath); err == nil {
				data, _ := os.ReadFile(argsPath)
				t.Fatalf("epack scan %s ran the tool with %q", flag, data)
			}
			for _, want := range []string{"Run the scan tool on an evidence pack", "--pack, -p <path>", "Exit codes:", "16     Pack required but not provided", "epack scan -- --help"} {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("epack scan %s printed:\n%s\nwant it to contain %q", flag, buf.String(), want)
				}
			}
		})
	}
}

// Only a --help or -h that comes first is epack's. The help's own form for
// the tool's help, epack <tool> -- --help, reaches the tool.
func TestRunCommand_LaterHelpGoesToTheTool(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "after a wrapper flag", args: []string{"scan", "-q", "--help"}, want: []string{"--help"}},
		{name: "after a tool argument", args: []string{"scan", "report", "-h"}, want: []string{"report", "-h"}},
		{name: "after the separator", args: []string{"scan", "--", "--help"}, want: []string{"--help"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			argsPath := runHelpArgsRecorder(t, false)
			root, buf := runHelpRoot(tt.args...)

			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatalf("epack %s: %v\n%s", strings.Join(tt.args, " "), err, buf.String())
			}
			data, err := os.ReadFile(argsPath)
			if err != nil {
				t.Fatalf("the tool did not run: %v\n%s", err, buf.String())
			}
			if got := strings.Fields(string(data)); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("tool args = %q, want %q", got, tt.want)
			}
		})
	}
}

// The help's form for a tool that needs a pack also reaches the tool, after
// the pack path the wrapper passes first.
func TestRunCommand_ToolHelpWithAPack(t *testing.T) {
	argsPath := runHelpArgsRecorder(t, true)
	b := builder.New("acme/prod")
	if err := b.AddBytes("artifacts/a.json", []byte(`{"a": 1}`)); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(t.TempDir(), "vendor.epack")
	if err := b.Build(packPath); err != nil {
		t.Fatal(err)
	}
	root, buf := runHelpRoot("scan", "-p", packPath, "--", "--help")

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("epack scan -p <pack> -- --help: %v\n%s", err, buf.String())
	}
	data, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("the tool did not run: %v\n%s", err, buf.String())
	}
	if got, want := strings.Fields(string(data)), []string{packPath, "--help"}; !reflect.DeepEqual(got, want) {
		t.Errorf("tool args = %q, want %q", got, want)
	}
}

func TestRunCommand_HelpSharesTheToolExitCodes(t *testing.T) {
	for name, long := range map[string]string{
		"epack tool": NewCommand().Long,
		"epack scan": NewRunCommand("scan", "Run the scan tool").Long,
	} {
		if !strings.Contains(long, toolExitCodes) {
			t.Errorf("%s help doesn't carry the shared exit code table", name)
		}
	}
}
