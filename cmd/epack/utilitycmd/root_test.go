//go:build components

package utilitycmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/spf13/cobra"
)

// newUtilityRootForTest mounts the utility command under a root with one of
// the real root's persistent flags.
func newUtilityRootForTest() (root, utility *cobra.Command, out *bytes.Buffer) {
	root = &cobra.Command{Use: "epack", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().Bool("no-color", false, "disable colored output")
	utility = NewCommand()
	root.AddCommand(utility)
	out = &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(out)
	return root, utility, out
}

// installArgsRecorder installs viewer as a script that writes its arguments,
// one per line, to the returned file.
func installArgsRecorder(t *testing.T) string {
	t.Helper()
	argsPath := filepath.Join(t.TempDir(), "args.txt")
	installUtility(t, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+argsPath+"'\n"))
	t.Setenv(componenttypes.InsecureAllowUnpinnedEnvVar, "")
	t.Setenv("EPACK_STRICT_PRODUCTION", "")
	return argsPath
}

func runUtility(t *testing.T, argsPath string, args []string) (got []string, utility *cobra.Command) {
	t.Helper()
	_ = os.Remove(argsPath)
	root, utility, out := newUtilityRootForTest()
	root.SetArgs(args)

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("epack %s: %v\n%s", strings.Join(args, " "), err, out.String())
	}
	data, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("epack %s: the utility did not run: %v\n%s", strings.Join(args, " "), err, out.String())
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"), utility
}

// Flags after the utility name used to be parsed by epack, which refused
// the ones it didn't know.
func TestUtilityCommand_ArgumentsAfterTheNameGoToTheUtility(t *testing.T) {
	tests := []struct {
		name         string
		args         []string
		want         []string
		wantUnpinned bool
	}{
		{
			name: "flag after the name",
			args: []string{"utility", "viewer", "evidence.epack", "--format", "xlsx"},
			want: []string{"evidence.epack", "--format", "xlsx"},
		},
		{
			name: "separator after the name",
			args: []string{"utility", "viewer", "--", "--flag"},
			want: []string{"--flag"},
		},
		{
			name:         "epack flag before the name",
			args:         []string{"utility", "--insecure-allow-unpinned", "viewer", "evidence.epack"},
			want:         []string{"evidence.epack"},
			wantUnpinned: true,
		},
		{
			name: "epack flags after the name",
			args: []string{"utility", "viewer", "--insecure-allow-unpinned", "--no-color", "--help"},
			want: []string{"--insecure-allow-unpinned", "--no-color", "--help"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			argsPath := installArgsRecorder(t)

			got, utility := runUtility(t, argsPath, tt.args)

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("utility args = %q, want %q", got, tt.want)
			}
			if unpinned, _ := utility.Flags().GetBool("insecure-allow-unpinned"); unpinned != tt.wantUnpinned {
				t.Errorf("--insecure-allow-unpinned = %t, want %t", unpinned, tt.wantUnpinned)
			}
		})
	}
}

var helpExample = regexp.MustCompile(`(?m)^[ \t]+epack utility <name>( .+)?$`)

// The help's own example used to fail with: unknown flag: --format.
func TestUtilityCommand_HelpExamplesPassEveryArgument(t *testing.T) {
	examples := helpExample.FindAllStringSubmatch(NewCommand().Long, -1)
	if len(examples) == 0 {
		t.Fatal("the utility help has no 'epack utility <name> ...' example")
	}
	for _, example := range examples {
		want := strings.Fields(example[1])
		t.Run(strings.TrimSpace(example[0]), func(t *testing.T) {
			argsPath := installArgsRecorder(t)

			got, _ := runUtility(t, argsPath, append([]string{"utility", "viewer"}, want...))

			if len(want) == 0 {
				want = []string{""}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("utility args = %q, want %q", got, want)
			}
		})
	}
}

func TestUtilityCommand_InstallFlagsAfterTheName(t *testing.T) {
	seedCatalog(t)
	root, _, out := newUtilityRootForTest()
	root.SetArgs([]string{"utility", "install", "viewer", "--dry-run"})

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("epack utility install viewer --dry-run: %v\n%s", err, out.String())
	}
	if !installDryRun {
		t.Error("--dry-run was not set on install")
	}
}

func TestUtilityCommand_FlagHelpSaysWhereTheOverrideGoes(t *testing.T) {
	usage := NewCommand().Flags().Lookup("insecure-allow-unpinned").Usage
	if !strings.Contains(usage, "before the utility name") {
		t.Errorf("--insecure-allow-unpinned help = %q, want it to say the flag goes before the utility name", usage)
	}
}
