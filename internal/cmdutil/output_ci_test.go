package cmdutil

import (
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/spf13/cobra"
)

// outputCIVariables are the CI systems' variables, listed apart from the
// output package's list so a name dropped from it fails these tests.
var outputCIVariables = []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "CODEBUILD_BUILD_ID", "JENKINS_URL", "BUILDKITE", "TF_BUILD"}

// outputCIOptions runs a subcommand of a root that declares the global
// flags, as epack does, and returns the options it built.
func outputCIOptions(t *testing.T, args ...string) output.Options {
	t.Helper()
	root := &cobra.Command{Use: "epack", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().Bool("ci", false, "")
	root.PersistentFlags().Bool("no-color", false, "")
	var got output.Options
	root.AddCommand(&cobra.Command{Use: "sync", RunE: func(cmd *cobra.Command, _ []string) error {
		got = OutputOptions(cmd)
		return nil
	}})
	root.SetArgs(append([]string{"sync"}, args...))
	if err := root.Execute(); err != nil {
		t.Fatalf("epack sync %v: %v", args, err)
	}
	return got
}

func TestOutputOptions_CIFromTheFlagOrTheEnvironment(t *testing.T) {
	for _, name := range append([]string{"NO_COLOR"}, outputCIVariables...) {
		t.Setenv(name, "")
	}

	if got := outputCIOptions(t); got.CI || got.NoColor {
		t.Errorf("outside CI: CI = %v, NoColor = %v, want both off", got.CI, got.NoColor)
	}
	if got := outputCIOptions(t, "--ci"); !got.CI || !got.NoColor {
		t.Errorf("--ci: CI = %v, NoColor = %v, want both on", got.CI, got.NoColor)
	}
	for _, name := range outputCIVariables {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "true")
			if got := outputCIOptions(t); !got.CI || !got.NoColor {
				t.Errorf("%s set: CI = %v, NoColor = %v, want both on", name, got.CI, got.NoColor)
			}
		})
	}
}
