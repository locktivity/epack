//go:build components

package collectorcmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/exitmap"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/platform"
	"github.com/spf13/cobra"
)

const timeoutHint = "Hint: Increase timeout or check collector for hanging operations"

// slowProject writes a project whose pinned script collectors outlast any
// short --timeout, and makes it the working directory.
func slowProject(t *testing.T, names ...string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("script collectors need a POSIX shell")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	yaml := "stream: acme/prod\ncollectors:\n"
	lf := lockfile.New()
	for _, name := range names {
		script := filepath.Join(dir, name)
		if err := os.WriteFile(script, []byte("#!/bin/sh\nexec /bin/sleep 10\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		digest, err := sync.ComputeDigest(script)
		if err != nil {
			t.Fatal(err)
		}
		yaml += fmt.Sprintf("  %s:\n    binary: %s\n", name, script)
		lf.Collectors[name] = lockfile.LockedCollector{
			Kind:      "external",
			Platforms: map[string]componenttypes.LockedPlatform{platform.Key(runtime.GOOS, runtime.GOARCH): {Digest: digest}},
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := lf.Save(filepath.Join(dir, lockfile.FileName)); err != nil {
		t.Fatal(err)
	}
	return dir
}

// runAsTerminal runs epack with args and returns what a terminal shows:
// stdout and stderr together, then the Error line main prints last.
func runAsTerminal(t *testing.T, args ...string) string {
	t.Helper()
	root := &cobra.Command{Use: "epack", SilenceUsage: true, SilenceErrors: true}
	for _, name := range []string{"json", "quiet", "ci", "no-color"} {
		root.PersistentFlags().Bool(name, false, "")
	}
	root.AddCommand(NewCommand(), NewCollectCommand())
	root.SetArgs(args)

	terminal, err := os.Create(filepath.Join(t.TempDir(), "terminal"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = terminal.Close() }()
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = terminal, terminal
	runErr := root.ExecuteContext(context.Background())
	os.Stdout, os.Stderr = stdout, stderr

	shown, err := os.ReadFile(terminal.Name())
	if err != nil {
		t.Fatal(err)
	}
	if runErr == nil {
		t.Fatalf("epack %s succeeded, want a timeout:\n%s", strings.Join(args, " "), shown)
	}
	msg, _ := exitmap.ToExit(runErr)
	return string(shown) + "Error: " + msg + "\n"
}

// A timed-out collector printed its hint twice: on its FAILED line and
// again under the final Error.
func TestTimedOutCollectorPrintsItsHintOnce(t *testing.T) {
	for _, command := range [][]string{{"collect"}, {"collect", "--frozen"}, {"collector", "run"}} {
		for _, mode := range [][]string{{"--progress", "plain"}, {"--progress", "plain", "--ci"}, {"--progress", "tty"}, {"--progress", "quiet"}, {"--json"}, {"--quiet"}} {
			name := strings.Join(append(append([]string{}, command...), mode...), " ")
			t.Run(name, func(t *testing.T) {
				slowProject(t, "slow")
				args := append(append(append([]string{}, command...), "--timeout", "100ms", "-o", "out.epack"), mode...)

				shown := runAsTerminal(t, args...)

				if got := strings.Count(shown, timeoutHint); got != 1 {
					t.Errorf("hint printed %d times, want once:\n%s", got, shown)
				}
				if errorLine := shown[strings.LastIndex(shown, "Error: "):]; !strings.Contains(errorLine, timeoutHint) {
					t.Errorf("the hint is not under the final error:\n%s", shown)
				}
				if mode[0] != "--quiet" && !strings.Contains(shown, `FAILED slow: collector "slow" timed out after 100ms`) {
					t.Errorf("no FAILED line naming the collector:\n%s", shown)
				}
			})
		}
	}
}

// When several collectors fail, the final error only names them, so each
// FAILED line keeps its own hint.
func TestTimedOutCollectorsKeepTheirHintsWhenSeveralFail(t *testing.T) {
	slowProject(t, "alpha", "beta")

	shown := runAsTerminal(t, "collector", "run", "--timeout", "100ms", "-o", "out.epack", "--progress", "plain")

	for _, name := range []string{"alpha", "beta"} {
		want := fmt.Sprintf("FAILED %[1]s: collector %[1]q timed out after 100ms\n  %s\n", name, timeoutHint)
		if !strings.Contains(shown, want) {
			t.Errorf("no FAILED line with its hint for %s:\n%s", name, shown)
		}
	}
	if got := strings.Count(shown, timeoutHint); got != 2 {
		t.Errorf("hint printed %d times, want once per collector:\n%s", got, shown)
	}
	if !strings.Contains(shown, "Error: 2 collectors failed: alpha, beta\n") {
		t.Errorf("final error does not name both collectors:\n%s", shown)
	}
}
