//go:build components

package componentcmd

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/testutil/testhome"
)

// newDotProject moves into an empty folder and returns it.
func newDotProject(t *testing.T) string {
	t.Helper()
	testhome.Isolate(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	return dir
}

func runNewCommand(t *testing.T, args ...string) {
	t.Helper()
	cmd := newNewCommand()
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	var err error
	captureStdout(t, func() { err = cmd.Execute() })
	if err != nil {
		t.Fatalf("epack new %s: %v", strings.Join(args, " "), err)
	}
}

// epack new . used to pass init's flags, which are always false under new,
// so --skip-sample still wrote sample.epack.
func TestNewDot_SkipSample(t *testing.T) {
	dir := newDotProject(t)

	runNewCommand(t, ".", "--skip-sample", "--skip-git")

	if _, err := os.Stat(filepath.Join(dir, samplePackFile)); !os.IsNotExist(err) {
		t.Errorf("new . --skip-sample wrote %s", samplePackFile)
	}
	if _, err := os.Stat(filepath.Join(dir, configFileName)); err != nil {
		t.Errorf("new . --skip-sample wrote no %s: %v", configFileName, err)
	}
}

// epack new . --force used to say "Already initialized (epack.yaml unchanged)".
func TestNewDot_ForceRewritesConfig(t *testing.T) {
	dir := newDotProject(t)
	configPath := filepath.Join(dir, configFileName)
	if err := os.WriteFile(configPath, []byte("stream: acme/prod\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	runNewCommand(t, ".", "--force", "--skip-sample", "--skip-git")

	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "# Evidence Pack Configuration") {
		t.Errorf("new . --force left %s unchanged:\n%s", configFileName, data)
	}
}

func TestNewDot_KeepsConfigWithoutForce(t *testing.T) {
	dir := newDotProject(t)
	configPath := filepath.Join(dir, configFileName)
	if err := os.WriteFile(configPath, []byte("stream: acme/prod\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	runNewCommand(t, ".", "--skip-sample", "--skip-git")

	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "stream: acme/prod\n" {
		t.Errorf("new . without --force rewrote %s:\n%s", configFileName, data)
	}
}

// epack new <name> runs git init, but epack new . never did, with or
// without --skip-git.
func TestNewDot_RunsGitInitUnlessSkipGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, skipGit := range []bool{false, true} {
		dir := newDotProject(t)
		if exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree").Run() == nil {
			t.Skip("the temp folder is inside a git work tree")
		}
		args := []string{".", "--skip-sample"}
		if skipGit {
			args = append(args, "--skip-git")
		}

		runNewCommand(t, args...)

		_, err := os.Stat(filepath.Join(dir, ".git"))
		if hasGit := err == nil; hasGit == skipGit {
			t.Errorf("new %s: .git exists = %v, want %v", strings.Join(args, " "), hasGit, !skipGit)
		}
	}
}
