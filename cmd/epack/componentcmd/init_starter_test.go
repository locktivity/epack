//go:build components

package componentcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
)

// epack init used to write a docs.epack.dev link that doesn't resolve,
// collectors and tools that aren't in the registry or can't resolve at @v1,
// and github_token: ${GITHUB_TOKEN} in config, which epack never expands.
func TestGenerateConfigYAML_StarterPointsAtThingsThatExist(t *testing.T) {
	content := generateConfigYAML("acme/app/prod")

	for _, bad := range []string{"docs.epack.dev", "@v1", "${", "github_token", "epack-collector-deps", "epack-tool-ai"} {
		if strings.Contains(content, bad) {
			t.Errorf("starter epack.yaml contains %q:\n%s", bad, content)
		}
	}
	if !strings.Contains(content, "https://epack.dev") {
		t.Error("starter epack.yaml should link https://epack.dev")
	}

	// Every suggested source uses a caret range, which resolves against the
	// releases the registry lists.
	sources := regexp.MustCompile(`source: (\S+)`).FindAllStringSubmatch(content, -1)
	if len(sources) == 0 {
		t.Fatal("starter epack.yaml suggests no sources")
	}
	valid := regexp.MustCompile(`^locktivity/epack-(collector|tool)-[a-z0-9-]+@\^0\.\d+$`)
	for _, m := range sources {
		if !valid.MatchString(m[1]) {
			t.Errorf("source %q should be locktivity/epack-<kind>-<name>@^0.N", m[1])
		}
	}

	// The GitHub credential goes under secrets.
	if !strings.Contains(content, "#   secrets:\n  #     - GITHUB_TOKEN") {
		t.Errorf("starter epack.yaml should list GITHUB_TOKEN under secrets:\n%s", content)
	}
}

// epack init --skip-sample used to write a README that said to verify
// sample.epack and listed it under Structure, though the file didn't exist.
func TestScaffold_READMEMentionsTheSampleOnlyWhenItExists(t *testing.T) {
	for _, skip := range []bool{true, false} {
		dir := t.TempDir()
		if _, err := Scaffold(ScaffoldOptions{ProjectName: "my-project", TargetDir: dir, SkipSample: skip, SkipGit: true}); err != nil {
			t.Fatalf("Scaffold(SkipSample=%v) error = %v", skip, err)
		}
		readme, err := os.ReadFile(filepath.Join(dir, readmeFile))
		if err != nil {
			t.Fatal(err)
		}
		_, statErr := os.Stat(filepath.Join(dir, samplePackFile))
		hasSample := statErr == nil
		if hasSample == skip {
			t.Fatalf("SkipSample=%v but sample.epack exists=%v", skip, hasSample)
		}
		if mentions := strings.Contains(string(readme), samplePackFile); mentions != hasSample {
			t.Errorf("SkipSample=%v: README mentions sample.epack=%v, want %v:\n%s", skip, mentions, hasSample, readme)
		}
		if !strings.Contains(string(readme), "epack collect") {
			t.Errorf("SkipSample=%v: README should still say to run epack collect", skip)
		}
	}
}

// Tool runs against a pack in packs/ write packs/<pack>.runs/, which the
// managed .gitignore block used to leave out.
func TestScaffold_GitignoreCoversToolRunsBesidePacks(t *testing.T) {
	dir := t.TempDir()
	if _, err := Scaffold(ScaffoldOptions{ProjectName: "my-project", TargetDir: dir, SkipSample: true, SkipGit: true}); err != nil {
		t.Fatal(err)
	}
	gitignore, err := os.ReadFile(filepath.Join(dir, gitignoreFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gitignore), "packs/*.runs/") {
		t.Errorf(".gitignore should ignore packs/*.runs/:\n%s", gitignore)
	}
}

// epack init --skip-sample used to print "Next steps:" with nothing
// under it, then "When ready:".
func TestPrintInitSuccess_OneNextStepsList(t *testing.T) {
	for _, files := range [][]string{
		{configFileName, gitignoreFile},
		{configFileName, gitignoreFile, samplePackFile},
	} {
		var stdout bytes.Buffer
		out := output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})
		printInitSuccess(out, &ScaffoldResult{Stream: "acme/app/prod", FilesCreated: files})
		got := stdout.String()
		if strings.Contains(got, "When ready") {
			t.Errorf("output has a second heading:\n%s", got)
		}
		if strings.Count(got, "Next steps:") != 1 {
			t.Errorf("output should have one Next steps heading:\n%s", got)
		}
		after := got[strings.Index(got, "Next steps:"):]
		lines := strings.Split(after, "\n")
		if len(lines) < 2 || !strings.HasPrefix(lines[1], "  epack ") && !strings.HasPrefix(lines[1], "  vim ") {
			t.Errorf("Next steps heading should be followed by a command:\n%s", got)
		}
	}
}
