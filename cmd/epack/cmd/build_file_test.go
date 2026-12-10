package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack"
)

func resetBuildFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		buildStream = "acme/prod"
		buildSources = nil
		buildFiles = nil
		buildMappings = nil
		buildStdin = ""
		buildContentType = ""
		buildOutput = ""
		buildForce = false
	}
	reset()
	t.Cleanup(reset)
}

func writeBuildInputs(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{"name": "`+name+`"}`), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func packArtifactPaths(t *testing.T, packPath string) []string {
	t.Helper()
	p, err := pack.Open(packPath)
	if err != nil {
		t.Fatalf("open %s: %v", packPath, err)
	}
	defer func() { _ = p.Close() }()
	var paths []string
	for _, a := range p.Manifest().Artifacts {
		paths = append(paths, a.Path)
	}
	slices.Sort(paths)
	return paths
}

// build --file with a source that matched nothing used to build an empty
// pack and exit 0, while the same path as a positional argument failed.
func TestBuild_FileMatchingNothingFails(t *testing.T) {
	resetBuildFlags(t)
	dir := writeBuildInputs(t, "okta.json")
	out = output.New(&bytes.Buffer{}, &bytes.Buffer{}, output.Options{NoColor: true})

	for _, src := range []string{"nope.json", "*.csv"} {
		outputPath := filepath.Join(t.TempDir(), "empty.epack")
		buildFiles = []string{filepath.Join(dir, src)}

		err := runBuild(nil, []string{outputPath})
		if err == nil || !strings.Contains(err.Error(), "no files matching") {
			t.Errorf("--file %s: error = %v, want no files matching", src, err)
		}
		if _, statErr := os.Stat(outputPath); !os.IsNotExist(statErr) {
			t.Errorf("--file %s: wrote %s", src, outputPath)
		}
	}
}

// build -v used to log the --file spec as typed: the glob instead of the
// files, and the destination without the artifacts/ prefix the pack gets.
func TestBuild_VerboseShowsEachFileWithItsDestination(t *testing.T) {
	resetBuildFlags(t)
	dir := writeBuildInputs(t, "okta.json", "github.json")
	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, Verbose: true})
	outputPath := filepath.Join(t.TempDir(), "v.epack")
	okta := filepath.Join(dir, "okta.json")
	github := filepath.Join(dir, "github.json")
	buildFiles = []string{
		okta + ":idp/okta.json",
		filepath.Join(dir, "*.json") + ":all",
	}

	if err := runBuild(nil, []string{outputPath}); err != nil {
		t.Fatalf("runBuild() error = %v", err)
	}

	for _, line := range []string{
		"Adding " + okta + " -> artifacts/idp/okta.json\n",
		"Adding " + github + " -> artifacts/all/github.json\n",
		"Adding " + okta + " -> artifacts/all/okta.json\n",
	} {
		if !strings.Contains(stdout.String(), line) {
			t.Errorf("verbose output missing %q:\n%s", line, stdout.String())
		}
	}
	want := []string{"artifacts/all/github.json", "artifacts/all/okta.json", "artifacts/idp/okta.json"}
	if got := packArtifactPaths(t, outputPath); !slices.Equal(got, want) {
		t.Errorf("pack artifacts = %v, want %v", got, want)
	}
}

// A positional glob passed each match to the builder, which read it as a
// pattern again, so a matched name with [ in it was dropped.
func TestBuild_GlobMatchWithBracketInName(t *testing.T) {
	resetBuildFlags(t)
	dir := writeBuildInputs(t, "plain.json", "report[1].json")
	out = output.New(&bytes.Buffer{}, &bytes.Buffer{}, output.Options{NoColor: true})

	positional := filepath.Join(t.TempDir(), "positional.epack")
	if err := runBuild(nil, []string{positional, filepath.Join(dir, "*.json")}); err != nil {
		t.Fatalf("positional: runBuild() error = %v", err)
	}
	want := []string{"artifacts/plain.json", "artifacts/report[1].json"}
	if got := packArtifactPaths(t, positional); !slices.Equal(got, want) {
		t.Errorf("positional: pack artifacts = %v, want %v", got, want)
	}

	flag := filepath.Join(t.TempDir(), "flag.epack")
	buildFiles = []string{filepath.Join(dir, "*.json") + ":all"}
	if err := runBuild(nil, []string{flag}); err != nil {
		t.Fatalf("--file: runBuild() error = %v", err)
	}
	want = []string{"artifacts/all/plain.json", "artifacts/all/report[1].json"}
	if got := packArtifactPaths(t, flag); !slices.Equal(got, want) {
		t.Errorf("--file: pack artifacts = %v, want %v", got, want)
	}
}

// A --file glob with no destination used the pattern's base name as the
// destination, so --file '*.json' stored artifacts/*.json/okta.json.
func TestBuild_FileGlobWithoutDestinationKeepsFileNames(t *testing.T) {
	resetBuildFlags(t)
	dir := writeBuildInputs(t, "okta.json", "github.json", "access-review.txt")
	out = output.New(&bytes.Buffer{}, &bytes.Buffer{}, output.Options{NoColor: true})
	outputPath := filepath.Join(t.TempDir(), "g.epack")
	buildFiles = []string{filepath.Join(dir, "*.json"), filepath.Join(dir, "acc*.txt")}

	if err := runBuild(nil, []string{outputPath}); err != nil {
		t.Fatalf("runBuild() error = %v", err)
	}
	want := []string{"artifacts/access-review.txt", "artifacts/github.json", "artifacts/okta.json"}
	if got := packArtifactPaths(t, outputPath); !slices.Equal(got, want) {
		t.Errorf("pack artifacts = %v, want %v", got, want)
	}
}
