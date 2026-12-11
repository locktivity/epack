//go:build components

package componentcmd

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/spf13/cobra"
)

// install --help sent CI to --frozen, which never downloads and so fails on
// every fresh runner.
func TestInstallHelp_SendsCIToSyncLocked(t *testing.T) {
	help := strings.Join(strings.Fields(newInstallCommand().Long), " ")

	want := "In CI, run `epack sync --locked` on a clean machine. `--frozen` only checks binaries that are already installed and never downloads."
	if !strings.Contains(help, want) {
		t.Errorf("install --help should say %q:\n%s", want, help)
	}
	for _, stale := range []string{"Use frozen mode in CI", "CI: verify only"} {
		if strings.Contains(help, stale) {
			t.Errorf("install --help still says %q:\n%s", stale, help)
		}
	}
	if usage := newInstallCommand().Flags().Lookup("frozen").Usage; strings.Contains(usage, "CI mode") {
		t.Errorf("install --frozen usage = %q, still calls it CI mode", usage)
	}
}

// sync --insecure-skip-verify said it skipped digest checks, but binaries
// are still checked against the lockfile digest.
func TestSyncInsecureSkipVerify_SaysDigestsAreStillChecked(t *testing.T) {
	usage := newSyncCommand().Flags().Lookup("insecure-skip-verify").Usage
	if want := "skip Sigstore signature verification; binaries are still checked against the lockfile digest (NOT for CI use)"; usage != want {
		t.Errorf("sync --insecure-skip-verify usage = %q, want %q", usage, want)
	}

	newDotProject(t)
	cmd := newSyncCommand()
	cmd.SetArgs([]string{"--insecure-skip-verify"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	stderr := captureStderr(t, func() { _ = cmd.Execute() })

	if !strings.Contains(stderr, "Sigstore signature checks disabled. Lockfile digests are still checked.") {
		t.Errorf("sync --insecure-skip-verify warning should say digests are still checked:\n%s", stderr)
	}
	if strings.Contains(stderr, "digest checks disabled") {
		t.Errorf("sync --insecure-skip-verify warning still says digest checks are disabled:\n%s", stderr)
	}
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = writer
	done := make(chan string)
	go func() {
		data, _ := io.ReadAll(reader)
		done <- string(data)
	}()
	defer func() { os.Stderr = previous }()
	fn()
	_ = writer.Close()
	return <-done
}

// new --help said generated packs are tracked, though the managed
// .gitignore block ignores them.
func TestNewHelp_GitignoreLineMatchesTheManagedBlock(t *testing.T) {
	help := newNewCommand().Long

	want := ".gitignore      Ignores runtime .epack state, generated packs and run folders; keeps .epack/hooks/ and packs/.gitkeep"
	if !strings.Contains(help, want) {
		t.Errorf("new --help should say %q:\n%s", want, help)
	}
	for _, line := range []string{"packs/*.epack", "packs/*.runs/", "!.epack/hooks/", "!packs/.gitkeep"} {
		if !strings.Contains(gitignoreContent, line) {
			t.Errorf("the managed .gitignore block no longer has %q; update the new --help line", line)
		}
	}
}

// The next steps promised a signature check on sample.epack, which is
// unsigned.
func TestNewAndInit_DontPromiseASignatureOnTheSample(t *testing.T) {
	const want = "# Check digests (the sample is unsigned)"
	texts := map[string]string{
		"new --help":  newNewCommand().Long,
		"init --help": newInitCommand().Long,
	}

	var newOut bytes.Buffer
	printNewSuccess(output.New(&newOut, &bytes.Buffer{}, output.Options{NoColor: true}), "acme", &ScaffoldResult{Stream: "acme/app/prod", FilesCreated: []string{configFileName, samplePackFile}})
	texts["new output"] = newOut.String()

	var initOut bytes.Buffer
	printInitSuccess(output.New(&initOut, &bytes.Buffer{}, output.Options{NoColor: true}), &ScaffoldResult{Stream: "acme/app/prod", FilesCreated: []string{configFileName, samplePackFile}})
	texts["init output"] = initOut.String()

	for label, text := range texts {
		if strings.Contains(text, "signature") {
			t.Errorf("%s promises a signature check on the unsigned sample:\n%s", label, text)
		}
		if !strings.Contains(text, want) {
			t.Errorf("%s should say %q:\n%s", label, want, text)
		}
	}
}

// epack init and epack new . wrote README.md without listing it.
func TestPrintInitSuccess_ListsREADME(t *testing.T) {
	var stdout bytes.Buffer
	out := output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})

	printInitSuccess(out, &ScaffoldResult{Stream: "acme/app/prod", FilesCreated: []string{configFileName, gitignoreFile, readmeFile}})

	files := stdout.String()[:strings.Index(stdout.String(), "Stream:")]
	if !strings.Contains(files, readmeFile) {
		t.Errorf("init output doesn't list %s:\n%s", readmeFile, stdout.String())
	}
}

// Published in the public catalog on 2026-12-10 (epack catalog search).
var publishedCatalogNames = map[string]map[string]bool{
	"tool":      {"validate": true, "scan-secrets": true},
	"collector": {"github": true, "tls": true},
	"remote":    {"locktivity": true},
	"utility":   {},
}

// The install examples named a tool (ask) and a utility (viewer) that
// aren't published, so copying them failed.
func TestInstallHelp_ExamplesNamePublishedComponents(t *testing.T) {
	example := regexp.MustCompile(`epack install (tool|collector|remote|utility) ([^\s@]+)`)
	for _, cmd := range []*cobra.Command{newInstallCommand(), newInstallToolCommand(), newInstallCollectorCommand(), newInstallRemoteCommand()} {
		matches := example.FindAllStringSubmatch(cmd.Long, -1)
		if len(matches) == 0 {
			t.Errorf("%s --help has no install examples", cmd.Name())
		}
		for _, m := range matches {
			kind, name := m[1], m[2]
			if name == "<name>" {
				continue
			}
			if !publishedCatalogNames[kind][name] {
				t.Errorf("%s --help example %q names a %s that isn't published", cmd.Name(), m[0], kind)
			}
		}
	}
}
