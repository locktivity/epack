package componentsdk

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/pack"
)

func TestGenerateMocks_ToolWritesAPackAndRunsTheToolAsEpackDoes(t *testing.T) {
	dir := t.TempDir()
	result, err := GenerateMocks(MockOptions{OutputDir: dir, Kind: componenttypes.KindTool})
	if err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(dir, "sample-evidence.epack")
	if want := []string{packPath, filepath.Join(dir, "test-tool.sh")}; strings.Join(result.FilesCreated, "\n") != strings.Join(want, "\n") {
		t.Errorf("files = %v, want %v", result.FilesCreated, want)
	}

	p, err := pack.Open(packPath)
	if err != nil {
		t.Fatalf("sample-evidence.epack is not a pack: %v", err)
	}
	defer func() { _ = p.Close() }()
	if len(p.Manifest().Artifacts) == 0 {
		t.Error("the sample pack holds no artifacts")
	}

	script := readFile(t, dir, "test-tool.sh")
	for _, want := range []string{
		`EPACK_PACK_PATH="$DIR/sample-evidence.epack"`,
		"EPACK_PACK_DIGEST=" + p.Manifest().PackDigest,
		`EPACK_RUN_DIR="$RUN_DIR"`,
		"EPACK_PROTOCOL_VERSION=1",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("test-tool.sh lacks %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "--pack") {
		t.Errorf("test-tool.sh passes --pack, which SDK tools never read:\n%s", script)
	}
}

func TestGenerateMocks_UtilityRunsOnTheSamplePack(t *testing.T) {
	dir := t.TempDir()
	result, err := GenerateMocks(MockOptions{OutputDir: dir, Kind: componenttypes.KindUtility})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{filepath.Join(dir, "sample-evidence.epack"), filepath.Join(dir, "test-utility.sh")}; strings.Join(result.FilesCreated, "\n") != strings.Join(want, "\n") {
		t.Errorf("files = %v, want %v", result.FilesCreated, want)
	}
	if script := readFile(t, dir, "test-utility.sh"); !strings.Contains(script, `"$UTILITY" "$SCRIPT_DIR/sample-evidence.epack"`) {
		t.Errorf("test-utility.sh should run the utility on sample-evidence.epack:\n%s", script)
	}
}

// The generated script used to pass --pack with a folder, so a scaffolded
// tool failed with PACK_REQUIRED.
func TestGenerateMocks_ToolScriptRunsAScaffoldedTool(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a Go module")
	}
	if runtime.GOOS == "windows" {
		t.Skip("runs a shell script")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	if _, err := Scaffold(ScaffoldOptions{TargetDir: project, Name: "scanner", Kind: componenttypes.KindTool}); err != nil {
		t.Fatal(err)
	}
	// The scaffold requires a released epack, or none in a source build.
	// Build it against this checkout, with this checkout's sums.
	sums, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "go.sum"), sums, 0o600); err != nil {
		t.Fatal(err)
	}
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOWORK=") && !strings.HasPrefix(kv, "GOFLAGS=") {
			env = append(env, kv)
		}
	}
	env = append(env, "GOWORK=off")
	run := func(dir, name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	binary := filepath.Join(project, "epack-tool-scanner")
	for _, args := range [][]string{
		{"mod", "edit", "-require=github.com/locktivity/epack@v0.0.0", "-replace=github.com/locktivity/epack=" + root},
		{"build", "-mod=mod", "-o", binary, "."},
	} {
		if out, err := run(project, "go", args...); err != nil {
			t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}

	mocks, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateMocks(MockOptions{OutputDir: mocks, Kind: componenttypes.KindTool}); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	env = append(env, "TMPDIR="+tmp)
	out, err := run(t.TempDir(), filepath.Join(mocks, "test-tool.sh"), binary)
	if err != nil {
		t.Fatalf("test-tool.sh: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Run folder: " + filepath.Join(tmp, "epack-tool-run."),
		`"status": "success"`,
		`"pack_path": "` + filepath.Join(mocks, "sample-evidence.epack") + `"`,
		`"artifacts": 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("test-tool.sh output lacks %s:\n%s", want, out)
		}
	}
}
