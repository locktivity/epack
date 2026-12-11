package dispatch

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/toolprotocol"
)

// chdirProject makes a fresh folder the working directory, writes the given
// epack.yaml and lockfile into it when they aren't empty, and points packless
// runs at a separate state folder.
func chdirProject(t *testing.T, config, lock string) (project, state string) {
	t.Helper()
	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if config != "" {
		if err := os.WriteFile(filepath.Join(project, "epack.yaml"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if lock != "" {
		if err := os.WriteFile(filepath.Join(project, lockfile.FileName), []byte(lock), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	state = t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Chdir(project)
	return project, state
}

// readOnlyRunRecord returns the result.json of the one run under dir.
func readOnlyRunRecord(t *testing.T, dir string) toolprotocol.Result {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*", "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 {
		t.Fatalf("run records under %s = %v, want one", dir, paths)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	var result toolprotocol.Result
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

// A tool missing from an existing epack.yaml used to be reported as
// "(no epack.yaml found)", with its run record in the state folder.
func TestToolWithFlags_UnconfiguredToolNamesItsConfig(t *testing.T) {
	project, state := chdirProject(t,
		"tools:\n  validate:\n    binary: /bin/echo\n",
		"schema_version: 1\n")

	err := ToolWithFlags(context.Background(), &testOutput{}, "custom", nil, WrapperFlags{PackPath: "evidence.epack"})

	var e *errors.Error
	if !stderrors.As(err, &e) {
		t.Fatalf("err = %v, want *errors.Error", err)
	}
	wantMsg := `tool "custom" is not configured in ` + filepath.Join(project, "epack.yaml")
	if e.Message != wantMsg {
		t.Errorf("message = %q, want %q", e.Message, wantMsg)
	}
	if want := "Add it under tools: and run 'epack lock'"; e.Hint != want {
		t.Errorf("hint = %q, want %q", e.Hint, want)
	}
	if e.ExitCode() != componenttypes.ExitLockfileMissing {
		t.Errorf("exit code = %d, want %d", e.ExitCode(), componenttypes.ExitLockfileMissing)
	}

	result := readOnlyRunRecord(t, filepath.Join(project, "evidence.runs", "tools", "custom"))
	if result.PackPath != filepath.Join(project, "evidence.epack") {
		t.Errorf("pack_path = %q, want the absolute pack path", result.PackPath)
	}
	if len(result.Errors) != 1 || result.Errors[0].Message != wantMsg {
		t.Errorf("errors = %+v, want one with message %q", result.Errors, wantMsg)
	}
	if strayRuns, _ := filepath.Glob(filepath.Join(state, "epack", "runs", "*")); len(strayRuns) != 0 {
		t.Errorf("run records in the state folder: %v", strayRuns)
	}
}

func TestToolWithFlags_ConfigFailuresRecordNextToThePack(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		lock    string
		wantMsg string
	}{
		{name: "no epack.yaml", wantMsg: "no epack.yaml found"},
		{name: "epack.yaml unreadable", config: "tools: [\n", wantMsg: "loading config"},
		{name: "no lockfile", config: "tools:\n  custom:\n    binary: /bin/echo\n", wantMsg: "loading lockfile"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			project, state := chdirProject(t, tt.config, tt.lock)

			err := ToolWithFlags(context.Background(), &testOutput{}, "custom", nil, WrapperFlags{PackPath: "evidence.epack"})

			if err == nil || !strings.Contains(err.Error(), tt.wantMsg) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.wantMsg)
			}
			result := readOnlyRunRecord(t, filepath.Join(project, "evidence.runs", "tools", "custom"))
			if result.ExitCode != componenttypes.ExitLockfileMissing {
				t.Errorf("exit_code = %d, want %d", result.ExitCode, componenttypes.ExitLockfileMissing)
			}
			if strayRuns, _ := filepath.Glob(filepath.Join(state, "epack", "runs", "*")); len(strayRuns) != 0 {
				t.Errorf("run records in the state folder: %v", strayRuns)
			}
		})
	}
}
