//go:build components

package sdkcmd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A "--" after the binary separates epack's flags from the component's
// arguments, as it does for epack tool, so the component never sees it.
func TestRunDropsOneSeparatorBeforeTheComponentsArguments(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the component is a shell script")
	}
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.txt")
	t.Setenv("SDK_RUN_TEST_ARGS", argsFile)
	bin := filepath.Join(dir, "component")
	script := `#!/bin/sh
if [ "${1:-}" = --capabilities ]; then
  echo '{"name":"component","kind":"utility","version":"0.0.1"}'
  exit 0
fi
printf '[%s]' "$@" > "$SDK_RUN_TEST_ARGS"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--", "x"}, "[x]"},
		{[]string{"--", "--", "x"}, "[--][x]"},
		{[]string{"x", "--", "y"}, "[x][--][y]"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			_ = os.Remove(argsFile)
			cmd := newRunCommand()
			cmd.SetArgs(append([]string{"--trust", bin}, tc.args...))
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("the component got %s, want %s", got, tc.want)
			}
		})
	}
}

// SDK tools read their pack from EPACK_PACK_PATH, not from a --pack flag.
func TestRunHelpPassesAToolItsPackAsEpackToolDoes(t *testing.T) {
	long := newRunCommand().Long
	if strings.Contains(long, "--pack") {
		t.Errorf("the help passes the pack as --pack, which an SDK tool never reads:\n%s", long)
	}
	if !strings.Contains(long, "EPACK_PACK_PATH=evidence.epack epack sdk run ./epack-tool-scanner\n") {
		t.Errorf("the help should run a tool with EPACK_PACK_PATH set:\n%s", long)
	}
}
