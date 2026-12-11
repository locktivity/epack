//go:build components

package toolcmd

import (
	"strings"
	"testing"
)

// The help used to offer "explicit dispatch" for tools missing from
// epack.yaml, which the wrapper always refuses.
func TestToolCommand_HelpOffersNoDispatchForUnconfiguredTools(t *testing.T) {
	long := NewCommand().Long
	for _, stale := range []string{"explicit dispatch", "not in epack.yaml"} {
		if strings.Contains(long, stale) {
			t.Errorf("tool help still says %q", stale)
		}
	}
}

// The help used to give ~/.local/state/epack/tools/<name>/ for runs without
// a pack; the runs go to <state>/runs/<name>/<run-id>/.
func TestToolCommand_HelpNamesTheRunFolders(t *testing.T) {
	long := NewCommand().Long
	for _, want := range []string{
		"<basename>.runs/tools/<name>/<run-id>/",
		"<state>/runs/<name>/<run-id>/",
		"$XDG_STATE_HOME/epack",
		"~/.local/state/epack on Linux",
		"~/Library/Application Support/epack on macOS",
		`%LOCALAPPDATA%\epack on Windows`,
	} {
		if !strings.Contains(long, want) {
			t.Errorf("tool help doesn't say %q", want)
		}
	}
	if strings.Contains(long, "epack/tools/<name>/") {
		t.Error("tool help still gives epack/tools/<name>/ for runs without a pack")
	}
}
