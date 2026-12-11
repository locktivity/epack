//go:build components

package cmd

import (
	"bytes"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/updatenotice"
)

// A bare command group runs only to print its help, so it should not add
// the update notice under that help, as a command that did work does.
func TestUpdateCheck_SkipsAGroupThatOnlyPrintsItsHelp(t *testing.T) {
	const notice = "epack 0.6.0 is available"
	for _, args := range [][]string{{"sdk"}, {"sdk", "help"}, {"collector"}} {
		clearUpdateCheckEnv(t)
		hits := new(atomic.Int32)
		help, printed := updateNoticeGroupRun(t, releaseServer(t, "v0.6.0", hits), args...)
		if !strings.Contains(help, "Available Commands:") {
			t.Errorf("epack %s printed %q, want its help", strings.Join(args, " "), help)
		}
		if printed != "" || hits.Load() != 0 {
			t.Errorf("epack %s: notice %q after %d requests, want none", strings.Join(args, " "), printed, hits.Load())
		}
	}

	clearUpdateCheckEnv(t)
	printed, _ := inspectWithUpdateCheck(t, releaseServer(t, "v0.6.0", new(atomic.Int32)), filepath.Join(t.TempDir(), "missing.epack"), 2*time.Second)
	if !strings.HasPrefix(printed, notice) {
		t.Errorf("epack inspect: notice %q, want %q", printed, notice)
	}
	for _, args := range [][]string{{"sdk", "mock", "tool"}, {"collector", "run"}} {
		found, _, err := rootCmd.Find(args)
		if err != nil {
			t.Fatalf("Find(%v): %v", args, err)
		}
		if !notifiesUpdates(found) {
			t.Errorf("epack %s is a group's subcommand and should check", strings.Join(args, " "))
		}
	}
}

// updateNoticeGroupRun runs epack with args, as main runs a command, with
// the update check pointed at baseURL. It returns the help the command
// printed and the notice the check printed.
func updateNoticeGroupRun(t *testing.T, baseURL string, args ...string) (string, string) {
	t.Helper()
	statePath := filepath.Join(t.TempDir(), updatenotice.StateFileName)
	previous := updateCheckOptions
	updateCheckOptions = func() updatenotice.Options {
		return updatenotice.Options{
			Version:    "0.5.1",
			Terminal:   true,
			StatePath:  statePath,
			BaseURL:    baseURL,
			Executable: filepath.Join(t.TempDir(), "epack"),
			Timeout:    2 * time.Second,
		}
	}
	defer func() { updateCheckOptions = previous }()
	previousOut := out
	defer func() { out = previousOut }()

	var help bytes.Buffer
	rootCmd.SetOut(&help)
	rootCmd.SetArgs(args)
	defer func() {
		rootCmd.SetOut(nil)
		rootCmd.SetArgs(nil)
	}()
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("epack %s: %v", strings.Join(args, " "), err)
	}

	var stdout, stderr bytes.Buffer
	out = output.New(&stdout, &stderr, output.Options{})
	finishUpdateCheck()
	return help.String(), stderr.String()
}
