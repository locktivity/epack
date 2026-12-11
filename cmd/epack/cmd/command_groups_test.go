//go:build components

package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/exitmap"
	"github.com/locktivity/epack/internal/updatenotice"
	"github.com/spf13/cobra"
)

// catalogGroupsTakingArgs are groups whose first argument is a name or a
// path rather than a subcommand.
var catalogGroupsTakingArgs = map[string]bool{"tool": true, "utility": true, "install": true, "list": true}

func catalogGroupsExecute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs(args)
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err := rootCmd.Execute()
	return buf.String(), err
}

// A group used to print its help and exit 0 for any word, so a typo in a
// script "succeeded" without doing anything.
func TestCommandGroups_RefuseUnknownSubcommandsAndPrintHelp(t *testing.T) {
	t.Setenv(updatenotice.DisableEnvVar, "1")
	groups := []string{"catalog", "collector", "context", "hooks", "key", "remote", "sdk", "secret", "tool catalog"}

	for _, group := range groups {
		path := strings.Fields(group)
		_, err := catalogGroupsExecute(t, append(path[:len(path):len(path)], "bogus")...)
		msg, code := exitmap.ToExit(err)
		if code == 0 {
			t.Errorf("epack %s bogus exited 0", group)
		} else if want := `unknown command "bogus" for "epack ` + group + `"`; !strings.HasPrefix(msg, want) {
			t.Errorf("epack %s bogus: error = %q, want it to start %q", group, msg, want)
		}

		for _, args := range [][]string{path, append(path[:len(path):len(path)], "help")} {
			printed, err := catalogGroupsExecute(t, args...)
			if err != nil {
				t.Errorf("epack %s: %v", strings.Join(args, " "), err)
			}
			if !strings.Contains(printed, "epack "+group+" [command]") || !strings.Contains(printed, "Available Commands:") {
				t.Errorf("epack %s printed %q, want the group's help", strings.Join(args, " "), printed)
			}
		}
	}

	listed := map[string]bool{}
	for _, group := range groups {
		listed[group] = true
	}
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			if !sub.IsAvailableCommand() || !sub.HasAvailableSubCommands() {
				continue
			}
			name := strings.TrimPrefix(sub.CommandPath(), "epack ")
			if !listed[name] && !catalogGroupsTakingArgs[name] {
				t.Errorf("epack %s is a command group this test does not cover", name)
			}
			walk(sub)
		}
	}
	walk(rootCmd)
}
