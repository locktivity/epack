package cmdutil

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func runGroupForTest(args ...string) (string, error) {
	root := &cobra.Command{Use: "epack", SilenceUsage: true, SilenceErrors: true}
	group := &cobra.Command{Use: "group", Short: "A command group"}
	RefuseUnknownSubcommands(group)
	group.AddCommand(&cobra.Command{Use: "run", Run: func(*cobra.Command, []string) {}})
	root.AddCommand(group, &cobra.Command{Use: "lock", Run: func(*cobra.Command, []string) {}})
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs(args)
	err := root.Execute()
	return buf.String(), err
}

func TestRefuseUnknownSubcommands(t *testing.T) {
	for args, want := range map[string]string{
		"group bogus": `unknown command "bogus" for "epack group"`,
		"group rnu":   "unknown command \"rnu\" for \"epack group\"\n\nDid you mean this?\n\tepack group run",
		"group lock":  "unknown command \"lock\" for \"epack group\"\n\nDid you mean this?\n\tepack lock",
	} {
		_, err := runGroupForTest(strings.Fields(args)...)
		if err == nil || err.Error() != want {
			t.Errorf("epack %s: error = %v, want %q", args, err, want)
		}
	}
	for _, args := range []string{"group", "group help"} {
		printed, err := runGroupForTest(strings.Fields(args)...)
		if err != nil || !strings.Contains(printed, "Available Commands:") {
			t.Errorf("epack %s: error %v, printed %q, want the group's help", args, err, printed)
		}
	}
}

func TestOnlyPrintsHelp_ABareGroupOrGroupHelp(t *testing.T) {
	root := &cobra.Command{Use: "epack"}
	group := &cobra.Command{Use: "group"}
	RefuseUnknownSubcommands(group)
	sub := &cobra.Command{Use: "run", Run: func(*cobra.Command, []string) {}}
	group.AddCommand(sub)
	plain := &cobra.Command{Use: "inspect", Run: func(*cobra.Command, []string) {}}
	root.AddCommand(group, plain)

	cases := []struct {
		name string
		cmd  *cobra.Command
		args []string
		want bool
	}{
		{"bare group", group, nil, true},
		{"group help", group, []string{"help"}, true},
		{"group with another word", group, []string{"bogus"}, false},
		{"a group's subcommand", sub, nil, false},
		{"a command that is not a group", plain, nil, false},
		{"a command with help as its argument", plain, []string{"help"}, false},
	}
	for _, tc := range cases {
		if got := OnlyPrintsHelp(tc.cmd, tc.args); got != tc.want {
			t.Errorf("%s: OnlyPrintsHelp = %v, want %v", tc.name, got, tc.want)
		}
	}
}
