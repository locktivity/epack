package cmdutil

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// RefuseUnknownSubcommands makes a command group fail an unknown subcommand
// the way cobra fails an unknown command at the root, and print its help
// when run bare or with "help". Cobra checks only the root, so a group
// would otherwise print its help and exit 0 for any word.
func RefuseUnknownSubcommands(cmd *cobra.Command) {
	cmd.Args = refuseUnknownSubcommand
	cmd.SuggestionsMinimumDistance = 2
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		return cmd.Help()
	}
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[groupAnnotation] = "true"
}

// groupAnnotation marks a command RefuseUnknownSubcommands set up.
const groupAnnotation = "epack.group"

// OnlyPrintsHelp reports whether cmd is a group RefuseUnknownSubcommands
// set up and args make it print its help, which is all it does.
func OnlyPrintsHelp(cmd *cobra.Command, args []string) bool {
	_, group := cmd.Annotations[groupAnnotation]
	return group && asksForHelp(args)
}

func asksForHelp(args []string) bool {
	return len(args) == 0 || args[0] == "help"
}

// refuseUnknownSubcommand suggests the group's subcommands that are close
// to the word, and a top-level command of the same name, such as epack lock
// for epack collector lock.
func refuseUnknownSubcommand(cmd *cobra.Command, args []string) error {
	if asksForHelp(args) {
		return nil
	}
	var suggestions []string
	for _, name := range cmd.SuggestionsFor(args[0]) {
		suggestions = append(suggestions, cmd.CommandPath()+" "+name)
	}
	for _, top := range cmd.Root().Commands() {
		if top != cmd && top.Name() == args[0] && top.IsAvailableCommand() {
			suggestions = append(suggestions, top.CommandPath())
		}
	}
	msg := fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath())
	if len(suggestions) > 0 {
		msg += "\n\nDid you mean this?\n\t" + strings.Join(suggestions, "\n\t")
	}
	return errors.New(msg)
}
