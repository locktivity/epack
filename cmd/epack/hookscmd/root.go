//go:build components

package hookscmd

import (
	"github.com/locktivity/epack/internal/cmdutil"
	"github.com/spf13/cobra"
)

// NewCommand returns the hooks command tree.
func NewCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hooks",
		Short: "Run portable project hooks",
		Long: `Run portable project hooks from .epack/hooks.

Hooks are executed via sh so generated runners can call the same command
across Unix shells, Git Bash, and WSL without relying on executable bits.`,
	}
	cmdutil.RefuseUnknownSubcommands(cmd)
	cmd.AddCommand(newRunCommand())
	return cmd
}
