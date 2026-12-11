//go:build components

// Package utilitycmd implements the utility subcommand group for epack.
// This package is only included when built with -tags components.
package utilitycmd

import (
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/spf13/cobra"
)

var insecureAllowUnpinned bool

// NewCommand returns the utility command tree with all subcommands.
func NewCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "utility",
		Aliases: []string{"util"},
		Short:   "Manage and run user-installed utilities",
		Long: `Manage and run globally installed epack utilities.

Utilities are standalone helper applications that complement the epack ecosystem.
Unlike collectors and tools (which are project-specific), utilities are installed
globally for the current user and stored in ~/.epack/.

RUNNING UTILITIES

Run an installed utility by name. Everything after the name goes to the
utility, flags included:

  epack utility <name> pack.epack
  epack utility <name> evidence.epack --format xlsx

epack's own flags, such as --insecure-allow-unpinned, go before the name.

The utility binary is verified against its lockfile digest before execution
to ensure it hasn't been tampered with (TOCTOU-safe).

INSTALLATION

Utilities are installed from the catalog with Sigstore verification:

  epack utility install <name>

The binary is installed to ~/.epack/bin/ and tracked in ~/.epack/utilities.lock.

EXIT CODES

When a utility runs, epack exits with the utility's own exit code. When it
can't run the utility:

  1      General error
  10     Utility not installed, or its binary is missing
  11     Utility binary doesn't match its lockfile digest, or the lockfile has no digest

EXAMPLES

  # Install a utility from catalog
  epack utility install <name>

  # Install a specific version
  epack utility install <name>@v1.0.0

  # List installed utilities
  epack utility list

  # Run an installed utility
  epack utility <name> pack.epack

  # Remove a utility
  epack utility remove <name>`,
		// Handle unknown subcommands as utility dispatch
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			// First arg is utility name, rest are args to pass through.
			// A "--" right after the name used to be needed, so drop one.
			utilityArgs := args[1:]
			if len(utilityArgs) > 0 && utilityArgs[0] == "--" {
				utilityArgs = utilityArgs[1:]
			}
			return dispatchUtility(cmd, args[0], utilityArgs, insecureAllowUnpinned)
		},
	}

	// Flags before the utility name are epack's. Parsing stops at the name,
	// and everything after it goes to the utility untouched.
	cmd.Flags().SetInterspersed(false)

	// Support env var for insecure-allow-unpinned
	insecureAllowUnpinned = componenttypes.InsecureAllowUnpinnedFromEnv()
	cmd.Flags().BoolVar(&insecureAllowUnpinned, "insecure-allow-unpinned", insecureAllowUnpinned,
		"skip digest verification for installed utilities (NOT RECOMMENDED); put it before the utility name")

	cmd.AddCommand(newInstallCommand())
	cmd.AddCommand(newListCommand())
	cmd.AddCommand(newRemoveCommand())

	return cmd
}
