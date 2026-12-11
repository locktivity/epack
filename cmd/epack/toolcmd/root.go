//go:build components

// Package toolcmd implements the tool subcommand group for epack.
// This package is only included when built with -tags components.
package toolcmd

import (
	"fmt"

	"github.com/locktivity/epack/internal/tool"
	"github.com/spf13/cobra"
)

// NewCommand returns the tool command tree with all subcommands.
func NewCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tool",
		Short: "Run tools on evidence packs",
		Long: `Run tools that operate on signed evidence packs.

Tools are standalone binaries that operate on packs and produce derived outputs.
Unlike collectors (which gather evidence), tools process existing pack contents.

INVOCATION STYLES

Every tool must be configured under tools: in epack.yaml and locked with
'epack lock'. Configured tools are promoted to top-level commands:

  epack ask --pack vendor.epack "What controls exist?"
  epack policy --pack vendor.epack

'epack tool <name>' runs the same configured tools by name.

WRAPPER FLAGS

These flags control the wrapper behavior and must appear before tool arguments:

  --pack, -p <path>        Specify pack path
  --output-dir, -o <path>  Override output location
  --json                   Enable JSON output mode
  --quiet, -q              Suppress progress output

Wrapper flags can also be set via environment variables:

  EPACK_PACK         Path to evidence pack
  EPACK_OUTPUT_DIR   Override output directory
  EPACK_JSON=true    Enable JSON output mode
  EPACK_QUIET=true   Suppress progress output

CLI flags take precedence over environment variables.

OUTPUT LOCATION

Each run writes result.json and its outputs to a folder of its own:

  <basename>.runs/tools/<name>/<run-id>/   with a pack (sample.epack -> sample.runs/)
  <state>/runs/<name>/<run-id>/            without a pack

<state> is $XDG_STATE_HOME/epack when XDG_STATE_HOME is set (not on Windows),
or else:

  ~/.local/state/epack on Linux
  ~/Library/Application Support/epack on macOS
  %LOCALAPPDATA%\epack on Windows

--output-dir <path> takes the place of <basename>.runs or <state>.

EXIT CODES

` + toolExitCodes + `

EXAMPLES

  # List available tools
  epack tool list

  # Run a configured tool (top-level)
  epack ask --pack vendor.epack "What controls exist?"

  # Run with environment variables
  EPACK_PACK=vendor.epack epack ask "What controls exist?"

  # Get tool capabilities
  epack tool info ask`,
		// Handle dynamic tool dispatch when the first arg isn't a known subcommand
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}

			// First arg is the tool name, rest are passed through
			toolName := args[0]
			toolArgs := args[1:]

			return dispatchTool(cmd, toolName, toolArgs)
		},
		// Don't validate args - we handle unknown subcommands as tool names
		Args: cobra.ArbitraryArgs,
	}

	// Flags before the tool name (--help and global flags) are epack's, so
	// they take effect before the root's pre-run. Parsing stops at the tool
	// name, and everything after it goes to the tool untouched.
	cmd.Flags().SetInterspersed(false)

	// Add subcommands - these will be checked before RunE is called
	cmd.AddCommand(newListCommand())
	cmd.AddCommand(newInfoCommand())
	cmd.AddCommand(newSourceCommand())
	cmd.AddCommand(newVerifyCommand())
	cmd.AddCommand(newCatalogCommand())

	return cmd
}

// toolExitCodes lists the exit codes of a tool run, for the help of
// 'epack tool' and of each configured tool's top-level command.
const toolExitCodes = `  0      Tool succeeded
  1      General error, or the tool exited 1 or with 10 or more
  2-9    The tool's own exit code
  10     Tool binary not found
  11     Tool binary doesn't match its lockfile digest
  12     Pack not found or failed verification
  13     epack.yaml or the lockfile is missing or invalid, or doesn't configure or lock the tool
  14     Run directory could not be created
  15     Tool config or credentials could not be prepared
  16     Pack required but not provided
  17     A tool run or output this tool requires is missing for the pack`

// NewRunCommand creates a standalone command for running a specific tool.
// This is registered directly under the root command for configured tools,
// enabling ergonomic invocation like 'epack ask' instead of 'epack tool ask'.
func NewRunCommand(toolName, description string) *cobra.Command {
	return &cobra.Command{
		Use:   toolName + " [--pack <path>] [--output-dir <path>] [--json] [--quiet] [tool-args...]",
		Short: description,
		Long: fmt.Sprintf(`Run the %[1]s tool on an evidence pack.

Wrapper flags:
  --pack, -p <path>        Specify pack path (or set EPACK_PACK)
  --output-dir, -o <path>  Override output location (or set EPACK_OUTPUT_DIR)
  --json                   Enable JSON output mode (or set EPACK_JSON=true)
  --quiet, -q              Suppress progress output (or set EPACK_QUIET=true)

All other arguments are passed to the tool. --help or -h shows this help
when it comes first. Everything after -- goes to the tool, so the tool's
own help is 'epack %[1]s -- --help'. A tool that needs a pack needs it there
too: 'epack %[1]s -p vendor.epack -- --help'.

Exit codes:
%[2]s

Examples:
  epack %[1]s --pack vendor.epack
  EPACK_PACK=vendor.epack epack %[1]s
  epack %[1]s -p vendor.epack --json
  epack %[1]s -- --help`, toolName, toolExitCodes),
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 && (args[0] == "--help" || args[0] == "-h") {
				return cmd.Help()
			}
			return dispatchTool(cmd, toolName, args)
		},
	}
}

// GetConfiguredToolNames returns the names of tools configured in epack.yaml.
// This is used by cmd/epack/cmd to register configured tools as top-level commands.
// Returns nil if no epack.yaml is found or if there's an error loading it.
func GetConfiguredToolNames() []string {
	// Delegate to internal/tool service layer
	return tool.GetConfiguredToolNames("")
}
