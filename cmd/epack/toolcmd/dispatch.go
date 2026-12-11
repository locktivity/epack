//go:build components

package toolcmd

import (
	"context"
	"fmt"
	"io"

	"github.com/locktivity/epack/internal/dispatch"
	"github.com/locktivity/epack/internal/project"
	"github.com/locktivity/epack/internal/securityaudit"
	"github.com/locktivity/epack/internal/securitypolicy"
	"github.com/spf13/cobra"
)

// cobraOutput adapts cobra.Command to dispatch.Output interface.
type cobraOutput struct {
	cmd *cobra.Command
}

func (o *cobraOutput) Stderr() interface{ Write([]byte) (int, error) } {
	return o.cmd.ErrOrStderr()
}

// dispatchTool parses wrapper flags in the CLI layer and delegates to dispatch.
// Flag parsing is done here (CLI layer) to keep dispatch focused on core logic.
func dispatchTool(cmd *cobra.Command, toolName string, args []string) error {
	// Parse wrapper flags in CLI layer
	cliFlags, toolArgs, err := ParseWrapperArgs(args)
	if err != nil {
		return err
	}
	if err := validateDispatchFlags(cmd.Context(), cmd.ErrOrStderr(), cliFlags.InsecureAllowUnpinned); err != nil {
		return err
	}

	// Convert CLI flags to dispatch flags
	flags := dispatch.WrapperFlags{
		PackPath:              cliFlags.PackPath,
		OutputDir:             cliFlags.OutputDir,
		JSONMode:              cliFlags.JSONMode,
		QuietMode:             cliFlags.QuietMode,
		HasSeparator:          cliFlags.HasSeparator,
		InsecureAllowUnpinned: cliFlags.InsecureAllowUnpinned,
	}

	// Delegate to dispatch with pre-parsed flags
	// Use cmd.Context() to enable cancellation (e.g., Ctrl+C)
	out := &cobraOutput{cmd: cmd}
	return dispatch.ToolWithFlags(cmd.Context(), out, toolName, toolArgs, flags)
}

func validateDispatchFlags(ctx context.Context, stderr io.Writer, insecureAllowUnpinned bool) error {
	_ = ctx
	_ = stderr
	if err := (securitypolicy.ExecutionPolicy{
		Frozen:        false,
		AllowUnpinned: insecureAllowUnpinned,
	}).Enforce(); err != nil {
		return err
	}
	if err := securitypolicy.EnforceStrictProduction("dispatch_cli", insecureAllowUnpinned); err != nil {
		return err
	}
	if insecureAllowUnpinned {
		attrs := map[string]string{
			"insecure_allow_unpinned": fmt.Sprintf("%t", insecureAllowUnpinned),
		}
		securityaudit.Emit(securityaudit.Event{
			Type:        securityaudit.EventInsecureBypass,
			Component:   "dispatch",
			Name:        "dispatch",
			Description: "dispatch command running with insecure unpinned override",
			Attrs:       attrs,
		})
	}
	return nil
}

// findProjectRoot searches upward from dir for epack.yaml.
// Returns the directory containing epack.yaml, or error if not found.
// This is used by list.go and info.go for discovering the project root.
func findProjectRoot(dir string) (string, error) {
	return project.FindRoot(dir)
}
