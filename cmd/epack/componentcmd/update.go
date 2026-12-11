//go:build components

package componentcmd

import (
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/spf13/cobra"
)

var (
	updateConfigPath string
)

func newUpdateCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update [components...]",
		Short: "Update component dependencies",
		Long: `Update specific collectors or tools to latest matching version.

If no components are specified, updates all collectors and tools.
Components are identified by name - the command will find whether
each is a collector or tool in your config.

Examples:
  epack update                    # Update all collectors and tools
  epack update github             # Update only 'github' component
  epack update github aws ask     # Update multiple components`,
		RunE: runUpdate,
	}

	cmd.Flags().StringVarP(&updateConfigPath, "config", "c", "epack.yaml",
		"path to epack config file")

	return cmd
}

// NewUpdateCommand returns the update command (epack update).
func NewUpdateCommand() *cobra.Command {
	return newUpdateCommand()
}

func runUpdate(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	out := getOutput(cmd)

	cfg, err := loadConfig(updateConfigPath)
	if err != nil {
		return err
	}

	// Filter to specified components if any
	if len(args) > 0 {
		cfg, err = filterConfigComponents(cfg, args)
		if err != nil {
			return err
		}
	}

	workDir, err := resolveWorkDirFromConfigPath(updateConfigPath)
	if err != nil {
		return err
	}

	locker := newLocker(workDir)

	// The locker also keeps the platforms the lockfile already has.
	opts := sync.LockOpts{
		Platforms: platformsToLock("", cfg),
	}

	progressOutput{out}.Print("Updating dependencies...\n")

	results, err := locker.Lock(ctx, cfg, opts)
	if err != nil {
		return handleComponentError(err)
	}

	// Output results
	if out.IsJSON() {
		return out.JSON(map[string]interface{}{
			"updated": results,
		})
	}

	changed := false
	for _, r := range results {
		out.Print("  %s\n", r.Summary())
		changed = changed || r.IsNew || r.Updated
	}

	if changed {
		out.Print("\nLockfile updated\n")
	} else {
		out.Print("\nNo versions changed\n")
	}

	return nil
}
