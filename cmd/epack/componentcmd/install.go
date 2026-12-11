//go:build components

package componentcmd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/locktivity/epack/cmd/epack/utilitycmd"
	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/exitcode"
	"github.com/locktivity/epack/internal/platform"
	"github.com/spf13/cobra"
)

var (
	installConfigPath   string
	installFrozen       bool
	installAllPlatforms bool
	installPlatforms    string
)

func newInstallCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Lock and sync dependencies",
		Long: `Resolve versions and download dependencies in one command.

This command locks collectors, tools, and remotes if needed, then syncs (downloads)
any missing binaries for the current platform. It's equivalent to running
'epack lock' followed by 'epack sync'.

Subcommands:
  epack install tool <name>        Install a tool from the catalog
  epack install collector <name>   Install a collector from the catalog
  epack install remote <name>      Install a remote from the catalog
  epack install utility <name>     Install a user-global utility

In non-frozen mode (default):
  1. Locks collectors/tools/remotes if lockfile is missing or stale, or
     adds the platforms --all-platforms or --platform names (pinned
     versions stay)
  2. Downloads any missing binaries for the current platform
  3. Verifies Sigstore signatures and digests

In frozen mode (--frozen):
  1. Verifies lockfile exists and matches config
  2. Verifies all binaries are installed with correct digests
  (No downloads or lockfile updates)

In CI, run ` + "`epack sync --locked`" + ` on a clean machine. ` + "`--frozen`" + ` only checks
binaries that are already installed and never downloads.

Examples:
  epack install                    # Lock if needed, download binaries
  epack install tool validate      # Install a tool from catalog
  epack install collector github   # Install a collector from catalog
  epack install remote locktivity  # Install a remote from catalog
  epack install utility <name>     # Install a user-global utility
  epack install --all-platforms    # Lock all platforms, download current
  epack install --frozen           # Verify installed binaries, never download

See also:
  epack lock      Lock dependencies without downloading
  epack sync      Download from existing lockfile
  epack collect   Lock, sync, run collectors, and build pack`,
		RunE: runInstall,
	}

	cmd.Flags().StringVarP(&installConfigPath, "config", "c", "epack.yaml",
		"path to epack config file")
	cmd.Flags().BoolVar(&installFrozen, "frozen", false,
		"verify installed binaries and fail on any mismatch; never downloads")
	cmd.Flags().BoolVar(&installAllPlatforms, "all-platforms", false,
		"lock all available platforms")
	cmd.Flags().StringVar(&installPlatforms, "platform", "",
		"platforms to lock (comma-separated, e.g., linux/amd64,darwin/arm64)")

	// Add subcommands for installing from catalog
	cmd.AddCommand(newInstallToolCommand())
	cmd.AddCommand(newInstallCollectorCommand())
	cmd.AddCommand(newInstallRemoteCommand())
	cmd.AddCommand(utilitycmd.NewInstallUtilityCommand())

	return cmd
}

func runInstall(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	out := getOutput(cmd)

	if err := validateInstallFlags(); err != nil {
		return err
	}

	cfg, err := loadConfig(installConfigPath)
	if err != nil {
		return err
	}

	workDir, err := resolveWorkDirFromConfigPath(installConfigPath)
	if err != nil {
		return err
	}

	if installFrozen {
		return runInstallFrozen(ctx, cfg, workDir, out)
	}
	return runInstallAuto(ctx, cfg, workDir, out)
}

// validateInstallFlags refuses flag pairs where one would be dropped.
func validateInstallFlags() error {
	if installFrozen && installAllPlatforms {
		return &exitError{
			Exit:    exitcode.General,
			Message: "cannot combine --frozen with --all-platforms; --frozen never changes the lockfile",
		}
	}
	if installFrozen && installPlatforms != "" {
		return &exitError{
			Exit:    exitcode.General,
			Message: "cannot combine --frozen with --platform; --frozen never changes the lockfile",
		}
	}
	return validatePlatformFlags(installAllPlatforms, installPlatforms)
}

// runInstallFrozen runs in strict CI mode: no auto-lock, no downloads.
func runInstallFrozen(ctx context.Context, cfg *config.JobConfig, workDir string, out *output.Writer) error {
	progressOutput{out}.Print("Installing dependencies (frozen mode)...\n")

	syncer := newSyncer(workDir)

	syncOpts := sync.SyncOpts{
		Secure: sync.SyncSecureOptions{
			Frozen: true,
		},
	}

	results, err := syncer.Sync(ctx, cfg, syncOpts)
	if err != nil {
		return handleComponentError(err)
	}

	if out.IsJSON() {
		return printInstallJSON(out, nil, results)
	}

	for _, r := range results {
		if r.Verified {
			out.Print("  verified %s\n", r.DisplayName())
		}
	}

	out.Print("\nAll dependencies verified\n")
	return nil
}

// runInstallAuto runs with auto-lock and auto-sync.
func runInstallAuto(ctx context.Context, cfg *config.JobConfig, workDir string, out *output.Writer) error {
	progress := progressOutput{out}
	progress.Print("Installing dependencies...\n")

	lockfilePath := filepath.Join(workDir, lockfile.FileName)
	platform := platform.Key(runtime.GOOS, runtime.GOARCH)

	// Check if we need to lock
	needsLock := false
	keepPins := false
	lockfileUpdated := false
	var lockResults []sync.LockResult

	if cfg.NeedsLocking() {
		lf, err := lockfile.Load(lockfilePath)
		if os.IsNotExist(err) {
			needsLock = true
		} else if err != nil {
			return &exitError{
				Exit:    exitcode.General,
				Message: fmt.Sprintf("loading lockfile: %v", err),
			}
		} else {
			// Check if lockfile needs updating (collectors, tools, remotes, profiles, overlays)
			needsLock = lockfileNeedsUpdate(cfg, lf, platform, workDir)
		}
		// A platform flag adds platforms to a current lockfile without
		// moving its pins to newer releases.
		if !needsLock && (installAllPlatforms || installPlatforms != "") {
			needsLock, keepPins = true, true
		}
	}

	if needsLock {
		progress.Print("Locking dependencies...\n")
		before, _ := os.ReadFile(lockfilePath)
		locker := newLocker(workDir)

		lockOpts := sync.LockOpts{
			AllPlatforms: installAllPlatforms,
			Platforms:    platformsToLock(installPlatforms, cfg),
			Prune:        true,
			KeepPins:     keepPins,
		}

		results, err := locker.Lock(ctx, cfg, lockOpts)
		if err != nil {
			return handleComponentError(err)
		}

		for _, r := range results {
			progress.Print("  %s\n", r.Summary())
		}
		lockResults = results
		after, _ := os.ReadFile(lockfilePath)
		lockfileUpdated = !bytes.Equal(before, after)
	}

	// Sync (download missing binaries)
	syncer := newSyncer(workDir)
	syncOpts := sync.SyncOpts{
		Secure: sync.SyncSecureOptions{
			Frozen: false,
		},
	}

	syncResults, err := syncer.Sync(ctx, cfg, syncOpts)
	if err != nil {
		return handleComponentError(err)
	}

	if out.IsJSON() {
		return printInstallJSON(out, lockResults, syncResults)
	}

	for _, r := range syncResults {
		if r.Skipped {
			// External binary, skip output
		} else if r.Installed {
			out.Print("  installed %s\n", r.DisplayName())
		} else if r.Verified {
			out.Print("  verified %s\n", r.DisplayName())
		}
	}

	out.Print("\nAll dependencies installed\n")

	// Remind user to commit lockfile if it was updated
	if lockfileUpdated {
		out.Print("Lockfile was updated. Remember to commit %s\n", lockfile.FileName)
	}

	return nil
}

// printInstallJSON prints what install locked and synced, with empty lists
// rather than null.
func printInstallJSON(out *output.Writer, locked []sync.LockResult, synced []sync.SyncResult) error {
	if locked == nil {
		locked = []sync.LockResult{}
	}
	if synced == nil {
		synced = []sync.SyncResult{}
	}
	return out.JSON(map[string]interface{}{
		"locked": locked,
		"synced": synced,
	})
}
