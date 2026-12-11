//go:build components

package componentcmd

import (
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/exitcode"
	"github.com/spf13/cobra"
)

var (
	lockConfigPath   string
	lockAllPlatforms bool
	lockPlatforms    string
	lockKeepPins     bool
)

func newLockCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lock",
		Short: "Lock collector and tool dependencies",
		Long: `Resolve collector and tool sources, verify signatures, and write lockfile.

This command fetches releases from GitHub, verifies Sigstore signatures,
and writes version + digest information to epack.lock.yaml. Entries for
components and files the config no longer lists are removed.

The lockfile captures:
  - Resolved version (e.g., v1.2.3 from ^1.2)
  - Signer identity (OIDC issuer, repository URI, ref)
  - Platform-specific binary digests

Platforms:
  By default, the platforms listed under platforms: in epack.yaml are
  locked, or the current platform if it lists none. Use --all-platforms
  to lock all available platforms, or --platform to specify platforms.

Pins:
  By default, each component resolves to the newest release its version
  range allows. With --keep-pins, a pinned version stays while its range
  allows it, and only components that are new, out of range, or from
  another source are resolved.

Examples:
  epack lock                          # Lock the configured or current platform
  epack lock --all-platforms          # Lock all platforms
  epack lock --platform linux/amd64   # Lock specific platform
  epack lock --platform linux/amd64,darwin/arm64
  epack lock --keep-pins              # Resolve only new or out-of-range components

See also:
  epack install   Lock if needed and download binaries (recommended)
  epack sync      Download binaries from existing lockfile`,
		RunE: runLock,
	}

	cmd.Flags().StringVarP(&lockConfigPath, "config", "c", "epack.yaml",
		"path to epack config file")
	cmd.Flags().BoolVar(&lockAllPlatforms, "all-platforms", false,
		"lock all available platforms (replaces existing)")
	cmd.Flags().StringVar(&lockPlatforms, "platform", "",
		"platforms to lock (comma-separated, e.g., linux/amd64,darwin/arm64)")
	cmd.Flags().BoolVar(&lockKeepPins, "keep-pins", false,
		"keep each pinned version its range still allows, and resolve only new or out-of-range components")

	return cmd
}

func runLock(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	out := getOutput(cmd)

	if err := validatePlatformFlags(lockAllPlatforms, lockPlatforms); err != nil {
		return err
	}

	cfg, err := loadConfig(lockConfigPath)
	if err != nil {
		return err
	}

	workDir, err := resolveWorkDirFromConfigPath(lockConfigPath)
	if err != nil {
		return err
	}

	locker := newLocker(workDir)

	opts := sync.LockOpts{
		AllPlatforms: lockAllPlatforms,
		Platforms:    platformsToLock(lockPlatforms, cfg),
		Prune:        true,
		KeepPins:     lockKeepPins,
	}

	progressOutput{out}.Print("Locking dependencies...\n")

	results, err := locker.Lock(ctx, cfg, opts)
	if err != nil {
		return handleComponentError(err)
	}

	// Output results
	if out.IsJSON() {
		return out.JSON(map[string]interface{}{
			"locked": results,
		})
	}

	for _, r := range results {
		out.Print("  %s\n", r.Summary())
	}

	out.Print("\nLockfile written to %s\n", lockfile.FileName)

	return nil
}

// validatePlatformFlags refuses --all-platforms with --platform, which used
// to drop --platform.
func validatePlatformFlags(allPlatforms bool, platforms string) error {
	if allPlatforms && platforms != "" {
		return &exitError{
			Exit:    exitcode.General,
			Message: "cannot combine --all-platforms with --platform",
		}
	}
	return nil
}
