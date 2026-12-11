//go:build components

package remotecmd

import (
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/detach"
	"github.com/locktivity/epack/internal/project"
	"github.com/locktivity/epack/internal/push"
	"github.com/locktivity/epack/internal/securityaudit"
	"github.com/locktivity/epack/internal/securitypolicy"
	"github.com/locktivity/epack/pack"
	"github.com/spf13/cobra"
)

var (
	pushEnv                   string
	pushWorkspace             string
	pushLabels                []string
	pushNotes                 string
	pushRunsPaths             []string
	pushNoRuns                bool
	pushYes                   bool
	pushDryRun                bool
	pushDetach                bool
	pushInsecureAllowUnpinned bool
)

func newPushCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "push <remote> <pack>",
		Short: "Push a pack to a remote registry",
		Long: `Push uploads an evidence pack to a remote registry.

The pack is verified locally before upload. After upload, a release
is created in the remote registry with optional labels and notes.

Run records are automatically synced after push unless --no-runs is set.

Exit codes:
  0  Pack pushed successfully
  1  Push failed (pack not found, authentication error, network error, etc.)
  2  Pack malformed/cannot open

Examples:
  # Push to Locktivity
  epack push locktivity packs/acme-prod.epack

  # Push with labels
  epack push locktivity packs/acme-prod.epack --label monthly --label soc2

  # Push to staging environment
  epack push locktivity packs/acme-prod.epack --env staging

  # Push with release notes
  epack push locktivity packs/acme-prod.epack --notes "February release"

  # Push without syncing runs
  epack push locktivity packs/acme-prod.epack --no-runs

  # Preview what would be pushed (dry-run)
  epack push locktivity packs/acme-prod.epack --dry-run

  # Push in background (returns immediately)
  epack push locktivity packs/acme-prod.epack --detach`,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) < 2 {
				return fmt.Errorf(`missing arguments

Usage: epack push <remote> <pack>

Examples:
  epack push locktivity evidence.epack
  epack push locktivity evidence.epack --env production
  epack push locktivity evidence.epack --dry-run`)
			}
			if len(args) > 2 {
				return fmt.Errorf("too many arguments: expected 2, got %d", len(args))
			}
			return nil
		},
		RunE: runPush,
	}

	cmd.Flags().StringVar(&pushEnv, "env", "", "environment to use (applies config from environments.<env>)")
	cmd.Flags().StringVar(&pushWorkspace, "workspace", "", "override target workspace")
	cmd.Flags().StringSliceVar(&pushLabels, "label", nil, "release label (can be repeated)")
	cmd.Flags().StringVar(&pushNotes, "notes", "", "release notes")
	cmd.Flags().StringSliceVar(&pushRunsPaths, "runs-path", nil, "additional path to search for run results")
	cmd.Flags().BoolVar(&pushNoRuns, "no-runs", false, "skip run syncing")
	cmd.Flags().BoolVarP(&pushYes, "yes", "y", false, "non-interactive mode (skip prompts)")
	cmd.Flags().BoolVar(&pushDryRun, "dry-run", false, "show what would be pushed without uploading")
	cmd.Flags().BoolVarP(&pushDetach, "detach", "d", false, "run in background and return immediately")
	// Support env var for insecure-allow-unpinned
	pushInsecureAllowUnpinned = componenttypes.InsecureAllowUnpinnedFromEnv()
	cmd.Flags().BoolVar(&pushInsecureAllowUnpinned, "insecure-allow-unpinned", pushInsecureAllowUnpinned,
		"allow using adapters not pinned in lockfile (NOT RECOMMENDED)")

	return cmd
}

func runPush(cmd *cobra.Command, args []string) error {
	remoteName := args[0]
	packPath := args[1]
	out := getOutput(cmd)
	ctx := cmdContext(cmd)

	packInfo, err := os.Stat(packPath)
	if os.IsNotExist(err) {
		return exitError("pack not found: %s", packPath)
	}
	if err != nil {
		return exitError("checking pack: %v", err)
	}

	if handled, err := handlePushModes(cmd, args, remoteName, packPath, packInfo.Size(), out); handled || err != nil {
		return err
	}

	resolvedRemoteCfg, err := resolveRemoteConfigForCommand(remoteName, pushEnv)
	if err != nil {
		return exitError("push failed: %v", err)
	}
	if err := validatePushFlags(os.Stderr, resolvedRemoteCfg); err != nil {
		return exitError("push failed: %v", err)
	}

	out.Verbose("Pushing to remote %q\n", remoteName)
	if pushEnv != "" {
		out.Verbose("Using environment: %s\n", pushEnv)
	}

	startTime := time.Now()
	ui := newCommandUI(out, "Uploading", "Upload failed")

	opts := push.Options{
		Secure: struct{ Frozen bool }{
			Frozen: false,
		},
		Unsafe: struct{ AllowUnpinned bool }{
			AllowUnpinned: pushInsecureAllowUnpinned,
		},
		Remote:           remoteName,
		PackPath:         packPath,
		Environment:      pushEnv,
		Workspace:        pushWorkspace,
		Labels:           pushLabels,
		Notes:            pushNotes,
		RunsPaths:        pushRunsPaths,
		NoRuns:           pushNoRuns,
		NonInteractive:   pushYes,
		Stderr:           os.Stderr,
		OnStep:           ui.onStep,
		OnUploadProgress: ui.onProgress,
		PromptInstallAdapter: func(remoteName, adapterName string) bool {
			return ui.promptInstallAdapter(remoteName, adapterName, !pushYes)
		},
	}

	result, err := push.Push(ctx, opts)
	if err != nil {
		ui.fail()
		if stderrors.Is(err, push.ErrMalformedPack) {
			return exitErrorWithCode(ExitMalformedPack, "push failed: %v", err)
		}
		return exitError("push failed: %v", err)
	}

	ui.done("Uploaded")
	return outputPushResult(out, remoteName, packPath, result, time.Since(startTime))
}

func handlePushModes(cmd *cobra.Command, args []string, remoteName, packPath string, packSize int64, out *output.Writer) (bool, error) {
	if pushDryRun {
		return true, runPushDryRun(remoteName, packPath, packSize, out)
	}
	if pushDetach {
		return true, runPushDetached(cmd, args, out)
	}
	return false, nil
}

func outputPushResult(out *output.Writer, remoteName, packPath string, result *push.Result, duration time.Duration) error {
	if len(result.SyncedRuns) > 0 || len(result.FailedRuns) > 0 {
		out.Verbose("Synced %d runs, %d failed\n", len(result.SyncedRuns), len(result.FailedRuns))
	}

	if out.IsJSON() {
		return out.JSON(map[string]interface{}{
			"pushed":         true,
			"remote":         remoteName,
			"pack":           packPath,
			"release_id":     result.Release.ReleaseID,
			"canonical_ref":  result.Release.CanonicalRef,
			"links":          result.Links,
			"synced_runs":    result.SyncedRuns,
			"failed_runs":    result.FailedRuns,
			"failed_outputs": result.FailedOutputs,
			"receipt_path":   result.ReceiptPath,
		})
	}

	out.Print("\n✓ Pushed to %s in %s\n", remoteName, formatPushDuration(duration))
	out.Print("\nRelease:\n")
	out.Print("  • ID:      %s\n", result.Release.ReleaseID)
	if result.Release.CanonicalRef != "" {
		out.Print("  • Ref:     %s\n", result.Release.CanonicalRef)
	}
	if len(result.SyncedRuns) > 0 {
		out.Print("  • Runs:    %d synced\n", len(result.SyncedRuns))
	}
	if len(result.FailedOutputs) > 0 {
		out.Print("  • Outputs: %d failed to upload\n", len(result.FailedOutputs))
		for _, fo := range result.FailedOutputs {
			out.Verbose("      %s: %s\n", fo.Path, fo.Reason)
		}
	}
	if viewURL, ok := result.Links["view"]; ok {
		out.Print("\nView:  %s\n", output.Printable(viewURL))
	}
	if shareURL, ok := result.Links["share"]; ok {
		out.Print("Share: %s\n", output.Printable(shareURL))
	}

	p := out.Palette()
	out.Print("\n%s\n", p.Dim("Next steps:"))
	out.Print("%s  epack pull %s           %s\n", p.Dim("  •"), remoteName, p.Dim("# Pull on another machine"))
	out.Print("%s  epack remote whoami %s  %s\n", p.Dim("  •"), remoteName, p.Dim("# Check auth status"))
	return nil
}

func validatePushFlags(stderr io.Writer, remoteCfg *config.RemoteConfig) error {
	if err := (securitypolicy.ExecutionPolicy{
		Frozen:        false,
		AllowUnpinned: pushInsecureAllowUnpinned,
	}).Enforce(); err != nil {
		return err
	}

	state, err := inspectRemoteInsecureState(remoteCfg)
	if err != nil {
		return err
	}
	warnRemoteCustomEndpoints(stderr, state.override)

	hasUnsafeOverrides := pushInsecureAllowUnpinned || state.override.Active()
	if err := securitypolicy.EnforceStrictProduction("push_cli", hasUnsafeOverrides); err != nil {
		return err
	}
	if hasUnsafeOverrides {
		attrs := map[string]string{}
		if pushInsecureAllowUnpinned {
			attrs["insecure_allow_unpinned"] = "true"
		}
		mergeAuditAttrs(attrs, state.attrs)
		securityaudit.Emit(securityaudit.Event{
			Type:        securityaudit.EventInsecureBypass,
			Component:   "push",
			Name:        "push",
			Description: "push command running with insecure execution override",
			Attrs:       attrs,
		})
	}
	return nil
}

// formatPushDuration formats a duration into a human-readable string.
func formatPushDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	mins := int(d.Minutes())
	secs := d.Seconds() - float64(mins*60)
	return fmt.Sprintf("%dm%.1fs", mins, secs)
}

// runPushDryRun shows what would be pushed without actually pushing.
func runPushDryRun(remoteName, packPath string, packSize int64, out *output.Writer) error {
	// Open pack to get metadata
	p, err := pack.Open(packPath)
	if err != nil {
		return exitErrorWithCode(ExitMalformedPack, "failed to open pack: %v", err)
	}
	defer func() { _ = p.Close() }()
	if err := p.VerifyIntegrity(); err != nil {
		return exitErrorWithCode(ExitMalformedPack, "pack verification failed: %v", err)
	}

	manifest := p.Manifest()

	// Count artifacts
	artifactCount := 0
	for _, artifact := range manifest.Artifacts {
		if artifact.Type == "embedded" {
			artifactCount++
		}
	}

	attestationCount := len(p.ListAttestations())

	// Try to load remote config for additional context
	var workspace, environment string
	var configLabels []string

	projectRoot, err := project.FindRoot("")
	if err == nil {
		configPath := filepath.Join(projectRoot, "epack.yaml")
		if cfg, err := config.Load(configPath); err == nil {
			if remoteCfg, ok := cfg.Remotes[remoteName]; ok {
				workspace = remoteCfg.Target.Workspace
				environment = remoteCfg.Target.Environment
				configLabels = remoteCfg.Release.Labels

				// Apply environment overrides
				if pushEnv != "" {
					if envCfg, ok := cfg.Environments[pushEnv]; ok {
						if envRemoteCfg, ok := envCfg.Remotes[remoteName]; ok {
							if envRemoteCfg.Target.Workspace != "" {
								workspace = envRemoteCfg.Target.Workspace
							}
							if envRemoteCfg.Target.Environment != "" {
								environment = envRemoteCfg.Target.Environment
							}
							if len(envRemoteCfg.Release.Labels) > 0 {
								configLabels = envRemoteCfg.Release.Labels
							}
						}
					}
				}
			}
		}
	}

	// CLI workspace override takes precedence
	if pushWorkspace != "" {
		workspace = pushWorkspace
	}

	// Merge labels from config and CLI
	allLabels := append([]string{}, configLabels...)
	allLabels = append(allLabels, pushLabels...)

	// JSON output
	if out.IsJSON() {
		return out.JSON(map[string]interface{}{
			"dry_run":      true,
			"remote":       remoteName,
			"pack":         packPath,
			"stream":       manifest.Stream,
			"size":         packSize,
			"artifacts":    artifactCount,
			"attestations": attestationCount,
			"workspace":    workspace,
			"environment":  environment,
			"labels":       allLabels,
			"notes":        pushNotes,
			"sync_runs":    !pushNoRuns,
		})
	}

	// Human-readable output
	palette := out.Palette()
	out.Print("Would push %s → %s\n\n", packPath, remoteName)

	out.Print("%s\n", palette.Bold("Pack:"))
	out.Print("  Path:         %s\n", packPath)
	out.Print("  Stream:       %s\n", manifest.Stream)
	out.Print("  Size:         %s\n", output.FormatBytes(packSize))
	out.Print("  Artifacts:    %d\n", artifactCount)
	if attestationCount > 0 {
		out.Print("  Attestations: %d\n", attestationCount)
	}

	out.Print("\n%s\n", palette.Bold("Target:"))
	out.Print("  Remote:       %s\n", remoteName)
	if workspace != "" {
		out.Print("  Workspace:    %s\n", workspace)
	}
	if environment != "" {
		out.Print("  Environment:  %s\n", environment)
	}
	if pushEnv != "" {
		out.Print("  Config env:   %s\n", pushEnv)
	}

	if len(allLabels) > 0 || pushNotes != "" {
		out.Print("\n%s\n", palette.Bold("Release:"))
		if len(allLabels) > 0 {
			out.Print("  Labels:       %v\n", allLabels)
		}
		if pushNotes != "" {
			out.Print("  Notes:        %s\n", pushNotes)
		}
	}

	out.Print("\n%s\n", palette.Bold("Options:"))
	out.Print("  Sync runs:    %v\n", !pushNoRuns)

	return nil
}

// runPushDetached spawns a background push process and returns immediately.
func runPushDetached(cmd *cobra.Command, args []string, out *output.Writer) error {
	// The background push gets the flags given here, plus --yes and --ci
	// since nobody is there to answer a prompt or watch a spinner.
	flags := append(detach.ForwardFlags(cmd.Flags()), "--yes", "--ci")

	// Spawn background process
	result, err := detach.Spawn(detach.Options{
		Command: "push",
		Args:    args,
		Flags:   flags,
	})
	if err != nil {
		return exitError("failed to start background process: %v", err)
	}

	// Output result
	if out.IsJSON() {
		return out.JSON(map[string]interface{}{
			"detached": true,
			"job_id":   result.JobID,
			"pid":      result.PID,
			"log_path": result.LogPath,
		})
	}

	out.Success("Push started in background")
	out.Print("  Job ID:  %s\n", result.JobID)
	out.Print("  PID:     %d\n", result.PID)
	out.Print("  Log:     %s\n", result.LogPath)
	out.Print("\n")
	out.Print("Check status with: epack jobs %s\n", result.JobID)
	out.Print("View logs with:    tail -f %s\n", result.LogPath)

	return nil
}
