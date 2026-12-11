package cmd

import (
	"errors"
	"path"
	"path/filepath"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack"
	"github.com/spf13/cobra"
)

var (
	extractOutput string
	extractAll    bool
	extractFilter string
	extractForce  bool
	extractDryRun bool
)

func init() {
	rootCmd.AddCommand(extractCmd)

	extractCmd.Flags().StringVarP(&extractOutput, "output", "o", ".", "output directory")
	extractCmd.Flags().BoolVar(&extractAll, "all", false, "extract all artifacts")
	extractCmd.Flags().StringVar(&extractFilter, "filter", "", "filter by path pattern (glob)")
	extractCmd.Flags().BoolVar(&extractForce, "force", false, "overwrite existing files")
	extractCmd.Flags().BoolVar(&extractDryRun, "dry-run", false, "show what would be extracted without writing files")
}

var extractCmd = &cobra.Command{
	Use:        "extract <pack> [artifact-paths...]",
	Short:      "Extract artifacts from a pack",
	SuggestFor: []string{"unpack", "export"},
	Long: `Extract artifacts from an evidence pack to the filesystem.

By default, artifacts are extracted to the current directory, preserving
the artifacts/ subdirectory structure. Use --output to specify a different
destination.

--filter keeps only the artifacts whose path or file name matches the
pattern. It narrows --all or the named paths, and selects from every
artifact when used alone.

Examples:
  # Extract specific artifacts
  epack extract evidence.epack artifacts/config.json

  # Extract all artifacts
  epack extract --all evidence.epack

  # Extract to specific directory
  epack extract --all -o ./extracted evidence.epack

  # Extract matching a pattern
  epack extract --filter "*.json" evidence.epack

  # Force overwrite existing files
  epack extract --all --force evidence.epack

  # Preview what would be extracted (dry-run)
  epack extract --all --dry-run evidence.epack`,
	Args: func(cmd *cobra.Command, args []string) error {
		if len(args) < 1 {
			return exitError(`missing pack file argument

Usage: epack extract <pack> [artifact-paths...]

Examples:
  epack extract evidence.epack --all           # Extract all artifacts
  epack extract evidence.epack artifacts/*.json # Extract specific paths
  epack extract --dry-run evidence.epack --all  # Preview extraction`)
		}
		return nil
	},
	RunE: runExtract,
}

func runExtract(cmd *cobra.Command, args []string) error {
	packPath := args[0]
	requestedPaths := args[1:]
	out := outputWriter()

	if err := checkExtractSelection(packPath, requestedPaths); err != nil {
		return err
	}
	if _, err := path.Match(extractFilter, ""); err != nil {
		return exitError("invalid --filter pattern %q: %v", extractFilter, err)
	}

	// Open the pack
	p, err := pack.Open(packPath)
	if err != nil {
		return packOpenError(packPath, err)
	}
	defer func() { _ = p.Close() }()

	// Checked here rather than inside Extract so a dry run fails the same way.
	if err := p.VerifyIntegrity(); err != nil {
		return exitError("failed to extract artifacts: integrity verification failed: %v", err)
	}

	// Dry-run mode: show what would be extracted without writing files
	if extractDryRun {
		return runExtractDryRun(p, requestedPaths, out)
	}

	// Extract artifacts
	result, err := p.Extract(pack.ExtractOptions{
		OutputDir:           extractOutput,
		Paths:               requestedPaths,
		All:                 extractAll,
		Filter:              extractFilter,
		Force:               extractForce,
		SkipPreVerification: true,
	})
	if errors.Is(err, pack.ErrArtifactExists) {
		return exitError("failed to extract artifacts: %v (use --force to overwrite)\n\nArtifacts extracted before it stay on disk. The rest were not extracted.", err)
	}
	if err != nil {
		return exitError("failed to extract artifacts: %v", err)
	}

	if out.IsJSON() {
		extracted := result.Extracted
		if extracted == nil {
			extracted = []string{}
		}
		return out.JSON(map[string]interface{}{
			"extracted": extracted,
			"count":     len(extracted),
			"output":    extractOutput,
		})
	}

	if len(result.Extracted) == 0 {
		out.Print("No artifacts to extract\n")
		return nil
	}

	out.Success("Extracted %d artifact(s) to %s", len(result.Extracted), extractOutput)
	// Extract returns absolute paths, and Rel fails from a relative base.
	base, _ := filepath.Abs(extractOutput)
	for _, extractedPath := range result.Extracted {
		// Show path relative to output dir if possible
		relPath, err := filepath.Rel(base, extractedPath)
		if err != nil {
			relPath = extractedPath
		}
		out.Print("  %s\n", filepath.ToSlash(relPath))
	}

	return nil
}

// checkExtractSelection fails a run that names no artifacts and sets neither
// --all nor --filter, saying which flags select them.
func checkExtractSelection(packPath string, requestedPaths []string) error {
	if len(requestedPaths) > 0 || extractAll || extractFilter != "" {
		return nil
	}
	return exitError(`no artifacts selected. Name the artifact paths to extract, or use --all or --filter.

Examples:
  epack extract %[1]s --all
  epack extract %[1]s --filter "*.json"
  epack list artifacts %[1]s   # See the artifact paths`, packPath)
}

func runExtractDryRun(p *pack.Pack, requestedPaths []string, out *output.Writer) error {
	toExtract, err := p.SelectArtifacts(pack.ExtractOptions{
		Paths:  requestedPaths,
		All:    extractAll,
		Filter: extractFilter,
	})
	if err != nil {
		return exitError("%v", err)
	}

	totalSize := calculateTotalArtifactSize(toExtract)

	if out.IsJSON() {
		paths := artifactPaths(toExtract)
		return out.JSON(map[string]interface{}{
			"dry_run":       true,
			"would_extract": paths,
			"count":         len(toExtract),
			"total_size":    totalSize,
			"output":        extractOutput,
		})
	}

	if len(toExtract) == 0 {
		out.Print("No artifacts would be extracted\n")
		return nil
	}

	out.Print("Would extract %d artifact(s) to %s (%s total)\n\n",
		len(toExtract), extractOutput, output.FormatBytes(totalSize))

	for _, artifact := range toExtract {
		size := "?"
		if artifact.Size != nil {
			s, _ := artifact.Size.Int64()
			size = output.FormatBytes(s)
		}
		out.Print("  %-50s %s\n", artifact.Path, out.Palette().Dim(size))
	}

	return nil
}

func calculateTotalArtifactSize(artifacts []pack.Artifact) int64 {
	var total int64
	for _, artifact := range artifacts {
		if artifact.Size != nil {
			size, _ := artifact.Size.Int64()
			total += size
		}
	}
	return total
}

func artifactPaths(artifacts []pack.Artifact) []string {
	paths := make([]string, len(artifacts))
	for i, a := range artifacts {
		paths[i] = a.Path
	}
	return paths
}
