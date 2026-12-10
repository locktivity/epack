package cmd

import (
	"path"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack"
	"github.com/spf13/cobra"
)

var (
	listLong   bool
	listFilter string
)

func init() {
	rootCmd.AddCommand(listCmd)
	listCmd.AddCommand(listArtifactsCmd)
	listCmd.AddCommand(listAttestationsCmd)
	listCmd.AddCommand(listSourcesCmd)

	listArtifactsCmd.Flags().BoolVarP(&listLong, "long", "l", false, "detailed information")
	listArtifactsCmd.Flags().StringVar(&listFilter, "filter", "", "filter by path pattern (glob)")
	listAttestationsCmd.Flags().StringVar(&listFilter, "filter", "", "filter by path pattern (glob)")
	listSourcesCmd.Flags().BoolVarP(&listLong, "long", "l", false, "detailed information")
	listSourcesCmd.Flags().StringVar(&listFilter, "filter", "", "filter by source name (glob)")
}

var listCmd = &cobra.Command{
	Use:        "list [pack]",
	Short:      "List pack contents",
	SuggestFor: []string{"ls"},
	Long: `List artifacts, attestations, or sources in an evidence pack.

When called with just a pack path, shows a summary of all contents.
Use subcommands for filtered listings.

Examples:
  epack list evidence.epack                  # Show all contents
  epack list artifacts evidence.epack        # List only artifacts
  epack list attestations evidence.epack     # List only attestations
  epack list sources evidence.epack          # List only sources`,
	Args: cobra.MaximumNArgs(1),
	RunE: runListAll,
}

var listArtifactsCmd = &cobra.Command{
	Use:   "artifacts <pack>",
	Short: "List artifacts in the pack",
	Long: `List all artifacts declared in the pack manifest.

Examples:
  # List artifact paths
  epack list artifacts evidence.epack

  # Detailed listing with size and content type
  epack list artifacts -l evidence.epack

  # Filter by path pattern
  epack list artifacts --filter "*.json" evidence.epack`,
	Args: cobra.ExactArgs(1),
	RunE: runListArtifacts,
}

var listAttestationsCmd = &cobra.Command{
	Use:   "attestations <pack>",
	Short: "List attestations in the pack",
	Long: `List all attestation files in the pack.

Examples:
  epack list attestations evidence.epack`,
	Args: cobra.ExactArgs(1),
	RunE: runListAttestations,
}

var listSourcesCmd = &cobra.Command{
	Use:   "sources <pack>",
	Short: "List sources in the pack",
	Long: `List all source collectors declared in the manifest.

Examples:
  # List source names and versions
  epack list sources evidence.epack

  # Detailed listing with each source's artifact count
  epack list sources -l evidence.epack

  # Filter by source name
  epack list sources --filter "okta*" evidence.epack`,
	Args: cobra.ExactArgs(1),
	RunE: runListSources,
}

func runListAll(cmd *cobra.Command, args []string) error {
	// If no pack path provided, show help
	if len(args) == 0 {
		return cmd.Help()
	}

	packPath := args[0]
	out := outputWriter()

	p, err := pack.Open(packPath)
	if err != nil {
		return packOpenError(packPath, err)
	}
	defer func() { _ = p.Close() }()

	manifest := p.Manifest()
	attestations := p.ListAttestations()

	// JSON output
	if out.IsJSON() {
		return out.JSON(map[string]interface{}{
			"artifacts":    manifest.Artifacts,
			"attestations": attestations,
			"sources":      manifest.Sources,
		})
	}

	// The section headers tell the three lists apart, so --quiet keeps them.
	palette := out.Palette()

	// Artifacts section
	out.PrintAlways("%s (%d)\n", palette.Bold("Artifacts"), len(manifest.Artifacts))
	if len(manifest.Artifacts) == 0 {
		out.PrintAlways("  none\n")
	} else {
		for _, a := range manifest.Artifacts {
			out.PrintAlways("  %s\n", a.Path)
		}
	}
	out.PrintAlways("\n")

	// Attestations section
	out.PrintAlways("%s (%d)\n", palette.Bold("Attestations"), len(attestations))
	if len(attestations) == 0 {
		out.PrintAlways("  none\n")
	} else {
		for _, a := range attestations {
			out.PrintAlways("  %s\n", a)
		}
	}
	out.PrintAlways("\n")

	// Sources section
	out.PrintAlways("%s (%d)\n", palette.Bold("Sources"), len(manifest.Sources))
	if len(manifest.Sources) == 0 {
		out.PrintAlways("  none\n")
	} else {
		for _, s := range manifest.Sources {
			if s.Version != "" {
				out.PrintAlways("  %s:%s\n", s.Name, s.Version)
			} else {
				out.PrintAlways("  %s\n", s.Name)
			}
		}
	}

	return nil
}

func runListArtifacts(cmd *cobra.Command, args []string) error {
	packPath := args[0]
	out := outputWriter()

	p, err := pack.Open(packPath)
	if err != nil {
		return packOpenError(packPath, err)
	}
	defer func() { _ = p.Close() }()

	manifest := p.Manifest()

	// Filter artifacts if pattern provided
	artifacts := manifest.Artifacts
	if listFilter != "" {
		if _, err := path.Match(listFilter, ""); err != nil {
			return exitError("invalid filter pattern %q: %v", listFilter, err)
		}
		artifacts = filterArtifacts(artifacts, listFilter)
	}

	// JSON output
	if out.IsJSON() {
		return out.JSON(artifacts)
	}

	// Human-readable output
	if len(artifacts) == 0 {
		out.Print("No artifacts found\n")
		return nil
	}

	if listLong {
		table := out.Table()
		table.Header("PATH", "SIZE", "TYPE", "DIGEST")
		for _, a := range artifacts {
			size := ""
			if a.Size != nil {
				size = output.FormatBytesFromJSON(a.Size)
			}
			contentType := a.ContentType
			if contentType == "" {
				contentType = "-"
			}
			digest := output.FormatDigest(a.Digest)
			table.Row(a.Path, size, contentType, digest)
		}
		_ = table.Flush()
	} else {
		for _, a := range artifacts {
			out.PrintAlways("%s\n", a.Path)
		}
	}

	return nil
}

func runListAttestations(cmd *cobra.Command, args []string) error {
	packPath := args[0]
	out := outputWriter()

	p, err := pack.Open(packPath)
	if err != nil {
		return packOpenError(packPath, err)
	}
	defer func() { _ = p.Close() }()

	attestations := p.ListAttestations()

	// Filter if pattern provided
	if listFilter != "" {
		if _, err := path.Match(listFilter, ""); err != nil {
			return exitError("invalid filter pattern %q: %v", listFilter, err)
		}
		attestations = filterStrings(attestations, listFilter)
	}

	// JSON output
	if out.IsJSON() {
		return out.JSON(attestations)
	}

	// Human-readable output
	if len(attestations) == 0 {
		out.Print("No attestations found\n")
		return nil
	}

	for _, a := range attestations {
		out.PrintAlways("%s\n", a)
	}

	return nil
}

func runListSources(cmd *cobra.Command, args []string) error {
	packPath := args[0]
	out := outputWriter()

	p, err := pack.Open(packPath)
	if err != nil {
		return packOpenError(packPath, err)
	}
	defer func() { _ = p.Close() }()

	sources := p.Manifest().Sources
	if listFilter != "" {
		if _, err := path.Match(listFilter, ""); err != nil {
			return exitError("invalid filter pattern %q: %v", listFilter, err)
		}
		sources = filterSources(sources, listFilter)
	}

	// JSON output
	if out.IsJSON() {
		return out.JSON(sources)
	}

	// Human-readable output
	if len(sources) == 0 {
		out.Print("No sources found\n")
		return nil
	}

	if listLong {
		table := out.Table()
		table.Header("NAME", "VERSION", "ARTIFACTS")
		for _, s := range sources {
			version := s.Version
			if version == "" {
				version = "-"
			}
			artifactCount := "-"
			if s.Artifacts != nil {
				artifactCount = s.Artifacts.String()
			}
			table.Row(s.Name, version, artifactCount)
		}
		_ = table.Flush()
	} else {
		for _, s := range sources {
			if s.Version != "" {
				out.PrintAlways("%s:%s\n", s.Name, s.Version)
			} else {
				out.PrintAlways("%s\n", s.Name)
			}
		}
	}

	return nil
}

func filterArtifacts(artifacts []pack.Artifact, pattern string) []pack.Artifact {
	result := []pack.Artifact{}
	for _, a := range artifacts {
		if matchPath(a.Path, pattern) {
			result = append(result, a)
		}
	}
	return result
}

func filterSources(sources []pack.Source, pattern string) []pack.Source {
	result := []pack.Source{}
	for _, s := range sources {
		if matchPath(s.Name, pattern) {
			result = append(result, s)
		}
	}
	return result
}

func filterStrings(items []string, pattern string) []string {
	result := []string{}
	for _, item := range items {
		if matchPath(item, pattern) {
			result = append(result, item)
		}
	}
	return result
}

func matchPath(p, pattern string) bool {
	// Extract just the filename for simple patterns
	name := path.Base(p)

	// Try matching against the full path first
	if matched, _ := path.Match(pattern, p); matched {
		return true
	}
	// Then try matching against just the filename
	if matched, _ := path.Match(pattern, name); matched {
		return true
	}
	return false
}
