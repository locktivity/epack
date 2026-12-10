package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/mapping"
	"github.com/locktivity/epack/pack"
	"github.com/spf13/cobra"
)

var (
	inspectDigest  bool
	inspectRaw     bool
	inspectSummary bool
)

func init() {
	rootCmd.AddCommand(inspectCmd)

	inspectCmd.Flags().BoolVar(&inspectDigest, "digest", false, "show only pack_digest")
	inspectCmd.Flags().BoolVar(&inspectRaw, "raw", false, "output raw manifest.json")
	inspectCmd.Flags().BoolVar(&inspectSummary, "summary", false, "condensed summary")
}

var inspectCmd = &cobra.Command{
	Use:        "inspect <pack>",
	Short:      "Display pack manifest and metadata",
	SuggestFor: []string{"info", "show", "view", "inpsect"},
	Long: `Inspect displays the contents and metadata of an evidence pack.

The default output shows a human-readable summary including stream,
pack digest, timestamps, artifact counts, and attestation status.

Examples:
  # Display pack information
  epack inspect evidence.epack

  # Get just the pack digest (for scripting)
  DIGEST=$(epack inspect --digest evidence.epack)

  # Output as JSON
  epack inspect --json evidence.epack

  # Show raw manifest.json
  epack inspect --raw evidence.epack`,
	Args: func(cmd *cobra.Command, args []string) error {
		if len(args) < 1 {
			return exitError(`missing pack file argument

Usage: epack inspect <pack>

Examples:
  epack inspect evidence.epack
  epack inspect evidence.epack --json
  epack inspect evidence.epack --digest`)
		}
		if len(args) > 1 {
			return exitError("too many arguments: expected 1, got %d", len(args))
		}
		return nil
	},
	RunE: runInspect,
}

func runInspect(cmd *cobra.Command, args []string) error {
	packPath := args[0]
	out := outputWriter()

	p, err := pack.Open(packPath)
	if err != nil {
		return packOpenError(packPath, err)
	}
	defer func() { _ = p.Close() }()

	manifest := p.Manifest()

	if inspectDigest {
		out.PrintAlways("%s\n", manifest.PackDigest)
		return nil
	}

	if inspectRaw {
		return printRawManifest(out, manifest)
	}

	attestations := p.ListAttestations()
	if out.IsJSON() {
		return printInspectJSON(out, manifest, p.ManifestDigest(), attestations)
	}

	if inspectSummary {
		printInspectSummary(out, manifest, attestations)
		return nil
	}

	printInspectHuman(out, packPath, manifest, attestations)
	printInspectMappings(out, p, manifest.Artifacts)
	return nil
}

// printInspectMappings summarizes sealed control mapping artifacts:
// how many entries each carries and which profile it asserts against.
func printInspectMappings(out *output.Writer, p *pack.Pack, artifacts []pack.Artifact) {
	printed := false
	for _, a := range artifacts {
		if a.Schema != mapping.Schema {
			continue
		}
		data, err := p.ReadArtifact(a.Path)
		if err != nil {
			continue
		}
		doc, err := mapping.Parse(data.Bytes())
		if err != nil {
			continue
		}
		if !printed {
			out.Section("Control Mappings")
			printed = true
		}
		line := fmt.Sprintf("  %s  %d %s", a.Path, len(doc.Mappings), countNoun("entry", len(doc.Mappings)))
		if doc.Profile.ID != "" {
			line += "  against " + doc.Profile.ID
		}
		out.Print("%s\n", line)
	}
	if printed {
		out.Println()
	}
}

func printRawManifest(out *output.Writer, manifest pack.Manifest) error {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return exitError("failed to marshal manifest: %v", err)
	}
	out.PrintAlways("%s\n", data)
	return nil
}

func printInspectJSON(out *output.Writer, manifest pack.Manifest, manifestDigest string, attestations []string) error {
	// manifest_digest should be raw hex (no sha256: prefix) per spec conventions
	rawManifestDigest := strings.TrimPrefix(manifestDigest, "sha256:")
	return out.JSON(inspectOutput{
		SpecVersion:      manifest.SpecVersion,
		Stream:           manifest.Stream,
		PackDigest:       manifest.PackDigest,
		ManifestDigest:   rawManifestDigest,
		GeneratedAt:      manifest.GeneratedAt,
		ArtifactCount:    len(manifest.Artifacts),
		AttestationCount: len(attestations),
		Sources:          manifest.Sources,
		Artifacts:        manifest.Artifacts,
		Attestations:     attestations,
	})
}

func printInspectSummary(out *output.Writer, manifest pack.Manifest, attestations []string) {
	out.PrintAlways("%s  %s  %d %s  %d %s\n",
		manifest.Stream, output.FormatDigest(manifest.PackDigest),
		len(manifest.Artifacts), countNoun("artifact", len(manifest.Artifacts)),
		len(attestations), countNoun("attestation", len(attestations)))
}

// countNoun is singular for a count of one and its plural for any other
// count: a consonant and y become ies (entry, entries), and other nouns add s.
func countNoun(singular string, n int) string {
	if n == 1 {
		return singular
	}
	if stem, ok := strings.CutSuffix(singular, "y"); ok && stem != "" && !strings.ContainsAny(stem[len(stem)-1:], "aeiou") {
		return stem + "ies"
	}
	return singular + "s"
}

func printInspectHuman(out *output.Writer, packPath string, manifest pack.Manifest, attestations []string) {
	palette := out.Palette()

	out.Print("Evidence Pack: %s\n", palette.Bold(packPath))
	out.Print("%s\n\n", palette.Dim("────────────────────────────────────"))
	out.KeyValue("Stream", manifest.Stream)
	out.KeyValue("Pack Digest", manifest.PackDigest)
	out.KeyValue("Generated At", manifest.GeneratedAt)
	out.KeyValue("Spec Version", manifest.SpecVersion)
	printInspectSources(out, palette, manifest.Sources)
	printInspectArtifacts(out, palette, manifest.Artifacts)
	printInspectAttestations(out, palette, attestations)
	out.Println()
}

func printInspectSources(out *output.Writer, palette *output.Palette, sources []pack.Source) {
	if len(sources) == 0 {
		return
	}
	out.Section("Sources")
	for _, s := range sources {
		if s.Version != "" {
			version := s.Version
			if !strings.HasPrefix(version, "v") {
				version = "v" + version
			}
			out.Print("  %s %s\n", s.Name, palette.Dim(version))
		} else {
			out.Print("  %s\n", s.Name)
		}
	}
}

func printInspectArtifacts(out *output.Writer, palette *output.Palette, artifacts []pack.Artifact) {
	out.Section(fmt.Sprintf("Artifacts (%d)", len(artifacts)))
	if len(artifacts) == 0 {
		return
	}
	table := out.Table()
	for _, a := range artifacts {
		size := ""
		if a.Size != nil {
			size = output.FormatBytesFromJSON(a.Size)
		}
		contentType := a.ContentType
		if contentType == "" {
			contentType = palette.Dim("-")
		}
		table.Row("  "+a.Path, size, contentType)
	}
	_ = table.Flush()
}

func printInspectAttestations(out *output.Writer, palette *output.Palette, attestations []string) {
	out.Section(fmt.Sprintf("Attestations (%d)", len(attestations)))
	if len(attestations) == 0 {
		out.Print("  %s\n", palette.Dim("none"))
		return
	}
	for _, a := range attestations {
		out.Print("  %s\n", a)
	}
}

type inspectOutput struct {
	SpecVersion      string          `json:"spec_version"`
	Stream           string          `json:"stream"`
	PackDigest       string          `json:"pack_digest"`
	ManifestDigest   string          `json:"manifest_digest"`
	GeneratedAt      string          `json:"generated_at"`
	ArtifactCount    int             `json:"artifact_count"`
	AttestationCount int             `json:"attestation_count"`
	Sources          []pack.Source   `json:"sources"`
	Artifacts        []pack.Artifact `json:"artifacts"`
	Attestations     []string        `json:"attestations"`
}
