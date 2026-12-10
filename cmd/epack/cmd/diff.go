package cmd

import (
	"fmt"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack"
	"github.com/locktivity/epack/pack/diff"
	"github.com/spf13/cobra"
)

var (
	diffArtifact string
	diffContext  int
)

func init() {
	rootCmd.AddCommand(diffCmd)

	diffCmd.Flags().StringVarP(&diffArtifact, "artifact", "a", "", "compare a specific artifact by path")
	diffCmd.Flags().IntVarP(&diffContext, "context", "C", 3, "lines of context around each change in text diffs")
}

var diffCmd = &cobra.Command{
	Use:        "diff <pack1> <pack2>",
	Short:      "Compare two evidence packs",
	SuggestFor: []string{"compare", "cmp"},
	Long: `Diff compares two evidence packs and shows the differences.

By default, it shows a summary of which artifacts were added, removed,
or changed between the two packs. Diff compares artifacts only: stream,
sources and attestations are not compared. Both packs are checked against
their manifests first, and a pack that fails the check is an error.

Use --artifact to compare a specific artifact's contents. For JSON artifacts,
it shows a structured diff highlighting changed fields. For text artifacts,
it shows each changed line with --context unchanged lines around it (3 by
default), and a "..." line between changes further apart than that. --json
lists every line.

Examples:
  # Compare two packs
  epack diff old.epack new.epack

  # Compare a specific artifact
  epack diff old.epack new.epack --artifact artifacts/config.json

  # Show only the changed lines of a text artifact
  epack diff old.epack new.epack --artifact artifacts/notes.txt -C 0

  # JSON output for scripting
  epack diff --json old.epack new.epack`,
	Args: func(cmd *cobra.Command, args []string) error {
		if len(args) < 2 {
			return fmt.Errorf("requires two pack paths\n\nUsage: epack diff <pack1> <pack2>")
		}
		if len(args) > 2 {
			return fmt.Errorf("accepts at most 2 arguments, received %d", len(args))
		}
		return nil
	},
	RunE: runDiff,
}

func runDiff(cmd *cobra.Command, args []string) error {
	pack1Path := args[0]
	pack2Path := args[1]
	out := outputWriter()
	if diffContext < 0 {
		return exitError("--context must be 0 or more, got %d", diffContext)
	}

	// Open both packs
	p1, err := pack.Open(pack1Path)
	if err != nil {
		return packOpenError(pack1Path, err)
	}
	defer func() { _ = p1.Close() }()

	p2, err := pack.Open(pack2Path)
	if err != nil {
		return packOpenError(pack2Path, err)
	}
	defer func() { _ = p2.Close() }()

	if err := verifyDiffPack(p1, pack1Path); err != nil {
		return err
	}
	if err := verifyDiffPack(p2, pack2Path); err != nil {
		return err
	}

	if diffArtifact != "" {
		return diffSingleArtifact(out, p1, p2, pack1Path, pack2Path, diffArtifact)
	}
	result := diff.Packs(p1, p2)
	if out.IsJSON() {
		return out.JSON(buildDiffJSONOutput(pack1Path, pack2Path, result))
	}
	return renderDiffHumanOutput(out, pack1Path, pack2Path, result)
}

// verifyDiffPack refuses a pack whose artifacts don't match its manifest.
// The summary compares manifest digests, so it would call such a pack
// unchanged.
func verifyDiffPack(p *pack.Pack, packPath string) error {
	if err := p.VerifyIntegrity(); err != nil {
		return diffIntegrityError(packPath, err)
	}
	return nil
}

func diffIntegrityError(packPath string, cause error) error {
	return &errors.Error{
		Code:    errors.DigestMismatch,
		Exit:    ExitFailure,
		Message: fmt.Sprintf("%s failed integrity verification", packPath),
		Hint:    fmt.Sprintf("Run 'epack verify %s' for details", packPath),
		Cause:   cause,
	}
}

func buildDiffJSONOutput(pack1Path, pack2Path string, result *diff.Result) diffOutput {
	return diffOutput{
		Pack1: diffPackInfo{
			Path:       pack1Path,
			Stream:     result.Pack1.Stream,
			PackDigest: result.Pack1.PackDigest,
		},
		Pack2: diffPackInfo{
			Path:       pack2Path,
			Stream:     result.Pack2.Stream,
			PackDigest: result.Pack2.PackDigest,
		},
		Added:     result.Added,
		Removed:   result.Removed,
		Changed:   result.Changed,
		Unchanged: result.Unchanged,
		Summary: diffSummary{
			AddedCount:     len(result.Added),
			RemovedCount:   len(result.Removed),
			ChangedCount:   len(result.Changed),
			UnchangedCount: len(result.Unchanged),
		},
	}
}

func renderDiffHumanOutput(out *output.Writer, pack1Path, pack2Path string, result *diff.Result) error {
	palette := out.Palette()

	out.Print("Comparing evidence packs\n")
	out.Print("%s\n\n", palette.Dim("────────────────────────────────────"))

	out.Print("  %s %s\n", palette.Dim("Pack 1:"), pack1Path)
	out.Print("           %s %s\n", palette.Dim("Stream:"), result.Pack1.Stream)
	out.Print("           %s %s\n\n", palette.Dim("Digest:"), output.FormatDigest(result.Pack1.PackDigest))

	out.Print("  %s %s\n", palette.Dim("Pack 2:"), pack2Path)
	out.Print("           %s %s\n", palette.Dim("Stream:"), result.Pack2.Stream)
	out.Print("           %s %s\n", palette.Dim("Digest:"), output.FormatDigest(result.Pack2.PackDigest))

	if result.IsIdentical() {
		out.Print("\n%s\n", palette.Green("Packs are identical"))
		return nil
	}

	printDiffSection(out, palette, "Added", palette.Green("+"), result.Added)
	printDiffSection(out, palette, "Removed", palette.Red("-"), result.Removed)
	printChangedSection(out, palette, result.Changed)

	summary := result.Summary()
	out.Print("\n%s %d added, %d removed, %d changed, %d unchanged\n",
		palette.Dim("Summary:"),
		summary.Added, summary.Removed, summary.Changed, summary.Unchanged)

	return nil
}

func printDiffSection(out *output.Writer, palette *output.Palette, name, marker string, paths []string) {
	if len(paths) == 0 {
		return
	}
	out.Section(fmt.Sprintf("%s (%d)", name, len(paths)))
	for _, path := range paths {
		out.Print("  %s %s\n", marker, path)
	}
}

func printChangedSection(out *output.Writer, palette *output.Palette, changed []string) {
	if len(changed) == 0 {
		return
	}
	printDiffSection(out, palette, "Changed", palette.Yellow("~"), changed)
	out.Print("\n  %s\n", palette.Dim("Use --artifact <path> to see content differences"))
}

func diffSingleArtifact(out *output.Writer, p1, p2 *pack.Pack, pack1Path, pack2Path, artifactPath string) error {
	palette := out.Palette()

	result, err := diff.Content(p1, p2, artifactPath)
	if err != nil {
		return exitError("failed to diff artifact: %v", err)
	}
	diffErr := artifactDiffError(result, pack1Path, pack2Path, artifactPath)
	if out.IsJSON() {
		jsonResult := buildArtifactDiffJSONOutput(artifactPath, packInfo(p1, pack1Path), packInfo(p2, pack2Path), result)
		if err := out.JSON(jsonResult); err != nil {
			return err
		}
		return diffErr
	}
	if diffErr != nil {
		return diffErr
	}

	out.Print("Artifact %s\n", palette.Bold(artifactPath))
	out.Print("%s\n\n", palette.Dim("────────────────────────────────────"))

	switch result.Status {
	case diff.ContentOnlyInPack1:
		out.Print("%s Artifact only exists in pack 1\n", palette.Red("-"))
		return nil
	case diff.ContentOnlyInPack2:
		out.Print("%s Artifact only exists in pack 2\n", palette.Green("+"))
		return nil
	case diff.ContentIdentical:
		out.Print("%s\n", palette.Green("Contents are identical"))
		return nil
	case diff.ContentDifferent:
		if result.IsJSON {
			return renderJSONChanges(out, result.JSONChanges)
		}
		return renderTextDiff(out, result.TextDiff, diffContext)
	}

	return nil
}

// artifactDiffError returns the error for a status that has no diff to show,
// and fails any status it doesn't know rather than printing an empty body.
func artifactDiffError(result *diff.ContentResult, pack1Path, pack2Path, artifactPath string) error {
	switch result.Status {
	case diff.ContentOnlyInPack1, diff.ContentOnlyInPack2, diff.ContentIdentical, diff.ContentDifferent:
		return nil
	case diff.ContentNotFound:
		return exitError("artifact %q not found in either pack", artifactPath)
	case diff.ContentIntegrityError:
		info := result.IntegrityError
		return diffIntegrityError(integrityErrorPackPath(info, pack1Path, pack2Path), errors.E(errors.Code(info.Code), info.Message, nil))
	default:
		return exitError("cannot diff artifact %q: unknown status %q", artifactPath, result.Status)
	}
}

func packInfo(p *pack.Pack, packPath string) diffPackInfo {
	manifest := p.Manifest()
	return diffPackInfo{Path: packPath, Stream: manifest.Stream, PackDigest: manifest.PackDigest}
}

func integrityErrorPackPath(info *diff.IntegrityErrorInfo, pack1Path, pack2Path string) string {
	if info.Pack == "pack2" {
		return pack2Path
	}
	return pack1Path
}

// buildArtifactDiffJSONOutput maps diff's int enums to strings, so the
// output doesn't depend on their order.
func buildArtifactDiffJSONOutput(artifactPath string, pack1, pack2 diffPackInfo, result *diff.ContentResult) artifactDiffOutput {
	o := artifactDiffOutput{
		Artifact: artifactPath,
		Pack1:    pack1,
		Pack2:    pack2,
		Status:   artifactDiffStatus(result.Status),
		IsJSON:   result.IsJSON,
	}
	for _, change := range result.JSONChanges {
		c := artifactJSONChange{Type: change.Type.String(), Path: change.Path}
		// Pointers keep a null old or new value apart from one that doesn't apply.
		if change.Type != diff.JSONAdded {
			c.OldValue = &change.OldValue
		}
		if change.Type != diff.JSONRemoved {
			c.NewValue = &change.NewValue
		}
		o.Changes = append(o.Changes, c)
	}
	for _, line := range result.TextDiff {
		o.Lines = append(o.Lines, artifactLineDiff{Type: lineDiffType(line.Type), Line: line.Line})
	}
	if info := result.IntegrityError; info != nil {
		o.IntegrityError = &artifactIntegrityError{
			Pack:    info.Pack,
			Path:    integrityErrorPackPath(info, pack1.Path, pack2.Path),
			Code:    info.Code,
			Message: info.Message,
		}
	}
	return o
}

func artifactDiffStatus(status diff.ContentStatus) string {
	switch status {
	case diff.ContentIdentical:
		return "identical"
	case diff.ContentDifferent:
		return "different"
	case diff.ContentOnlyInPack1:
		return "only_in_pack1"
	case diff.ContentOnlyInPack2:
		return "only_in_pack2"
	case diff.ContentNotFound:
		return "not_found"
	case diff.ContentIntegrityError:
		return "integrity_error"
	default:
		return "unknown"
	}
}

func lineDiffType(t diff.LineDiffType) string {
	switch t {
	case diff.LineEqual:
		return "equal"
	case diff.LineAdded:
		return "added"
	case diff.LineRemoved:
		return "removed"
	default:
		return "unknown"
	}
}

func renderJSONChanges(out *output.Writer, changes []diff.JSONChange) error {
	palette := out.Palette()

	for _, change := range changes {
		switch change.Type {
		case diff.JSONAdded:
			out.Print("%s %s: %s\n", palette.Green("+"), change.Path, diff.FormatJSONValue(change.NewValue))
		case diff.JSONRemoved:
			out.Print("%s %s: %s\n", palette.Red("-"), change.Path, diff.FormatJSONValue(change.OldValue))
		case diff.JSONChanged:
			out.Print("%s %s:\n", palette.Yellow("~"), change.Path)
			out.Print("  %s %s\n", palette.Red("-"), diff.FormatJSONValue(change.OldValue))
			out.Print("  %s %s\n", palette.Green("+"), diff.FormatJSONValue(change.NewValue))
		}
	}

	return nil
}

func renderTextDiff(out *output.Writer, lines []diff.LineDiff, context int) error {
	palette := out.Palette()

	shown := linesNearChanges(lines, context)
	printed := false
	for i, line := range lines {
		if !shown[i] {
			continue
		}
		if printed && !shown[i-1] {
			out.Print("%s\n", palette.Dim("..."))
		}
		printed = true
		switch line.Type {
		case diff.LineEqual:
			out.Print("  %s\n", line.Line)
		case diff.LineAdded:
			out.Print("%s %s\n", palette.Green("+"), line.Line)
		case diff.LineRemoved:
			out.Print("%s %s\n", palette.Red("-"), line.Line)
		}
	}

	return nil
}

// linesNearChanges marks the lines within context lines of an added or
// removed line.
func linesNearChanges(lines []diff.LineDiff, context int) []bool {
	shown := make([]bool, len(lines))
	last := -1
	for i, line := range lines {
		if line.Type != diff.LineEqual {
			last = i
		}
		shown[i] = last >= 0 && i-last <= context
	}
	next := -1
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i].Type != diff.LineEqual {
			next = i
		}
		if next >= 0 && next-i <= context {
			shown[i] = true
		}
	}
	return shown
}

type diffOutput struct {
	Pack1     diffPackInfo `json:"pack1"`
	Pack2     diffPackInfo `json:"pack2"`
	Added     []string     `json:"added"`
	Removed   []string     `json:"removed"`
	Changed   []string     `json:"changed"`
	Unchanged []string     `json:"unchanged"`
	Summary   diffSummary  `json:"summary"`
}

type diffPackInfo struct {
	Path       string `json:"path"`
	Stream     string `json:"stream"`
	PackDigest string `json:"pack_digest"`
}

type diffSummary struct {
	AddedCount     int `json:"added_count"`
	RemovedCount   int `json:"removed_count"`
	ChangedCount   int `json:"changed_count"`
	UnchangedCount int `json:"unchanged_count"`
}

type artifactDiffOutput struct {
	Artifact       string                  `json:"artifact"`
	Pack1          diffPackInfo            `json:"pack1"`
	Pack2          diffPackInfo            `json:"pack2"`
	Status         string                  `json:"status"`
	IsJSON         bool                    `json:"is_json"`
	Changes        []artifactJSONChange    `json:"changes,omitempty"`
	Lines          []artifactLineDiff      `json:"lines,omitempty"`
	IntegrityError *artifactIntegrityError `json:"integrity_error,omitempty"`
}

type artifactJSONChange struct {
	Type     string `json:"type"`
	Path     string `json:"path"`
	OldValue *any   `json:"old_value,omitempty"`
	NewValue *any   `json:"new_value,omitempty"`
}

type artifactLineDiff struct {
	Type string `json:"type"`
	Line string `json:"line"`
}

type artifactIntegrityError struct {
	Pack    string `json:"pack"`
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
