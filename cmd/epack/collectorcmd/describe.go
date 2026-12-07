//go:build components

package collectorcmd

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/internal/collector"
)

func newDescribeCommand() *cobra.Command {
	var configPath, level string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "describe <name>",
		Short: "Show what a locked collector collects",
		Long: `Show what the locked version of a collector collects, from the manifest
its binary prints with --describe: the question each level answers and the
access it needs, and every field its artifacts can hold.

The binary is verified against the lockfile's digest before it runs, as for
'epack collector run', and runs with no config and no secrets.

Examples:
  epack collector describe okta
  epack collector describe okta --level audit
  epack collector describe okta --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(configPath)
			if err != nil {
				return err
			}
			if err := validateCollectorNames(cfg, args); err != nil {
				return err
			}
			workDir, err := resolveWorkDirFromConfigPath(configPath)
			if err != nil {
				return err
			}
			raw, err := collector.NewRunner(workDir).Describe(cmd.Context(), cfg, args[0], collector.RunOptions{})
			if err != nil {
				return handleCollectorError(err)
			}
			m, err := componentsdk.ReadManifest(raw)
			if err != nil {
				return fmt.Errorf("collector %q printed no manifest; it may be built on an epack SDK older than --describe: %w", args[0], err)
			}
			fields, err := m.Fields(componentsdk.Level(level))
			if err != nil {
				return err
			}
			if asJSON {
				return writeDescribeJSON(cmd.OutOrStdout(), m, level, fields)
			}
			return writeDescribeText(cmd.OutOrStdout(), m, level, fields)
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "epack.yaml", "path to epack config file")
	cmd.Flags().StringVar(&level, "level", "", "list only the fields a run at this level collects: trust, audit, or internal")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the levels and fields as JSON")
	return cmd
}

func writeDescribeJSON(w io.Writer, m componentsdk.CollectorManifest, level string, fields []componentsdk.ManifestField) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Collector componentsdk.ResultCollector `json:"collector"`
		Level     string                       `json:"level,omitempty"`
		Levels    json.RawMessage              `json:"levels,omitempty"`
		Fields    []componentsdk.ManifestField `json:"fields"`
	}{m.Collector, level, m.Levels, fields})
}

func writeDescribeText(w io.Writer, m componentsdk.CollectorManifest, level string, fields []componentsdk.ManifestField) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s collector %s\n", m.Collector.Name, m.Collector.Version)
	if m.Description != "" {
		fmt.Fprintf(&b, "%s\n", m.Description)
	}
	if err := writeLevels(&b, m.Levels); err != nil {
		return err
	}
	fmt.Fprintf(&b, "\nFields at %s: %d\n", cmp.Or(level, "every level"), len(fields))
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	return writeFieldTable(w, fields)
}

// writeLevels writes the question, summary, and access of each level.
func writeLevels(b *strings.Builder, raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	levels, err := componentsdk.ParseLevels(raw)
	if err != nil {
		return err
	}
	for _, name := range []componentsdk.Level{componentsdk.LevelTrust, componentsdk.LevelAudit, componentsdk.LevelInternal} {
		l := levels[name]
		fmt.Fprintf(b, "\n%s: %s\n  %s\n", name, l.Question, l.Summary)
		if len(l.Access) > 0 {
			fmt.Fprintf(b, "  Access: %s\n", strings.Join(l.Access, ", "))
		}
	}
	return nil
}

// writeFieldTable writes one row for each field, under its artifact.
func writeFieldTable(w io.Writer, fields []componentsdk.ManifestField) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	artifact := ""
	for _, f := range fields {
		if f.Artifact != artifact {
			artifact = f.Artifact
			_, _ = fmt.Fprintf(tw, "\n%s\n", artifact)
		}
		_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", f.Pointer, f.Level, dash(f.Kind), dash(f.Topic), f.Label)
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
