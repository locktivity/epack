//go:build components

package utilitycmd

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"text/tabwriter"

	"github.com/locktivity/epack/internal/userconfig"
	"github.com/spf13/cobra"
)

func newListCommand() *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List installed utilities",
		Long: `List all utilities installed in ~/.epack/bin/.

EXAMPLES

  # List installed utilities
  epack utility list

  # JSON output
  epack utility list --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			lf, err := userconfig.LoadUtilitiesLock()
			if err != nil {
				return fmt.Errorf("loading utilities lock: %w", err)
			}

			// Sort utility names
			names := make([]string, 0, len(lf.Utilities))
			for name := range lf.Utilities {
				names = append(names, name)
			}
			sort.Strings(names)

			stdout := cmd.OutOrStdout()
			if jsonOutput {
				return printUtilitiesJSON(stdout, lf, names)
			}

			if len(names) == 0 {
				_, _ = fmt.Fprintln(stdout, "No utilities installed.")
				_, _ = fmt.Fprintln(stdout)
				_, _ = fmt.Fprintln(stdout, "Install with: epack utility install <name>")
				return nil
			}

			// Table output
			w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "NAME\tVERSION\tSOURCE\tVERIFIED")

			for _, name := range names {
				util := lf.Utilities[name]
				verified := "no"
				if util.Verification != nil && util.Verification.Status == "verified" {
					verified = "yes"
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, util.Version, util.Source, verified)
			}

			return w.Flush()
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output as JSON")

	return cmd
}

type utilityJSON struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Source   string `json:"source"`
	Verified bool   `json:"verified"`
}

func printUtilitiesJSON(w io.Writer, lf *userconfig.UtilitiesLock, names []string) error {
	utilities := make([]utilityJSON, 0, len(names))
	for _, name := range names {
		util := lf.Utilities[name]
		utilities = append(utilities, utilityJSON{
			Name:     name,
			Version:  util.Version,
			Source:   util.Source,
			Verified: util.Verification != nil && util.Verification.Status == "verified",
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"utilities": utilities})
}
