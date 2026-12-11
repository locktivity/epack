//go:build components

package utilitycmd

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/locktivity/epack/internal/catalog"
	"github.com/locktivity/epack/internal/catalog/resolve"
	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/securityaudit"
	"github.com/locktivity/epack/internal/securitypolicy"
	"github.com/locktivity/epack/internal/userconfig"
	"github.com/spf13/cobra"
)

var (
	installRefresh       bool
	installDryRun        bool
	insecureSkipVerify   bool
	insecureTrustOnFirst bool
)

// newUtilitySyncer is replaced in tests to install without the network.
var newUtilitySyncer = userconfig.NewUtilitySyncer

func newInstallCommand() *cobra.Command {
	return newInstallCommandWithUse("install <name>[@version]", "epack utility install")
}

// NewInstallUtilityCommand returns a utility install command for use under "epack install utility".
// This provides a consistent interface: epack install {tool,collector,remote,utility} <name>
func NewInstallUtilityCommand() *cobra.Command {
	return newInstallCommandWithUse("utility <name>[@version]", "epack install utility")
}

func newInstallCommandWithUse(use, examplePrefix string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   use,
		Short: "Install a utility from the catalog",
		Long: fmt.Sprintf(`Install a utility by looking it up in the catalog.

The utility is looked up in the catalog to discover its source repository,
then downloaded, verified with Sigstore, and installed to ~/.epack/bin/.

Utilities are user-global tools (not project dependencies). They are stored
in ~/.epack/ and can be run with "epack utility <name>".

Version constraints:
  <name>          Use latest version
  <name>@latest   Same as above
  <name>@^1.0     Caret: >=1.0.0 <2.0.0
  <name>@~1.2     Tilde: >=1.2.0 <1.3.0
  <name>@v1.2.3   Exact version

Find published utilities with 'epack catalog search --kind utility'.

EXAMPLES

  # Install from catalog
  %s <name>

  # Install specific version
  %s <name>@v1.0.0

  # Preview what would be installed
  %s <name> --dry-run

  # Refresh catalog before lookup
  %s <name> --refresh

  # Install without Sigstore verification (NOT RECOMMENDED)
  %s <name> --insecure-skip-verify`, examplePrefix, examplePrefix, examplePrefix, examplePrefix, examplePrefix),
		Args: cobra.ExactArgs(1),
		RunE: runInstallUtility,
	}

	cmd.Flags().BoolVar(&installRefresh, "refresh", false,
		"refresh catalog before lookup")
	cmd.Flags().BoolVar(&installDryRun, "dry-run", false,
		"show what would be installed without making changes")
	cmd.Flags().BoolVar(&insecureSkipVerify, "insecure-skip-verify", false,
		"Skip Sigstore signature verification (NOT RECOMMENDED)")
	cmd.Flags().BoolVar(&insecureTrustOnFirst, "insecure-trust-on-first", false,
		"Trust digest without Sigstore verification (NOT RECOMMENDED)")
	_ = cmd.Flags().MarkDeprecated("insecure-trust-on-first", "use --insecure-skip-verify instead")

	return cmd
}

func runInstallUtility(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	jsonOut, _ := cmd.Flags().GetBool("json")
	if jsonOut && installDryRun {
		return fmt.Errorf("--dry-run has no JSON output; run it without --json to see what would be installed")
	}
	if err := validateInstallFlags(); err != nil {
		return err
	}
	stdout := cmd.OutOrStdout()
	// Under --json, stdout carries only the JSON document.
	progress := stdout
	if jsonOut {
		progress = cmd.ErrOrStderr()
	}

	// Parse the argument (name or name@version)
	parsed, err := resolve.ParseComponentArg(args[0])
	if err != nil {
		return fmt.Errorf("invalid argument %q: %w (format: name or name@version)", args[0], err)
	}

	// Validate utility name
	if err := validateUtilityName(parsed.Name); err != nil {
		return err
	}

	// Refresh catalog if requested or missing
	if installRefresh || !catalog.Exists() {
		_, _ = fmt.Fprintln(progress, "Refreshing catalog...")
		_, err := catalog.FetchCatalog(ctx, catalog.FetchOptions{})
		if err != nil {
			return fmt.Errorf("fetching catalog: %w", err)
		}
	}

	// Load the cached catalog
	cat, _, err := catalog.ReadCatalog()
	if err != nil {
		if err == catalog.ErrNoCatalog {
			return fmt.Errorf("catalog not found; run 'epack utility install --refresh %s'", parsed.Name)
		}
		return fmt.Errorf("reading catalog: %w", err)
	}

	// Look up the utility in the catalog
	component, found := cat.FindByNameAndKind(parsed.Name, componenttypes.KindUtility)
	if !found {
		return fmt.Errorf("utility %q not found in catalog\n\nTry: epack catalog search --kind utility %s", parsed.Name, parsed.Name)
	}

	// Extract source from catalog entry
	source, err := buildSourceString(component, parsed.Constraint)
	if err != nil {
		return fmt.Errorf("utility %q has invalid repo_url: %w", parsed.Name, err)
	}

	// Dry run: just show what would happen
	if installDryRun {
		_, _ = fmt.Fprintf(stdout, "\nWould install:\n")
		_, _ = fmt.Fprintf(stdout, "  + %s\n", parsed.Name)
		_, _ = fmt.Fprintf(stdout, "\nSource: %s\n", source)
		if component.Description != "" {
			_, _ = fmt.Fprintf(stdout, "Description: %s\n", component.Description)
		}
		_, _ = fmt.Fprintf(stdout, "\nRun without --dry-run to install.\n")
		return nil
	}

	// Install the utility
	_, _ = fmt.Fprintf(progress, "Installing %s...\n", parsed.Name)

	syncer := newUtilitySyncer()
	result, err := syncer.Install(ctx, parsed.Name, source, userconfig.InstallOpts{
		Secure: userconfig.SecureInstallOptions{},
		Unsafe: userconfig.UnsafeInstallOverrides{
			SkipVerify:   insecureSkipVerify,
			TrustOnFirst: insecureTrustOnFirst,
		},
	})
	if err != nil {
		return fmt.Errorf("installing utility: %w", err)
	}

	if jsonOut {
		return printUtilityInstallJSON(stdout, result)
	}
	if result.Verified {
		_, _ = fmt.Fprintf(stdout, "Installed %s@%s (verified)\n", result.Name, result.Version)
	} else {
		_, _ = fmt.Fprintf(stdout, "Installed %s@%s (UNVERIFIED)\n", result.Name, result.Version)
	}
	_, _ = fmt.Fprintf(stdout, "Path: %s\n", result.Path)
	_, _ = fmt.Fprintf(stdout, "\nRun with: epack utility %s\n", parsed.Name)

	return nil
}

type utilityInstallJSON struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
	Path     string `json:"path"`
	Verified bool   `json:"verified"`
}

func printUtilityInstallJSON(w io.Writer, result *userconfig.InstallResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(utilityInstallJSON{
		Name:     result.Name,
		Version:  result.Version,
		Platform: result.Platform,
		Path:     result.Path,
		Verified: result.Verified,
	})
}

// buildSourceString constructs the source string from a catalog component.
// Format: owner/repo@version
func buildSourceString(component catalog.CatalogComponent, constraint string) (string, error) {
	repoPath, err := extractRepoPath(component.RepoURL)
	if err != nil {
		return "", err
	}

	if constraint != "" && constraint != "latest" {
		// User specified an explicit constraint
		return repoPath + "@" + constraint, nil
	}
	if component.Latest != "" {
		// Use latest version from catalog
		return repoPath + "@" + component.Latest, nil
	}
	return "", fmt.Errorf("utility has no published releases yet; check the repository for release status")
}

// extractRepoPath extracts "owner/repo" from a GitHub URL.
func extractRepoPath(repoURL string) (string, error) {
	const githubPrefix = "https://github.com/"
	if repoURL == "" {
		return "", fmt.Errorf("catalog entry is incomplete (missing repository URL)")
	}
	if len(repoURL) < len(githubPrefix) || repoURL[:len(githubPrefix)] != githubPrefix {
		return "", fmt.Errorf("unsupported repo URL format: must start with %s", githubPrefix)
	}

	path := repoURL[len(githubPrefix):]
	// Trim trailing slash if present
	if len(path) > 0 && path[len(path)-1] == '/' {
		path = path[:len(path)-1]
	}

	// Find first and second slash to extract owner/repo
	firstSlash := -1
	for i, c := range path {
		if c == '/' {
			if firstSlash == -1 {
				firstSlash = i
			} else {
				// Return only owner/repo, ignore additional path segments
				return path[:i], nil
			}
		}
	}

	if firstSlash == -1 {
		return "", fmt.Errorf("repo URL must have owner/repo format")
	}

	return path, nil
}

func validateUtilityName(name string) error {
	return config.ValidateUtilityName(name)
}

func validateInstallFlags() error {
	hasUnsafeOverrides := insecureSkipVerify || insecureTrustOnFirst
	if err := securitypolicy.EnforceStrictProduction("utility_install_cli", hasUnsafeOverrides); err != nil {
		return err
	}
	if hasUnsafeOverrides {
		securityaudit.Emit(securityaudit.Event{
			Type:        securityaudit.EventInsecureBypass,
			Component:   "utility_install",
			Name:        "install",
			Description: "utility install command running with insecure verification override",
			Attrs: map[string]string{
				"skip_verify":    fmt.Sprintf("%t", insecureSkipVerify),
				"trust_on_first": fmt.Sprintf("%t", insecureTrustOnFirst),
			},
		})
	}
	return nil
}
