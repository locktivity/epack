//go:build components

package runcmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/runflow"
	"github.com/locktivity/epack/sign"
)

// clearSigningEnv leaves a test with no CI, no OIDC token, and no ambient
// GitHub Actions OIDC, whatever the machine running it has.
func clearSigningEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI",
		"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
		"EPACK_OIDC_TOKEN", "EPACK_SIGNING_KEY", "EPACK_CHECK",
	} {
		t.Setenv(name, "")
	}
}

func setRunFlags(t *testing.T, yes, browser bool, oidcToken string) {
	t.Helper()
	previousYes, previousBrowser, previousToken := runYes, runBrowser, runOIDCToken
	runYes, runBrowser, runOIDCToken = yes, browser, oidcToken
	t.Cleanup(func() { runYes, runBrowser, runOIDCToken = previousYes, previousBrowser, previousToken })
}

func TestSignOptions_OpensTheBrowserOnlyWhenSomeoneCanUseIt(t *testing.T) {
	for _, tc := range []struct {
		name        string
		yes         bool
		ci          bool
		browser     bool
		oidcToken   string
		env         map[string]string
		interactive bool
	}{
		{name: "at a terminal", interactive: true},
		{name: "with -y", yes: true},
		{name: "in CI", ci: true},
		{name: "with -y and --browser", yes: true, browser: true, interactive: true},
		{name: "in CI with --browser", ci: true, browser: true, interactive: true},
		{name: "with --oidc-token", oidcToken: "token"},
		{name: "with EPACK_OIDC_TOKEN and -y", yes: true, env: map[string]string{"EPACK_OIDC_TOKEN": "token"}},
		{name: "in GitHub Actions with id-token", ci: true, env: map[string]string{
			"GITHUB_ACTIONS": "true", "ACTIONS_ID_TOKEN_REQUEST_URL": "https://github-oidc.invalid/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearSigningEnv(t)
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			setRunFlags(t, tc.yes, tc.browser, tc.oidcToken)

			opts := signOptions("", tc.ci)
			if opts.Interactive != tc.interactive {
				t.Errorf("Interactive = %v, want %v", opts.Interactive, tc.interactive)
			}
		})
	}
}

func TestRequireSigner_StopsARunThatCouldOnlySignInTheBrowser(t *testing.T) {
	for _, tc := range []struct {
		name    string
		yes     bool
		ci      bool
		browser bool
		token   string
		env     map[string]string
		signing runSigning
		errHas  []string
		errLack string
	}{
		{name: "-y with nothing to sign with", yes: true, errHas: []string{"--key", "--oidc-token", "--browser", "run without -y"}},
		{name: "CI with nothing to sign with", ci: true, errHas: []string{"--key", "--oidc-token", "--browser"}, errLack: "without -y"},
		{name: "-y in CI with nothing to sign with", yes: true, ci: true, errHas: []string{"run without -y"}},
		{name: "at a terminal"},
		{name: "-y with --browser", yes: true, browser: true},
		{name: "CI with --browser", ci: true, browser: true},
		{name: "-y with --key", yes: true, signing: runSigning{keyPath: "runner.pem"}},
		{name: "-y with a key waiting for approval", yes: true, signing: runSigning{unsigned: true}},
		{name: "-y with --oidc-token", yes: true, token: "token"},
		{name: "-y with EPACK_OIDC_TOKEN", yes: true, env: map[string]string{"EPACK_OIDC_TOKEN": "token"}},
		{name: "-y in GitHub Actions with id-token", yes: true, ci: true, env: map[string]string{
			"GITHUB_ACTIONS": "true", "ACTIONS_ID_TOKEN_REQUEST_URL": "https://github-oidc.invalid/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearSigningEnv(t)
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			setRunFlags(t, tc.yes, tc.browser, tc.token)

			err := requireSigner(signOptions(tc.signing.keyPath, tc.ci), tc.signing)
			if len(tc.errHas) == 0 {
				if err != nil {
					t.Fatalf("requireSigner: %v, want the run to go ahead", err)
				}
				return
			}
			if err == nil {
				t.Fatal("requireSigner = nil, want the run stopped")
			}
			for _, want := range tc.errHas {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not say %q", err, want)
				}
			}
			if tc.errLack != "" && strings.Contains(err.Error(), tc.errLack) {
				t.Errorf("error %q should not say %q", err, tc.errLack)
			}
		})
	}
}

// TestRun_StopsBeforeCollectingWhenNothingCanSign runs the command with the
// workflow replaced, so nothing collects or signs; it checks the run stops
// before the workflow starts, and hands it the browser only with --browser.
func TestRun_StopsBeforeCollectingWhenNothingCanSign(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		env         map[string]string
		stops       bool
		interactive bool
	}{
		{name: "-y", args: []string{"--yes"}, stops: true},
		{name: "CI", env: map[string]string{"CI": "true"}, stops: true},
		{name: "-y with --browser", args: []string{"--yes", "--browser"}, interactive: true},
		{name: "-y with EPACK_OIDC_TOKEN", args: []string{"--yes"}, env: map[string]string{"EPACK_OIDC_TOKEN": "token"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			clearSigningEnv(t)
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			var started []sign.SignPackOptions
			previousWorkflow := runWorkflow
			runWorkflow = func(_ context.Context, opts runflow.Options) (*runflow.Result, error) {
				started = append(started, opts.Sign)
				return nil, errors.New("the test workflow collects nothing")
			}
			t.Cleanup(func() { runWorkflow = previousWorkflow; runKey = "" })

			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte("stream: test/stream\ncollectors:\n  github:\n    source: owner/repo@v1.0.0\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			oldWd, _ := os.Getwd()
			if err := os.Chdir(dir); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chdir(oldWd) })

			cmd := NewCommand()
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			cmd.SetArgs(tc.args)
			err = cmd.Execute()

			if tc.stops {
				if len(started) != 0 {
					t.Fatalf("the workflow started with %+v, want the run stopped before it", started)
				}
				if err == nil || !strings.Contains(err.Error(), "--browser") {
					t.Fatalf("err = %v, want it to name --browser", err)
				}
				return
			}
			if len(started) != 1 {
				t.Fatalf("the workflow started %d times, want once (err %v)", len(started), err)
			}
			if started[0].Interactive != tc.interactive {
				t.Errorf("Interactive = %v, want %v", started[0].Interactive, tc.interactive)
			}
		})
	}
}
