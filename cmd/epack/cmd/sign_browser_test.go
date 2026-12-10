package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
)

// clearSignerEnv removes every source of a signing credential, so the only
// way left to sign is the browser.
func clearSignerEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"EPACK_OIDC_TOKEN", "GITHUB_ACTIONS", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"} {
		t.Setenv(name, "")
	}
	signKey, signOIDCToken, signYes, signBrowser, signDryRun = "", "", false, false, false
	saved := out
	t.Cleanup(func() {
		signKey, signOIDCToken, signYes, signBrowser, signDryRun = "", "", false, false, false
		out = saved
	})
}

func TestSignOptionsFromFlags_OpensTheBrowserOnlyWhenSomeoneCanUseIt(t *testing.T) {
	tests := []struct {
		name            string
		yes, ci, browse bool
		token           string
		wantInteractive bool
	}{
		{name: "terminal", wantInteractive: true},
		{name: "--yes", yes: true},
		{name: "CI", ci: true},
		{name: "--yes --browser", yes: true, browse: true, wantInteractive: true},
		{name: "CI --browser", ci: true, browse: true, wantInteractive: true},
		{name: "token wins over --browser", browse: true, token: "tok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearSignerEnv(t)
			signYes, signBrowser, signOIDCToken = tt.yes, tt.browse, tt.token
			out = output.New(&bytes.Buffer{}, &bytes.Buffer{}, output.Options{CI: tt.ci})

			if got := signOptionsFromFlags().Interactive; got != tt.wantInteractive {
				t.Errorf("Interactive = %v, want %v", got, tt.wantInteractive)
			}
		})
	}
}

// These run as dry runs, which return before any signer exists, so a
// regression here can never start a real browser sign-in.
func TestRunSign_StopsWhenOnlyTheBrowserCouldSign(t *testing.T) {
	packPath := createTestPack(t, "acme/prod", map[string][]byte{"artifacts/a.json": []byte(`{}`)})

	tests := []struct {
		name            string
		yes, ci, browse bool
		wantErr         string
	}{
		{name: "--yes", yes: true, wantErr: "or run without --yes"},
		{name: "CI", ci: true, wantErr: "Pass --key, --oidc-token or --browser"},
		{name: "--yes --browser", yes: true, browse: true},
		{name: "terminal"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearSignerEnv(t)
			signYes, signBrowser, signDryRun = tt.yes, tt.browse, true
			var stdout bytes.Buffer
			out = output.New(&stdout, &bytes.Buffer{}, output.Options{CI: tt.ci, NoColor: true})

			err := runSign(nil, []string{packPath})

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("runSign() error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("runSign() error = %v, want one containing %q", err, tt.wantErr)
			}
			if strings.Contains(stdout.String(), "Would sign") {
				t.Errorf("dry run reported a signing it would refuse:\n%s", stdout.String())
			}
		})
	}
}
