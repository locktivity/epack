package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/exitmap"
	"github.com/locktivity/epack/internal/cli/output"
)

// sign used to prepare the signer and print "Authenticated" before it opened
// the pack, then exit 1 for a file that isn't a pack. Its help promises 2.
func TestRunSign_OpensThePackBeforeTheSigner(t *testing.T) {
	dir := t.TempDir()
	notAPack := filepath.Join(dir, "bad.epack")
	if err := os.WriteFile(notAPack, []byte("not a zip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := writeTestSigningKey(t, dir)

	tests := []struct {
		name     string
		packPath string
		dryRun   bool
		wantCode int
		wantMsg  string
	}{
		{name: "not a pack", packPath: notAPack, wantCode: ExitMalformedPack, wantMsg: "failed to open pack"},
		{name: "not a pack, dry run", packPath: notAPack, dryRun: true, wantCode: ExitMalformedPack, wantMsg: "failed to open pack"},
		{name: "missing", packPath: filepath.Join(dir, "missing.epack"), wantCode: ExitFailure, wantMsg: "not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signKey, signNoTlog, signYes, signDryRun = keyPath, true, true, tt.dryRun
			defer func() { signKey, signNoTlog, signYes, signDryRun = "", false, false, false }()
			var stdout, stderr bytes.Buffer
			out = output.New(&stdout, &stderr, output.Options{NoColor: true})

			msg, code := exitmap.ToExit(runSign(nil, []string{tt.packPath}))

			if code != tt.wantCode || !strings.Contains(msg, tt.wantMsg) {
				t.Errorf("exit = %d, %q; want %d with %q", code, msg, tt.wantCode, tt.wantMsg)
			}
			printed := stdout.String() + stderr.String()
			for _, line := range []string{"Preparing signer", "Authenticated", "Would sign"} {
				if strings.Contains(printed, line) {
					t.Errorf("printed %q before failing on the pack:\n%s", line, printed)
				}
			}
		})
	}
}
