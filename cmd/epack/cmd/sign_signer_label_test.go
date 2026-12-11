package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/sign"
)

// sign --key printed "Authenticated" for a local key, when no sign-in
// happened.
func TestSign_SignerLabelForAKey(t *testing.T) {
	dir := t.TempDir()
	notAKey := filepath.Join(dir, "not-a-key.pem")
	if err := os.WriteFile(notAKey, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		keyPath string
		want    string
	}{
		{name: "key loads", keyPath: writeTestSigningKey(t, dir), want: "[OK] Key loaded\n"},
		{name: "key fails", keyPath: notAKey, want: "[FAIL] Loading key failed\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout bytes.Buffer
			w := output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})

			_, _ = createSignerWithSpinner(context.Background(), w, sign.SignPackOptions{KeyPath: tt.keyPath, SkipTlog: true})

			got := stdout.String()
			if !strings.HasSuffix(got, tt.want) || strings.Contains(got, "Authenticat") {
				t.Errorf("output = %q, want it to end in %q", got, tt.want)
			}
		})
	}
}
