package pull

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPull_VerificationFailuresAreMarked(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.epack")
	if err := os.WriteFile(out, []byte("not a zip"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := verifyPullDigest("sha256:aa", "sha256:bb", out); !errors.Is(err, ErrVerification) {
		t.Errorf("verifyPullDigest(mismatch) = %v, want ErrVerification", err)
	}
	if err := verifyPullDigest("sha256:aa", "sha256:aa", out); err != nil {
		t.Errorf("verifyPullDigest(match) = %v", err)
	}

	if err := os.WriteFile(out, []byte("not a zip"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	err := maybeVerifyPulledPack(out, true, func(string, bool) {}, &Result{})
	if !errors.Is(err, ErrVerification) {
		t.Errorf("maybeVerifyPulledPack(not a zip) = %v, want ErrVerification", err)
	}
}
