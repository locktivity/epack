//go:build components

package remotecmd

import (
	"archive/zip"
	"bytes"
	stderrors "errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack/builder"
)

// writeTamperedPack builds a pack and rewrites one artifact's bytes without
// touching manifest.json, so the pack opens but fails its integrity check.
func writeTamperedPack(t *testing.T) string {
	t.Helper()
	good := filepath.Join(t.TempDir(), "evidence.epack")
	b := builder.New("acme/prod")
	if err := b.AddBytes("artifacts/okta.json", []byte(`{"users": 12}`)); err != nil {
		t.Fatalf("AddBytes: %v", err)
	}
	if err := b.Build(good); err != nil {
		t.Fatalf("Build: %v", err)
	}

	zr, err := zip.OpenReader(good)
	if err != nil {
		t.Fatalf("open pack: %v", err)
	}
	defer func() { _ = zr.Close() }()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		if f.Name == "artifacts/okta.json" {
			data = []byte(`{"users": 13}`)
		}
		w, err := zw.Create(f.Name)
		if err != nil {
			t.Fatalf("create %s: %v", f.Name, err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("write %s: %v", f.Name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	tampered := filepath.Join(t.TempDir(), "tampered.epack")
	if err := os.WriteFile(tampered, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write tampered pack: %v", err)
	}
	return tampered
}

// The dry run used to only open the zip, so it said a pack would push that
// the real push refuses.
func TestPushDryRun_RefusesPackThatFailsIntegrity(t *testing.T) {
	tampered := writeTamperedPack(t)
	info, err := os.Stat(tampered)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	var stdout bytes.Buffer
	out := output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})

	err = runPushDryRun("locktivity", tampered, info.Size(), out)
	if err == nil {
		t.Fatalf("runPushDryRun() = nil, want an integrity error\n%s", stdout.String())
	}
	var typed *errors.Error
	if !stderrors.As(err, &typed) || typed.Exit != ExitMalformedPack {
		t.Fatalf("runPushDryRun() = %v, want exit code %d", err, ExitMalformedPack)
	}
	if !strings.Contains(err.Error(), "pack verification failed") {
		t.Errorf("error = %q, want it to say the pack failed verification", err)
	}
	if strings.Contains(stdout.String(), "Would push") {
		t.Errorf("dry run still printed a plan for a tampered pack:\n%s", stdout.String())
	}
}
