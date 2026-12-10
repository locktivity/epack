package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack/builder"
	"github.com/locktivity/epack/sign"
)

// writeTestSigningKey writes a fresh P-256 private key as PEM into dir.
func writeTestSigningKey(t *testing.T, dir string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling key: %v", err)
	}
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("writing key: %v", err)
	}
	return keyPath
}

// quietDataPack builds a pack with a source, two artifacts and one
// attestation, signed with a local key and no transparency log.
func quietDataPack(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	b := builder.New("acme/prod")
	b.AddSource("okta", "1.2.0")
	for path, content := range map[string]string{
		"artifacts/okta.json": `{"users": 12}`,
		"artifacts/notes.txt": "hello\n",
	} {
		if err := b.AddBytes(path, []byte(content)); err != nil {
			t.Fatalf("AddBytes(%q): %v", path, err)
		}
	}
	packPath := filepath.Join(dir, "evidence.epack")
	if err := b.Build(packPath); err != nil {
		t.Fatalf("Build: %v", err)
	}

	ctx := context.Background()
	signer, err := sign.NewSignerFromOptions(ctx, sign.SignPackOptions{KeyPath: writeTestSigningKey(t, dir), SkipTlog: true})
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	if err := sign.SignPackFile(ctx, packPath, signer); err != nil {
		t.Fatalf("signing: %v", err)
	}
	return packPath
}

// --quiet used to hide the data of commands whose whole output is data, so
// DIGEST=$(epack inspect p.epack --digest -q) was empty.
func TestQuiet_KeepsPrimaryData(t *testing.T) {
	packPath := quietDataPack(t)

	tests := []struct {
		name  string
		setup func()
		run   func(args []string) error
	}{
		{name: "inspect --digest", setup: func() { inspectDigest = true }, run: func(a []string) error { return runInspect(nil, a) }},
		{name: "inspect --raw", setup: func() { inspectRaw = true }, run: func(a []string) error { return runInspect(nil, a) }},
		{name: "inspect --summary", setup: func() { inspectSummary = true }, run: func(a []string) error { return runInspect(nil, a) }},
		{name: "list", run: func(a []string) error { return runListAll(nil, a) }},
		{name: "list artifacts", run: func(a []string) error { return runListArtifacts(nil, a) }},
		{name: "list artifacts -l", setup: func() { listLong = true }, run: func(a []string) error { return runListArtifacts(nil, a) }},
		{name: "list attestations", run: func(a []string) error { return runListAttestations(nil, a) }},
		{name: "list sources", run: func(a []string) error { return runListSources(nil, a) }},
		{name: "list sources -l", setup: func() { listLong = true }, run: func(a []string) error { return runListSources(nil, a) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outputs := map[bool]string{}
			for _, quietMode := range []bool{false, true} {
				inspectDigest, inspectRaw, inspectSummary = false, false, false
				listLong, listFilter = false, ""
				if tt.setup != nil {
					tt.setup()
				}
				var stdout bytes.Buffer
				out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, Quiet: quietMode})
				if err := tt.run([]string{packPath}); err != nil {
					t.Fatalf("quiet=%v: %v", quietMode, err)
				}
				outputs[quietMode] = stdout.String()
			}
			inspectDigest, inspectRaw, inspectSummary = false, false, false
			listLong = false

			if outputs[false] == "" {
				t.Fatal("printed nothing without --quiet")
			}
			if outputs[true] != outputs[false] {
				t.Errorf("--quiet output = %q, want the same data as without it: %q", outputs[true], outputs[false])
			}
		})
	}
}

func TestQuiet_EmptyListPrintsNothing(t *testing.T) {
	packPath := createTestPack(t, "acme/prod", map[string][]byte{"artifacts/okta.json": []byte(`{}`)})
	listLong, listFilter = false, "*.csv"
	defer func() { listFilter = "" }()

	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, Quiet: true})
	if err := runListArtifacts(nil, []string{packPath}); err != nil {
		t.Fatalf("runListArtifacts: %v", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want nothing for an empty list under --quiet", stdout.String())
	}
}
