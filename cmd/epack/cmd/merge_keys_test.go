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
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/securitypolicy"
	"github.com/locktivity/epack/pack"
	"github.com/locktivity/epack/pack/builder"
	"github.com/locktivity/epack/sign"
	"github.com/sigstore/sigstore-go/pkg/bundle"
)

// mergeKeyPair writes a fresh P-256 private key and its public key as PEM
// files in dir.
func mergeKeyPair(t *testing.T, dir, name string) (privPath, pubPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	privPath = filepath.Join(dir, name+".pem")
	pubPath = filepath.Join(dir, name+".pub")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	return privPath, pubPath
}

// mergeKeySignedPack builds a pack for stream and signs it with the key at
// keyPath and no transparency log entry, as epack sign --key --no-tlog does.
func mergeKeySignedPack(t *testing.T, dir, stream, keyPath string) string {
	t.Helper()
	b := builder.New(stream)
	if err := b.AddBytes("artifacts/data.json", []byte(`{"stream":"`+stream+`"}`)); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(dir, strings.ReplaceAll(stream, "/", "-")+".epack")
	if err := b.Build(packPath); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	signer, err := sign.NewSignerFromOptions(ctx, sign.SignPackOptions{KeyPath: keyPath, SkipTlog: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := sign.SignPackFile(ctx, packPath, signer); err != nil {
		t.Fatal(err)
	}
	return packPath
}

// mergeCertSigner attaches a recorded certificate-signed bundle in place of
// a real signature.
type mergeCertSigner struct{ bundle *bundle.Bundle }

func (s mergeCertSigner) Sign(context.Context, []byte) (*bundle.Bundle, error) { return s.bundle, nil }
func (s mergeCertSigner) Identity() string                                     { return "certificate" }

// mergeCertSignedPack builds a pack for stream carrying a certificate
// signature. It signs some other statement, but merge refuses it before it
// gets that far.
func mergeCertSignedPack(t *testing.T, dir, stream string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "pack", "verify", "testdata", "sigstore-js-provenance.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := &bundle.Bundle{}
	if err := b.UnmarshalJSON(data); err != nil {
		t.Fatal(err)
	}
	pb := builder.New(stream)
	if err := pb.AddBytes("artifacts/data.json", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(dir, strings.ReplaceAll(stream, "/", "-")+".epack")
	if err := pb.Build(packPath); err != nil {
		t.Fatal(err)
	}
	if err := sign.SignPackFile(context.Background(), packPath, mergeCertSigner{bundle: b}); err != nil {
		t.Fatal(err)
	}
	return packPath
}

// merge had no --public-key, so the only way to keep key signatures was
// --insecure-skip-attestation-verify, and its error pointed at a flag merge
// lacked.
func TestMerge_ChecksKeySignedSources(t *testing.T) {
	t.Setenv(securitypolicy.StrictProductionEnvVar, "")
	dir := t.TempDir()
	signerKey, signerPub := mergeKeyPair(t, dir, "signer")
	_, otherPub := mergeKeyPair(t, dir, "other")
	keySigned := []string{
		mergeKeySignedPack(t, dir, "acme/okta", signerKey),
		mergeKeySignedPack(t, dir, "acme/github", signerKey),
	}
	certSigned := []string{keySigned[0], mergeCertSignedPack(t, dir, "acme/aws")}
	// A pinned root keeps the cases that need one off the network.
	trustRoot := filepath.Join("..", "..", "..", "pack", "verify", "testdata", "public-good.json")

	tests := []struct {
		name     string
		sources  []string
		set      func()
		wantErr  string
		wantHint string
	}{
		{
			name: "signer's key",
			set:  func() { mergePublicKeys, mergeInsecureSkipTlog = []string{signerPub}, true },
		},
		{
			name: "signer's key among others",
			set:  func() { mergePublicKeys, mergeInsecureSkipTlog = []string{otherPub, signerPub}, true },
		},
		{
			name:    "another key",
			set:     func() { mergePublicKeys, mergeInsecureSkipTlog = []string{otherPub}, true },
			wantErr: "none of the 1 provided public keys signed this attestation",
		},
		{
			name:     "signer's key without --insecure-skip-tlog",
			set:      func() { mergePublicKeys, mergeTrustRoot = []string{signerPub}, trustRoot },
			wantErr:  "not recorded in a transparency log",
			wantHint: "--insecure-skip-tlog",
		},
		{
			name:     "no key",
			set:      func() { mergeInsecureSkipIdentityCheck, mergeTrustRoot = true, trustRoot },
			wantErr:  "signed with a key, not a certificate",
			wantHint: "--public-key",
		},
		{
			name:     "certificate signature with only a key",
			sources:  certSigned,
			set:      func() { mergePublicKeys, mergeInsecureSkipTlog, mergeTrustRoot = []string{signerPub}, true, trustRoot },
			wantErr:  "identity policy required",
			wantHint: "--issuer",
		},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetMergeFlags(t)
			out = output.New(&bytes.Buffer{}, &bytes.Buffer{}, output.Options{NoColor: true})
			mergeStream, mergeIncludeAttestations = "acme/all", true
			tt.set()
			outputPath := filepath.Join(dir, "merged-"+string(rune('a'+i))+".epack")

			sources := tt.sources
			if sources == nil {
				sources = keySigned
			}
			err := runMerge(nil, append([]string{outputPath}, sources...))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), tt.wantHint) {
					t.Fatalf("runMerge() = %v, want %q and %q", err, tt.wantErr, tt.wantHint)
				}
				return
			}
			if err != nil {
				t.Fatalf("runMerge() = %v", err)
			}
			merged, err := pack.Open(outputPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = merged.Close() }()
			prov := merged.Manifest().Provenance
			if prov == nil || len(prov.SourcePacks) != 2 {
				t.Fatalf("provenance = %+v, want two source packs", prov)
			}
			for _, sp := range prov.SourcePacks {
				if len(sp.EmbeddedAttestations) != 1 {
					t.Errorf("source %s has %d embedded attestations, want 1", sp.Stream, len(sp.EmbeddedAttestations))
				}
			}
		})
	}
}

func TestValidateMergeFlags_KeyFlags(t *testing.T) {
	t.Setenv(securitypolicy.StrictProductionEnvVar, "")

	tests := []struct {
		name    string
		set     func()
		wantErr string
	}{
		{name: "public key without attestations", set: func() { mergePublicKeys = []string{"key.pub"} }, wantErr: "--public-key requires --include-attestations"},
		{name: "skip tlog without attestations", set: func() { mergeInsecureSkipTlog = true }, wantErr: "--insecure-skip-tlog requires --include-attestations"},
		{
			name: "public key with skipped verification",
			set: func() {
				mergeIncludeAttestations, mergeInsecureSkipAttestationVerify, mergePublicKeys = true, true, []string{"key.pub"}
			},
			wantErr: "cannot combine --insecure-skip-attestation-verify with --public-key",
		},
		{
			name:    "skip tlog without a public key",
			set:     func() { mergeIncludeAttestations, mergeInsecureSkipTlog, mergeIssuer = true, true, "https://x" },
			wantErr: "--insecure-skip-tlog requires --public-key",
		},
		{name: "public key", set: func() { mergeIncludeAttestations, mergePublicKeys = true, []string{"key.pub"} }},
		{name: "public key skipping the log", set: func() {
			mergeIncludeAttestations, mergePublicKeys, mergeInsecureSkipTlog = true, []string{"key.pub"}, true
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetMergeFlags(t)
			tt.set()
			err := validateMergeFlags()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validateMergeFlags() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validateMergeFlags() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
