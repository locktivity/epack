package sigstore

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	signsigstore "github.com/locktivity/epack/sign/sigstore"
)

func keySignedTestBundle(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	signer, err := signsigstore.NewSigner(context.Background(), signsigstore.Options{PrivateKey: key, SkipTlog: true})
	if err != nil {
		t.Fatal(err)
	}
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"manifest.json","digest":{"sha256":"` + strings.Repeat("ab", 32) + `"}}],"predicateType":"https://epack.dev/attestation/v1","predicate":{}}`)
	b, err := signer.Sign(context.Background(), statement)
	if err != nil {
		t.Fatal(err)
	}
	data, err := signsigstore.MarshalBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestNewVerifier_ChecksKeySignatures(t *testing.T) {
	key := newTestKey(t)
	bundle := keySignedTestBundle(t, key)

	tests := []struct {
		name    string
		cfg     VerifierConfig
		wantErr string
	}{
		{
			name: "signer's key, skipping the log",
			cfg:  VerifierConfig{PublicKeys: []crypto.PublicKey{key.Public()}, InsecureSkipTlogForKeys: true},
		},
		{
			name:    "another key",
			cfg:     VerifierConfig{PublicKeys: []crypto.PublicKey{newTestKey(t).Public()}, InsecureSkipTlogForKeys: true},
			wantErr: "none of the 1 provided public keys",
		},
		{
			name:    "signer's key requiring a log entry",
			cfg:     VerifierConfig{TrustRootPath: validTrustRootPath(), PublicKeys: []crypto.PublicKey{key.Public()}},
			wantErr: "not recorded in a transparency log",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := NewVerifier(tt.cfg)
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			result, err := v.Verify(context.Background(), bundle)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if result.Identity == nil || result.Identity.Method != "key" {
					t.Fatalf("Identity = %+v, want a key signer", result.Identity)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Verify = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
