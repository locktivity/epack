package cmd

import (
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/securityaudit"
	"github.com/locktivity/epack/internal/securitypolicy"
)

// resetMergeFlags clears every merge flag for one test and restores the
// previous values when it ends.
func resetMergeFlags(t *testing.T) {
	t.Helper()
	stream, mergedBy, include, force, dryRun := mergeStream, mergeMergedBy, mergeIncludeAttestations, mergeForce, mergeDryRun
	skipAttest, trustRoot := mergeInsecureSkipAttestationVerify, mergeTrustRoot
	issuer, subject, subjectRegex, skipIdentity := mergeIssuer, mergeSubject, mergeSubjectRegex, mergeInsecureSkipIdentityCheck
	publicKeys, skipTlog := mergePublicKeys, mergeInsecureSkipTlog
	t.Cleanup(func() {
		mergeStream, mergeMergedBy, mergeIncludeAttestations, mergeForce, mergeDryRun = stream, mergedBy, include, force, dryRun
		mergeInsecureSkipAttestationVerify, mergeTrustRoot = skipAttest, trustRoot
		mergeIssuer, mergeSubject, mergeSubjectRegex, mergeInsecureSkipIdentityCheck = issuer, subject, subjectRegex, skipIdentity
		mergePublicKeys, mergeInsecureSkipTlog = publicKeys, skipTlog
	})
	mergeStream, mergeMergedBy, mergeIncludeAttestations, mergeForce, mergeDryRun = "", "", false, false, false
	mergeInsecureSkipAttestationVerify, mergeTrustRoot = false, ""
	mergeIssuer, mergeSubject, mergeSubjectRegex, mergeInsecureSkipIdentityCheck = "", "", "", false
	mergePublicKeys, mergeInsecureSkipTlog = nil, false
}

// merge used to accept the signer flags, --trust-root and both insecure
// flags without --include-attestations, and the identity flags with
// --insecure-skip-attestation-verify, then ignore them.
func TestValidateMergeFlags_RefusesVerificationFlagsThatDoNothing(t *testing.T) {
	t.Setenv(securitypolicy.StrictProductionEnvVar, "")

	tests := []struct {
		name    string
		set     func()
		wantErr string
	}{
		{name: "issuer without attestations", set: func() { mergeIssuer = "https://x" }, wantErr: "--issuer requires --include-attestations"},
		{name: "subject without attestations", set: func() { mergeSubject = "foo" }, wantErr: "--subject requires --include-attestations"},
		{name: "subject regex without attestations", set: func() { mergeSubjectRegex = ".*" }, wantErr: "--subject-regex requires --include-attestations"},
		{name: "trust root without attestations", set: func() { mergeTrustRoot = "/nonexistent.json" }, wantErr: "--trust-root requires --include-attestations"},
		{name: "skip identity check without attestations", set: func() { mergeInsecureSkipIdentityCheck = true }, wantErr: "--insecure-skip-identity-check requires --include-attestations"},
		{name: "skip attestation verify without attestations", set: func() { mergeInsecureSkipAttestationVerify = true }, wantErr: "--insecure-skip-attestation-verify requires --include-attestations"},
		{
			name: "every flag from the report",
			set: func() {
				mergeIssuer, mergeSubject, mergeTrustRoot = "https://x", "foo", "/nonexistent.json"
				mergeInsecureSkipAttestationVerify, mergeInsecureSkipIdentityCheck = true, true
			},
			wantErr: "--issuer requires --include-attestations",
		},
		{
			name: "issuer with skipped verification",
			set: func() {
				mergeIncludeAttestations, mergeInsecureSkipAttestationVerify, mergeIssuer = true, true, "https://x"
			},
			wantErr: "cannot combine --insecure-skip-attestation-verify with --issuer",
		},
		{
			name:    "subject with skipped verification",
			set:     func() { mergeIncludeAttestations, mergeInsecureSkipAttestationVerify, mergeSubject = true, true, "foo" },
			wantErr: "cannot combine --insecure-skip-attestation-verify with --subject",
		},
		{
			name: "subject regex with skipped verification",
			set: func() {
				mergeIncludeAttestations, mergeInsecureSkipAttestationVerify, mergeSubjectRegex = true, true, ".*"
			},
			wantErr: "cannot combine --insecure-skip-attestation-verify with --subject-regex",
		},
		{
			name: "trust root with skipped verification",
			set: func() {
				mergeIncludeAttestations, mergeInsecureSkipAttestationVerify, mergeTrustRoot = true, true, "/nonexistent.json"
			},
			wantErr: "cannot combine --insecure-skip-attestation-verify with --trust-root",
		},
		{
			name: "skip identity check with skipped verification",
			set: func() {
				mergeIncludeAttestations, mergeInsecureSkipAttestationVerify, mergeInsecureSkipIdentityCheck = true, true, true
			},
			wantErr: "cannot combine --insecure-skip-attestation-verify with --insecure-skip-identity-check",
		},
		{name: "no verification flags", set: func() {}},
		{name: "attestations with an issuer", set: func() { mergeIncludeAttestations, mergeIssuer = true, "https://x" }},
		{name: "attestations with a trust root and subject", set: func() { mergeIncludeAttestations, mergeTrustRoot, mergeSubject = true, "/root.json", "foo" }},
		{name: "attestations with any signer", set: func() { mergeIncludeAttestations, mergeInsecureSkipIdentityCheck = true, true }},
		{name: "attestations unchecked", set: func() { mergeIncludeAttestations, mergeInsecureSkipAttestationVerify = true, true }},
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

// A refused combination must fail before strict production mode or the
// audit log treat an insecure flag that does nothing as a bypass.
func TestValidateMergeFlags_RefusesCombinationsBeforeStrictModeAndAudit(t *testing.T) {
	t.Setenv(securitypolicy.StrictProductionEnvVar, "1")
	resetMergeFlags(t)
	sink := &testAuditSink{}
	securityaudit.SetSink(sink)
	t.Cleanup(func() { securityaudit.SetSink(nil) })

	mergeInsecureSkipAttestationVerify, mergeInsecureSkipIdentityCheck = true, true
	err := validateMergeFlags()
	if err == nil || !strings.Contains(err.Error(), "requires --include-attestations") {
		t.Fatalf("validateMergeFlags() = %v, want the --include-attestations error", err)
	}
	if events := sink.Snapshot(); len(events) != 0 {
		t.Fatalf("audit events = %+v, want none", events)
	}
}

// The help used to say merge doesn't check signer identity, and its
// --include-attestations example failed for lack of a signer policy.
func TestMergeHelp_DescribesTheSignerCheck(t *testing.T) {
	if strings.Contains(mergeCmd.Long, "not verified during merge") {
		t.Errorf("merge help still says signer identity is not verified:\n%s", mergeCmd.Long)
	}
	for _, line := range strings.Split(mergeCmd.Long, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "epack merge ") || !strings.Contains(line, "--include-attestations") {
			continue
		}
		hasPolicy := strings.Contains(line, "--issuer") || strings.Contains(line, "--public-key") ||
			strings.Contains(line, "--insecure-skip-identity-check") || strings.Contains(line, "--insecure-skip-attestation-verify")
		if !hasPolicy {
			t.Errorf("merge help example has no signer policy, so it fails: %s", strings.TrimSpace(line))
		}
	}
	if !strings.Contains(mergeCmd.Long, "--include-attestations --issuer") || !strings.Contains(mergeCmd.Long, "--subject") {
		t.Errorf("merge help has no --include-attestations example with --issuer and --subject:\n%s", mergeCmd.Long)
	}
}
