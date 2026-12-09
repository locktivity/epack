package verify

import (
	"context"
	"crypto"
	"fmt"
	"os"
	"regexp"

	"github.com/locktivity/epack/pack"
	"github.com/locktivity/epack/pack/verify"
)

// PackOpts configures pack verification workflow.
type PackOpts struct {
	// Identity policy for attestation verification
	Issuer        string
	IssuerRegexp  string
	Subject       string
	SubjectRegexp string

	// TrustRootPath pins a specific Sigstore trust root instead of fetching from TUF.
	TrustRootPath string

	// Offline disables live trust-root lookups and relies on embedded Rekor or
	// TSA timestamps only. Requires TrustRootPath.
	Offline bool

	// IntegrityOnly skips attestation verification, only checking digests.
	IntegrityOnly bool

	// RequireAttestation fails if no attestations are present.
	RequireAttestation bool

	// InsecureSkipIdentityCheck accepts any valid signer without identity verification.
	InsecureSkipIdentityCheck bool

	// InsecureSkipEmbeddedVerify skips verification of embedded attestations in merged packs.
	InsecureSkipEmbeddedVerify bool

	// PublicKeys are keys attestations may have been signed with instead of
	// a certificate. The key that verifies names the signer.
	PublicKeys []crypto.PublicKey

	// InsecureSkipTlog accepts key signatures that were not recorded in a
	// transparency log, such as one made with SignPackOptions.SkipTlog.
	// Certificate signatures still need their log entry.
	InsecureSkipTlog bool
}

// PackResult contains the outcomes of pack verification.
type PackResult struct {
	// Verified is true if all checks passed.
	Verified bool

	// Manifest metadata
	Stream     string
	PackDigest string

	// Counts
	ArtifactCount    int
	AttestationCount int

	// Attestations contains details about each verified attestation.
	// Only populated when attestations are verified (not in IntegrityOnly mode).
	Attestations []AttestationDetail

	// Errors from each verification step
	ArtifactErrors    []string
	PackDigestError   string
	AttestationErrors []string
	EmbeddedErrors    []string
}

// AttestationDetail contains identity information from a verified attestation.
type AttestationDetail struct {
	// Path is the attestation file path within the pack.
	Path string `json:"path"`

	// Issuer is the OIDC issuer that authenticated the signer.
	Issuer string `json:"issuer,omitempty"`

	// Subject is the certificate subject (email or URI from SAN).
	Subject string `json:"subject,omitempty"`

	// SignedAt is the timestamp from the transparency log entry.
	SignedAt string `json:"signed_at,omitempty"`

	// Method is "certificate" for a Fulcio-issued identity and "key" when
	// the signature was made with a key the caller provided; Subject is then
	// the key's fingerprint.
	Method string `json:"method,omitempty"`

	// LogIndex and LogID name the signature's entry in the transparency
	// log, when it was recorded in one.
	LogIndex *int64 `json:"log_index,omitempty"`
	LogID    string `json:"log_id,omitempty"`

	// Certificate is what a keyless signature's certificate says about the
	// CI run that signed. A signature made with a key has none.
	Certificate *CertificateDetail `json:"certificate,omitempty"`
}

// CertificateDetail is the CI run and source a keyless signature's
// certificate records, verify.CertificateClaims with JSON names. All of it
// comes from the signature file, so offline verification reports it too.
type CertificateDetail struct {
	// RunInvocationURI is the CI run that signed, such as a GitHub Actions
	// run attempt.
	RunInvocationURI string `json:"run_invocation_uri,omitempty"`
	// SourceRepositoryURI, SourceRepositoryDigest, and SourceRepositoryRef
	// are the repository whose workflow signed, with its commit and ref.
	SourceRepositoryURI    string `json:"source_repository_uri,omitempty"`
	SourceRepositoryDigest string `json:"source_repository_digest,omitempty"`
	SourceRepositoryRef    string `json:"source_repository_ref,omitempty"`
	// RunnerEnvironment says whether the runner was hosted by the CI
	// platform or by its user.
	RunnerEnvironment string `json:"runner_environment,omitempty"`
}

// HasErrors returns true if any verification step failed.
func (r *PackResult) HasErrors() bool {
	return len(r.ArtifactErrors) > 0 ||
		r.PackDigestError != "" ||
		len(r.AttestationErrors) > 0 ||
		len(r.EmbeddedErrors) > 0
}

// Pack runs the full verification pipeline on a pack.
//
// The verification steps are:
//  1. Artifact integrity - verify all embedded artifact digests
//  2. Pack digest - verify the canonical pack digest
//  3. Attestation verification - verify signatures and identity (unless IntegrityOnly)
//  4. Embedded attestation verification - for merged packs (unless InsecureSkipEmbeddedVerify)
func Pack(ctx context.Context, p *pack.Pack, opts PackOpts) (*PackResult, error) {
	manifest := p.Manifest()
	result := &PackResult{
		Stream:     manifest.Stream,
		PackDigest: manifest.PackDigest,
	}

	// Step 1: Verify artifact integrity
	result.ArtifactErrors = verifyArtifactIntegrity(p, &manifest)
	result.ArtifactCount = len(manifest.Artifacts)

	// Step 2: Verify pack digest using the pack library's canonical implementation.
	// SECURITY: Use p.VerifyPackDigest() rather than reimplementing digest logic.
	// This ensures consistency with the pack library and prevents algorithm drift.
	if err := p.VerifyPackDigest(); err != nil {
		result.PackDigestError = err.Error()
	}

	// Step 3: Verify attestations (unless integrity-only)
	attestations := p.ListAttestations()
	result.AttestationCount = len(attestations)

	if !opts.IntegrityOnly {
		if len(attestations) == 0 {
			if opts.RequireAttestation {
				result.AttestationErrors = append(result.AttestationErrors,
					"no attestations found, and --require-attestation needs at least one")
			}
		} else {
			details, errs := verifyAttestationsWorkflow(ctx, p, &manifest, attestations, opts)
			result.Attestations = details
			result.AttestationErrors = errs
		}
	}

	// Step 4: Verify embedded attestations in provenance (for merged packs)
	if !opts.IntegrityOnly && !opts.InsecureSkipEmbeddedVerify {
		if manifest.Provenance != nil && manifest.Provenance.Type == "merged" {
			result.EmbeddedErrors = verifyEmbeddedAttestationsWorkflow(ctx, p, opts)
		}
	}

	result.Verified = !result.HasErrors()
	return result, nil
}

// verifyArtifactIntegrity checks all embedded artifact digests.
func verifyArtifactIntegrity(p *pack.Pack, manifest *pack.Manifest) []string {
	var errors []string

	// SECURITY: Use a shared budget across all artifacts to prevent DoS.
	// Without this, a malicious pack with many large artifacts could exhaust
	// memory. The budget limits total bytes read across all ReadArtifact calls.
	budget := pack.NewReadBudget()

	for _, artifact := range manifest.Artifacts {
		if artifact.Type != "embedded" {
			continue
		}

		// Use ReadArtifactWithBudget which performs proper integrity verification
		// including size validation with proper error handling for malformed
		// size values (e.g., scientific notation like "1e0").
		_, err := p.ReadArtifactWithBudget(artifact.Path, budget)
		if err != nil {
			// SECURITY: Use %q to escape artifact paths which are untrusted input
			errors = append(errors, fmt.Sprintf("%q: %v", artifact.Path, err))
		}
	}

	return errors
}

// buildVerifierOptions builds verify options from PackOpts.
func buildVerifierOptions(opts PackOpts) ([]verify.Option, error) {
	var vopts []verify.Option

	if err := appendTrustRootOption(&vopts, opts.TrustRootPath); err != nil {
		return nil, err
	}
	if opts.Issuer != "" {
		vopts = append(vopts, verify.WithIssuer(opts.Issuer))
	}
	if err := appendVerifierRegexpOption(&vopts, opts.IssuerRegexp, "issuer-regexp", verify.WithIssuerRegexp); err != nil {
		return nil, err
	}
	if opts.Subject != "" {
		vopts = append(vopts, verify.WithSubject(opts.Subject))
	}
	if err := appendVerifierRegexpOption(&vopts, opts.SubjectRegexp, "subject-regexp", verify.WithSubjectRegexp); err != nil {
		return nil, err
	}
	if opts.Offline {
		vopts = append(vopts, verify.WithOffline())
	}
	if opts.InsecureSkipIdentityCheck {
		vopts = append(vopts, verify.WithInsecureSkipIdentityCheckForTesting())
	}
	if len(opts.PublicKeys) > 0 {
		vopts = append(vopts, verify.WithPublicKeys(opts.PublicKeys...))
	}
	if opts.InsecureSkipTlog {
		vopts = append(vopts, verify.WithInsecureSkipTlogForKeys())
	}

	return vopts, nil
}

func appendTrustRootOption(vopts *[]verify.Option, trustRootPath string) error {
	if trustRootPath == "" {
		return nil
	}
	data, err := os.ReadFile(trustRootPath)
	if err != nil {
		return fmt.Errorf("failed to read trust root %s: %w", trustRootPath, err)
	}
	tr, err := verify.LoadTrustedRoot(data)
	if err != nil {
		return fmt.Errorf("failed to parse trust root %s: %w", trustRootPath, err)
	}
	*vopts = append(*vopts, verify.WithTrustedRoot(tr))
	return nil
}

func appendVerifierRegexpOption(vopts *[]verify.Option, pattern, field string, fn func(*regexp.Regexp) verify.Option) error {
	if pattern == "" {
		return nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", field, err)
	}
	*vopts = append(*vopts, fn(re))
	return nil
}

// hasIdentityPolicy returns true if any identity constraint is specified.
// A provided public key is an identity policy of its own: only its holder
// could have signed.
func hasIdentityPolicy(opts PackOpts) bool {
	return opts.Issuer != "" || opts.IssuerRegexp != "" || opts.Subject != "" || opts.SubjectRegexp != "" || len(opts.PublicKeys) > 0
}

// ErrNoIdentityPolicy is returned when attestation verification is attempted
// without an identity policy and InsecureSkipIdentityCheck is not set.
var ErrNoIdentityPolicy = fmt.Errorf(
	"no identity policy specified: use Issuer/Subject to verify signer identity, " +
		"or InsecureSkipIdentityCheck to accept any valid signature (INSECURE)")

// ValidateIdentityPolicy checks that an identity policy is specified or explicitly skipped.
//
// SECURITY: Attestation verification without identity constraints means "any valid Sigstore
// signature is accepted" - an attacker could sign malicious packs with their own key.
// Callers must either specify identity constraints OR explicitly opt out.
func ValidateIdentityPolicy(opts PackOpts) error {
	if !hasIdentityPolicy(opts) && !opts.InsecureSkipIdentityCheck {
		return ErrNoIdentityPolicy
	}
	return nil
}

// verifyAttestationsWorkflow verifies all attestation signatures and statement semantics.
// Returns attestation details and any errors encountered.
func verifyAttestationsWorkflow(ctx context.Context, p *pack.Pack, manifest *pack.Manifest, attestations []string, opts PackOpts) ([]AttestationDetail, []string) {
	var details []AttestationDetail
	var errors []string

	// SECURITY: Require identity policy before attestation verification.
	// Uses centralized ValidateIdentityPolicy to ensure consistent enforcement.
	if err := ValidateIdentityPolicy(opts); err != nil {
		return nil, []string{err.Error()}
	}

	vopts, err := buildVerifierOptions(opts)
	if err != nil {
		return nil, []string{fmt.Sprintf("failed to build verifier options: %v", err)}
	}

	verifier, err := verify.NewSigstoreVerifier(vopts...)
	if err != nil {
		return nil, []string{fmt.Sprintf("failed to create verifier: %v", err)}
	}

	for _, attPath := range attestations {
		data, err := p.ReadAttestation(attPath)
		if err != nil {
			// SECURITY: Use %q to escape attestation paths which are untrusted input
			errors = append(errors, fmt.Sprintf("%q: failed to read: %v", attPath, err))
			continue
		}

		result, err := verifier.Verify(ctx, data)
		if err != nil {
			errors = append(errors, fmt.Sprintf("%q: verification failed: %v", attPath, err))
			continue
		}

		// Verify statement semantics: require valid in-toto statement with matching manifest digest.
		if err := verify.VerifyStatementSemantics(result, p.ManifestDigest()); err != nil {
			errors = append(errors, fmt.Sprintf("%q: %v", attPath, err))
			continue
		}

		details = append(details, attestationDetail(attPath, result))
	}

	return details, errors
}

// attestationDetail captures what a verified attestation says about who
// signed it, when, its entry in the transparency log, and its certificate.
func attestationDetail(path string, result *verify.Result) AttestationDetail {
	detail := AttestationDetail{Path: path}
	if result.Identity != nil {
		detail.Issuer = result.Identity.Issuer
		detail.Subject = result.Identity.Subject
		detail.Method = result.Identity.Method
	}
	if len(result.Timestamps) > 0 {
		detail.SignedAt = result.Timestamps[0].UTC().Format("2006-01-02T15:04:05Z")
	}
	if tl := result.TransparencyLog; tl != nil {
		index := tl.LogIndex
		detail.LogIndex, detail.LogID = &index, tl.LogID
	}
	if c := result.Certificate; c != nil {
		cert := CertificateDetail(*c)
		detail.Certificate = &cert
	}
	return detail
}

// verifyEmbeddedAttestationsWorkflow verifies embedded attestations in merged pack provenance.
func verifyEmbeddedAttestationsWorkflow(ctx context.Context, p *pack.Pack, opts PackOpts) []string {
	// SECURITY: Require identity policy before attestation verification.
	// Uses centralized ValidateIdentityPolicy to ensure consistent enforcement.
	if err := ValidateIdentityPolicy(opts); err != nil {
		return []string{err.Error()}
	}

	vopts, err := buildVerifierOptions(opts)
	if err != nil {
		return []string{fmt.Sprintf("failed to build verifier options: %v", err)}
	}

	verifier, err := verify.NewSigstoreVerifier(vopts...)
	if err != nil {
		return []string{fmt.Sprintf("failed to create verifier: %v", err)}
	}

	_, err = p.VerifyEmbeddedAttestations(ctx, verifier)
	if err != nil {
		return []string{err.Error()}
	}

	return nil
}
