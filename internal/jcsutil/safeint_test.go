package jcsutil

import (
	"encoding/json"
	"testing"
)

func safeIntPolicy() Options {
	return Options{NumberPolicy: NumberPolicySafeIntNonNegative}
}

// SafeIntNonNegative must agree with what canonicalization writes, so a
// reader shows the same integer the manifest digest covers.
func TestSafeIntNonNegative_MatchesCanonicalForm(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"0", 0},
		{"1000", 1000},
		{"1e3", 1000},
		{"1E3", 1000},
		{"1e+3", 1000},
		{"10e2", 1000},
		{"1000e0", 1000},
		{"1.0e3", 1000},
		{"1.00e3", 1000},
		{"9007199254740991", MaxSafeInt},
	} {
		got, err := SafeIntNonNegative(json.Number(tc.in))
		if err != nil {
			t.Errorf("SafeIntNonNegative(%s) error = %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("SafeIntNonNegative(%s) = %d, want %d", tc.in, got, tc.want)
		}
		canonical, err := CanonicalizeWithOptions([]byte(tc.in), safeIntPolicy())
		if err != nil {
			t.Fatalf("CanonicalizeWithOptions(%s) error = %v", tc.in, err)
		}
		if mustInt(t, canonical) != got {
			t.Errorf("SafeIntNonNegative(%s) = %d, canonical form is %s", tc.in, got, canonical)
		}
	}
}

func TestSafeIntNonNegative_RefusesWhatCanonicalizationRefuses(t *testing.T) {
	for _, in := range []string{"1.5", "-1", "-0.5", "1e-1", "1e-3", "9007199254740992", "1e100", "NaN", "Infinity", "abc"} {
		if got, err := SafeIntNonNegative(json.Number(in)); err == nil {
			t.Errorf("SafeIntNonNegative(%s) = %d, want an error", in, got)
		}
		if _, err := CanonicalizeWithOptions([]byte(in), safeIntPolicy()); err == nil {
			t.Errorf("CanonicalizeWithOptions(%s) succeeded, want an error", in)
		}
	}
}

func mustInt(t *testing.T, b []byte) int64 {
	t.Helper()
	n, err := json.Number(b).Int64()
	if err != nil {
		t.Fatalf("canonical form %s is not a plain integer: %v", b, err)
	}
	return n
}
