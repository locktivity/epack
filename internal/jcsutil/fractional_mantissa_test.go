package jcsutil

import (
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand"
	"testing"
)

// Spec §3.2 and R-029: readers accept any JSON number, fractional mantissa
// included, that evaluates to a whole number from 0 to 2^53-1.
func TestSafeIntNonNegative_FractionalMantissa(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"1.5e3", 1500},
		{"1.23e2", 123},
		{"1.2e3", 1200},
		{"0.5e1", 5},
		{"0.05e2", 5},
		{"80e-1", 8},
		{"9.007199254740991e15", MaxSafeInt},
		{"0e999999999999999999", 0},
		{"-0.0e5", 0},
	} {
		got, err := SafeIntNonNegative(json.Number(tc.in))
		if err != nil || got != tc.want {
			t.Errorf("SafeIntNonNegative(%s) = %d, %v; want %d", tc.in, got, err, tc.want)
		}
	}
}

// A float64 rounds these to whole numbers; their exact values are not.
func TestSafeIntNonNegative_ExactDecimal(t *testing.T) {
	for _, in := range []string{
		"4.5035996273704965e15",
		"45035996273704965e-1",
		"1.0000000000000001e3",
		"9.007199254740992e15",
		"-1.5e3",
		"1e1000000000000",
		"1e-1000000000000",
		"1.5e-1000000000000",
		"1.", ".5", "1e", "1e+", "0x10", "1_000",
	} {
		if got, err := SafeIntNonNegative(json.Number(in)); err == nil {
			t.Errorf("SafeIntNonNegative(%s) = %d, want an error", in, got)
		}
	}
}

// ratSafeInt is the reference: exact rational arithmetic on small inputs.
func ratSafeInt(s string) (int64, bool) {
	r, ok := new(big.Rat).SetString(s)
	if !ok || r.Sign() < 0 || !r.IsInt() || r.Num().Cmp(big.NewInt(MaxSafeInt)) > 0 {
		return 0, false
	}
	return r.Num().Int64(), true
}

func TestSafeIntNonNegative_MatchesExactReference(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 200000; i++ {
		intPart := fmt.Sprint(rng.Int63n(100000))
		if rng.Intn(4) == 0 {
			intPart = fmt.Sprint(rng.Int63())
		}
		s := intPart
		if rng.Intn(2) == 0 {
			s += "." + fmt.Sprintf("%0*d", 1+rng.Intn(4), rng.Intn(10000))
		}
		if rng.Intn(3) != 0 {
			s += fmt.Sprintf("e%d", rng.Intn(41)-20)
		}
		if rng.Intn(5) == 0 {
			s = "-" + s
		}
		want, wantOK := ratSafeInt(s)
		got, err := SafeIntNonNegative(json.Number(s))
		if (err == nil) != wantOK || got != want {
			t.Fatalf("SafeIntNonNegative(%s) = %d, %v; exact answer %d, %v", s, got, err, want, wantOK)
		}
		if err == nil {
			canonical, cerr := CanonicalizeWithOptions([]byte(s), Options{NumberPolicy: NumberPolicySafeIntNonNegative})
			if cerr != nil || string(canonical) != fmt.Sprint(want) {
				t.Fatalf("canonical form of %s = %s, %v; want %d", s, canonical, cerr, want)
			}
		}
	}
}
