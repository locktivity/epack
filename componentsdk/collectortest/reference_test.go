package collectortest

import "testing"

const labeled = `, "x-epack-label": "Two-factor required", "x-epack-summary": "Whether every member must use two-factor authentication.", "x-epack-goal": true`

func TestTheReferenceCheckWantsAKindAndATopicOnEachValue(t *testing.T) {
	want := "artifacts/probe.json: no x-epack-kind for /two_factor"
	expectViolation(t, checkSuite(t, labelSuite(labeled)), "reference", want)
	expectViolation(t, checkSuite(t, labelSuite(labeled+`, "x-epack-kind": "status"`)), "reference",
		"artifacts/probe.json: no x-epack-topic on the value or on any value that holds it for /two_factor")
	placed := labelSuite(labeled + `, "x-epack-kind": "status", "x-epack-topic": "identity_access"`)
	if got := violationsOf(checkSuite(t, placed), "reference"); len(got) != 0 {
		t.Errorf("a value with a kind and a topic, and a normalized artifact the SDK's schema places: %+v", got)
	}
}

func TestTheReferenceCheckReportsAKindThatDoesNotFit(t *testing.T) {
	s := labelSuite(labeled + `, "x-epack-kind": "count", "x-epack-topic": "identity_access"`)
	expectViolation(t, checkSuite(t, s), "reference", "x-epack-kind count on a true-or-false value, want status for /two_factor")
}

func TestTheReferenceCheckReportsAValueTheProtocolDoesNotAllow(t *testing.T) {
	s := labelSuite(labeled + `, "x-epack-kind": "status", "x-epack-topic": "security", "x-epack-source": "http://example.com"`)
	r := checkSuite(t, s)
	expectViolation(t, r, "reference", `artifacts/probe.json /properties/two_factor: x-epack-topic "security" is not one of`)
	expectViolation(t, r, "reference", `artifacts/probe.json /properties/two_factor: x-epack-source "http://example.com" is not an https URL`)
}

func TestTheReferenceCheckCanBeWaived(t *testing.T) {
	s := labelSuite(labeled)
	s.Waivers = append(s.Waivers, waive("reference"))
	if got := violationsOf(checkSuite(t, s), "reference"); len(got) != 0 {
		t.Errorf("a waived check: %+v", got)
	}
}
