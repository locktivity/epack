package outputcheck

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const referenceSchema = `{
  "type": "object",
  "properties": {
    "collected_at": {"type": "string", "x-epack-kind": "date", "x-epack-topic": "context"},
    "users": {
      "type": "object",
      "x-epack-topic": "identity_access",
      "properties": {
        "total": {"type": "integer", "x-epack-kind": "count", "x-epack-label": "Users", "x-epack-summary": "Users in the org.", "x-epack-empty": "No users"},
        "mfa_pct": {"type": ["integer", "null"], "x-epack-kind": "percent", "x-epack-denominator": "total", "x-epack-rounding": "floor",
          "x-epack-source": "https://example.com/mfa"},
        "by_os": {"type": "object", "additionalProperties": {"type": "integer", "x-epack-kind": "count"}},
        "rows": {
          "type": "array",
          "x-epack-level": "audit",
          "items": {"type": "object", "properties": {
            "login": {"type": "string", "x-epack-kind": "identifier", "x-epack-personal": true},
            "mfa": {"type": "boolean", "x-epack-kind": "status", "x-epack-on": "On", "x-epack-off": "Off"},
            "groups": {"type": "array", "items": {"type": "string", "x-epack-kind": "identifier"}},
            "notes": {"type": "string", "x-epack-level": "internal", "x-epack-topic": "context", "deprecated": true}
          }}
        }
      }
    }
  }
}`

func TestReferencesInheritLevelsAndTopics(t *testing.T) {
	refs := References(mustCompile(t, referenceSchema))
	by := map[string]FieldReference{}
	var order []string
	for _, r := range refs {
		by[r.Pointer] = r
		order = append(order, r.Pointer)
	}
	want := []string{"/collected_at", "/users/by_os", "/users/mfa_pct", "/users/rows/*/groups", "/users/rows/*/login", "/users/rows/*/mfa", "/users/rows/*/notes", "/users/total"}
	if !slices.Equal(order, want) {
		t.Fatalf("pointers = %v, want %v", order, want)
	}
	cases := []struct {
		pointer, level, topic, kind string
	}{
		{"/collected_at", "trust", "context", "date"},
		{"/users/by_os", "trust", "identity_access", "count"},
		{"/users/mfa_pct", "trust", "identity_access", "percent"},
		{"/users/rows/*/groups", "audit", "identity_access", "identifier"},
		{"/users/rows/*/mfa", "audit", "identity_access", "status"},
		{"/users/rows/*/notes", "internal", "context", ""},
	}
	for _, c := range cases {
		got := by[c.pointer]
		if got.Level != c.level || got.Topic != c.topic || got.Kind != c.kind {
			t.Errorf("%s: level %q topic %q kind %q, want %q %q %q", c.pointer, got.Level, got.Topic, got.Kind, c.level, c.topic, c.kind)
		}
	}
	if r := by["/users/mfa_pct"]; r.Denominator != "total" || r.Rounding != "floor" || r.Source != "https://example.com/mfa" {
		t.Errorf("mfa_pct keywords: %+v", r)
	}
	if r := by["/users/rows/*/login"]; !r.Personal || r.Measured() {
		t.Errorf("login: personal %v, measured %v", r.Personal, r.Measured())
	}
	if r := by["/users/rows/*/mfa"]; r.On != "On" || r.Off != "Off" || !r.Measured() {
		t.Errorf("mfa: %+v", r)
	}
	if r := by["/users/total"]; r.Empty != "No users" || r.Label != "Users" {
		t.Errorf("total: %+v", r)
	}
	if !by["/users/rows/*/notes"].Deprecated {
		t.Error("notes is deprecated")
	}
}

func TestReferenceProblemsReportValuesTheProtocolDoesNotAllow(t *testing.T) {
	var root any
	raw := `{"properties": {
	  "a": {"x-epack-kind": "number"},
	  "b": {"x-epack-topic": "security"},
	  "c": {"x-epack-source": "http://example.com"},
	  "d": {"x-epack-on": ""},
	  "e": {"x-epack-personal": "yes"},
	  "f": {"x-epack-kind": "date", "x-epack-goal": "higher"},
	  "g": {"x-epack-kind": "count", "x-epack-goal": "later"},
	  "h": {"x-epack-kind": "date", "x-epack-goal": "later", "x-epack-topic": "context", "x-epack-source": "https://example.com/a"}
	}}`
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(ReferenceProblems(root), "\n")
	for _, want := range []string{
		`/properties/a: x-epack-kind "number" is not one of`,
		`/properties/b: x-epack-topic "security" is not one of`,
		`/properties/c: x-epack-source "http://example.com" is not an https URL`,
		`/properties/d: x-epack-on "" is not text`,
		`/properties/e: x-epack-personal "yes", want true`,
		`/properties/f: x-epack-goal "higher" on a date, want later or earlier`,
		`/properties/g: x-epack-goal "later" is for a date`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("problems lack %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "/properties/h") {
		t.Errorf("a field with allowed values is reported:\n%s", got)
	}
}

func TestMeasuredValuesCarryKindAndInheritedTopic(t *testing.T) {
	s := mustCompile(t, referenceSchema)
	doc := map[string]any{"users": map[string]any{"total": 2.0, "mfa_pct": 50.0, "rows": []any{map[string]any{"mfa": true}}}}
	got := map[string]Measured{}
	for _, m := range MeasuredValues(s, doc) {
		got[m.Pointer] = m
	}
	if m := got["/users/rows/0/mfa"]; m.Kind != "status" || m.Topic != "identity_access" || m.On != "On" {
		t.Errorf("mfa: %+v", m)
	}
	if problems := MeasuredProblem(got["/users/total"]); len(problems) != 0 {
		t.Errorf("total: %v", problems)
	}
	bad := Measured{Boolean: true, Kind: "count", On: "On"}
	if p := strings.Join(MeasuredProblem(bad), "; "); !strings.Contains(p, "x-epack-kind count on a true-or-false value") || !strings.Contains(p, "no x-epack-topic") {
		t.Errorf("problems = %s", p)
	}
	if p := GoalProblem(Measured{Goal: "zero", Rounding: "ceil"}); p != "" {
		t.Errorf("zero over a ceil rounding: %s", p)
	}
	if p := GoalProblem(Measured{Goal: "zero", Rounding: "floor"}); !strings.Contains(p, "disagrees") {
		t.Errorf("zero over a floor rounding: %q", p)
	}
	if p := strings.Join(MeasuredProblem(Measured{Kind: "status", Topic: "context", On: "x"}), "; "); !strings.Contains(p, "status only on a true-or-false") || !strings.Contains(p, "x-epack-on or x-epack-off") {
		t.Errorf("problems = %s", p)
	}
}
