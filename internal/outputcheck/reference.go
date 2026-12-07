package outputcheck

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/jsonpointer"
)

// Kinds lists the allowed values of x-epack-kind. For a list or an object
// keyed by name, the keyword goes on the item or member schema.
var Kinds = []string{"count", "percent", "status", "date", "identifier", "enum", "text"}

// Topics lists the allowed values of x-epack-topic other than ContextTopic.
var Topics = []string{
	"identity_access", "data_protection", "logging_monitoring", "vulnerability_management",
	"change_management", "network_security", "backup_recovery", "configuration",
}

// ContextTopic is the topic for a field that is not reviewed, such as an
// identifier, a timestamp, or a note about the collection run.
const ContextTopic = "context"

// FieldReference has the x-epack keywords of one field. Pointer names the
// field the same way Fields does. Level is the highest x-epack-level on the
// field or on any object that contains it. Topic is the nearest
// x-epack-topic, on the field or above it. For a list or keyed object with
// no kind of its own, Kind comes from the item or member schema. The other
// values are the field's own keywords.
type FieldReference struct {
	Pointer     string   `json:"pointer"`
	Level       string   `json:"level"`
	Topic       string   `json:"topic,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	Label       string   `json:"label,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Description string   `json:"description,omitempty"`
	Method      string   `json:"method,omitempty"`
	Source      string   `json:"source,omitempty"`
	Denominator string   `json:"denominator,omitempty"`
	Rounding    string   `json:"rounding,omitempty"`
	Goal        any      `json:"goal,omitempty"`
	On          string   `json:"on,omitempty"`
	Off         string   `json:"off,omitempty"`
	Empty       string   `json:"empty,omitempty"`
	Null        string   `json:"null,omitempty"`
	Personal    bool     `json:"personal,omitempty"`
	Deprecated  bool     `json:"deprecated,omitempty"`
	Types       []string `json:"types,omitempty"`
}

// Measured reports whether the field is a number or a true-or-false value.
// The labels and reference checks apply only to those.
func (f FieldReference) Measured() bool {
	return !slices.Contains(f.Types, "array") && !slices.Contains(f.Types, "object") &&
		(slices.Contains(f.Types, "number") || slices.Contains(f.Types, "integer") || slices.Contains(f.Types, "boolean"))
}

// References returns a FieldReference for every field in the schema, in the
// same order as Fields.
func References(s *Schema) []FieldReference {
	var out []FieldReference
	seen := map[string]bool{}
	var walk func(v view, tokens []string, rank int, topic string, deprecated bool)
	walk = func(v view, tokens []string, rank int, topic string, deprecated bool) {
		rank = max(rank, levelOf(v))
		if t := v.text("x-epack-topic"); t != "" {
			topic = t
		}
		if d, _ := v.keyword("deprecated"); d == true {
			deprecated = true
		}
		if names := propertyNames(v); len(names) > 0 {
			for _, name := range names {
				walk(s.member(v, name), append(append([]string(nil), tokens...), name), rank, topic, deprecated)
			}
			return
		}
		if inner, ok := s.nested(v); ok {
			walk(inner, append(append([]string(nil), tokens...), "*"), rank, topic, deprecated)
			return
		}
		p := jsonpointer.Format(tokens)
		if seen[p] {
			return
		}
		seen[p] = true
		out = append(out, s.reference(v, p, rank, topic, deprecated))
	}
	walk(s.rootView(), nil, 0, "", false)
	return out
}

func (s *Schema) reference(v view, pointer string, rank int, topic string, deprecated bool) FieldReference {
	goal, _ := v.keyword("x-epack-goal")
	personal, _ := v.keyword("x-epack-personal")
	f := FieldReference{
		Pointer:     pointer,
		Level:       string(componenttypes.LevelAt(rank)),
		Topic:       topic,
		Kind:        v.text("x-epack-kind"),
		Label:       v.text("x-epack-label"),
		Summary:     v.text("x-epack-summary"),
		Description: v.text("description"),
		Method:      v.text("x-epack-method"),
		Source:      v.text("x-epack-source"),
		Denominator: v.text("x-epack-denominator"),
		Rounding:    v.text("x-epack-rounding"),
		Goal:        goal,
		On:          v.text("x-epack-on"),
		Off:         v.text("x-epack-off"),
		Empty:       v.text("x-epack-empty"),
		Null:        v.text("x-epack-null"),
		Personal:    personal == true,
		Deprecated:  deprecated,
		Types:       v.types(),
	}
	if f.Kind == "" {
		f.Kind = s.memberKind(v)
	}
	return f
}

// memberKind returns the x-epack-kind on the item schema of a list, or on
// the member schema of an object keyed by name. It returns "" when there is
// none.
func (s *Schema) memberKind(v view) string {
	if item := s.item(v, 0); len(item) > 0 {
		return item.text("x-epack-kind")
	}
	var members view
	for _, obj := range v {
		if ap, ok := obj["additionalProperties"].(map[string]any); ok {
			members = s.expand(members, ap)
		}
	}
	return members.text("x-epack-kind")
}

// ReferenceProblems reports each x-epack keyword in a schema document that
// has a value that is not allowed:
//
//   - an x-epack-kind that is not in Kinds
//   - an x-epack-topic that is not in Topics and is not ContextTopic
//   - an x-epack-source that is not an https URL
//   - an x-epack-on, x-epack-off, or x-epack-empty that is not text
//   - an x-epack-personal that is not true
//   - an x-epack-goal other than later or earlier on a date, or one of
//     those two on a field that is not a date
//
// It checks the whole document, including definitions that no artifact
// uses.
func ReferenceProblems(root any) []string {
	var out []string
	var walk func(node any, at string)
	walk = func(node any, at string) {
		switch n := node.(type) {
		case map[string]any:
			out = append(out, keywordProblems(n, at)...)
			for _, key := range sortedKeys(n) {
				walk(n[key], at+"/"+jsonpointer.Escape(key))
			}
		case []any:
			for i, item := range n {
				walk(item, fmt.Sprintf("%s/%d", at, i))
			}
		}
	}
	walk(root, "")
	sort.Strings(out)
	return out
}

func keywordProblems(n map[string]any, at string) []string {
	var out []string
	where := cmp.Or(at, "the schema's root")
	report := func(format string, args ...any) {
		out = append(out, where+": "+fmt.Sprintf(format, args...))
	}
	if raw, ok := n["x-epack-kind"]; ok && !slices.Contains(Kinds, textOf(raw)) {
		report("x-epack-kind %s is not one of %s", show(raw), strings.Join(Kinds, ", "))
	}
	if raw, ok := n["x-epack-topic"]; ok && textOf(raw) != ContextTopic && !slices.Contains(Topics, textOf(raw)) {
		report("x-epack-topic %s is not one of %s, or %s", show(raw), strings.Join(Topics, ", "), ContextTopic)
	}
	if raw, ok := n["x-epack-source"]; ok && !httpsURL(textOf(raw)) {
		report("x-epack-source %s is not an https URL", show(raw))
	}
	for _, key := range []string{"x-epack-on", "x-epack-off", "x-epack-empty"} {
		if raw, ok := n[key]; ok && strings.TrimSpace(textOf(raw)) == "" {
			report("%s %s is not text", key, show(raw))
		}
	}
	if raw, ok := n["x-epack-personal"]; ok && raw != true {
		report("x-epack-personal %s, want true or no keyword", show(raw))
	}
	if goal, ok := n["x-epack-goal"]; ok {
		dated := n["x-epack-kind"] == "date"
		switch {
		case dated && !dateGoal(goal):
			report("%s", dateGoalProblem(goal))
		case !dated && dateGoal(goal):
			report("x-epack-goal %s is for a date, and the field's x-epack-kind is not date", show(goal))
		}
	}
	return out
}

// textOf returns raw when it is a string, and "" for any other value.
func textOf(raw any) string {
	s, _ := raw.(string)
	return s
}

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// dateGoal reports whether goal is one a date can have.
func dateGoal(goal any) bool {
	return goal == "later" || goal == "earlier"
}

func dateGoalProblem(goal any) string {
	return fmt.Sprintf("x-epack-goal %s on a date, want later or earlier", show(goal))
}

// MeasuredProblem returns the reference check's problems with one measured
// value. The value needs a topic and a kind that matches its type, and only
// a true-or-false value can have x-epack-on or x-epack-off.
func MeasuredProblem(m Measured) []string {
	var out []string
	switch {
	case m.Kind == "":
		out = append(out, "no x-epack-kind")
	case m.Boolean && m.Kind != "status":
		out = append(out, fmt.Sprintf("x-epack-kind %s on a true-or-false value, want status", m.Kind))
	case !m.Boolean && m.Kind == "status":
		out = append(out, "x-epack-kind status on a number, want a kind for numbers such as count or percent")
	}
	if m.Topic == "" {
		out = append(out, "no x-epack-topic on the value or on an object that contains it")
	}
	if !m.Boolean && (m.On != "" || m.Off != "") {
		out = append(out, "x-epack-on or x-epack-off on a value that is not true or false")
	}
	return out
}
