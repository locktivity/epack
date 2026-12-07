package outputcheck

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/jsonpointer"
)

// Kinds lists the values x-epack-kind can name. On a list or an object
// keyed by name, the kind sits on the item's or the member's schema.
var Kinds = []string{"count", "percent", "status", "date", "identifier", "enum", "text"}

// Topics lists the values x-epack-topic can name: the eight areas a
// reviewer judges a field under, and ContextTopic.
var Topics = []string{
	"identity_access", "data_protection", "logging_monitoring", "vulnerability_management",
	"change_management", "network_security", "backup_recovery", "configuration",
}

// ContextTopic is the topic of a field no reviewer judges, such as an
// identifier, a timestamp, or a note on how the collection went.
const ContextTopic = "context"

// FieldReference is what a schema says about one field, as Fields names
// fields. Level is the highest x-epack-level on the field or on any value
// that holds it, and Topic the nearest x-epack-topic on the field or on a
// value that holds it. The rest are the field's own keywords. Kind is read
// from the item or member schema of a list or keyed object when the field
// has none of its own.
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

// Measured reports whether the field holds a number or a true-or-false
// value, which the labels and reference checks cover.
func (f FieldReference) Measured() bool {
	return !slices.Contains(f.Types, "array") && !slices.Contains(f.Types, "object") &&
		(slices.Contains(f.Types, "number") || slices.Contains(f.Types, "integer") || slices.Contains(f.Types, "boolean"))
}

// References lists every field the schema allows, in the order Fields
// gives, with what the schema says about each.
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

// memberKind is the x-epack-kind of a list's items or of the members of an
// object keyed by name, or "".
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

// ReferenceProblems reports each x-epack keyword in the schema document
// whose value the protocol does not allow: a kind or topic outside Kinds
// and Topics, a source that is not an https URL, a state wording or empty
// note that is not text, a personal mark that is not true, and a goal on a
// date that is not later or earlier. It reads the document as written, so
// it also reports keywords in definitions no artifact reaches.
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
	where := at
	if where == "" {
		where = "the schema's root"
	}
	text := func(key string) (string, bool, bool) {
		raw, ok := n[key]
		if !ok {
			return "", false, true
		}
		s, isText := raw.(string)
		return s, true, isText && strings.TrimSpace(s) != ""
	}
	if kind, ok, valid := text("x-epack-kind"); ok && (!valid || !slices.Contains(Kinds, kind)) {
		out = append(out, fmt.Sprintf("%s: x-epack-kind %s is not one of %s", where, show(n["x-epack-kind"]), strings.Join(Kinds, ", ")))
	}
	if topic, ok, valid := text("x-epack-topic"); ok && (!valid || (topic != ContextTopic && !slices.Contains(Topics, topic))) {
		out = append(out, fmt.Sprintf("%s: x-epack-topic %s is not one of %s, or %s", where, show(n["x-epack-topic"]), strings.Join(Topics, ", "), ContextTopic))
	}
	if source, ok, valid := text("x-epack-source"); ok {
		u, err := url.Parse(source)
		if !valid || err != nil || u.Scheme != "https" || u.Host == "" {
			out = append(out, fmt.Sprintf("%s: x-epack-source %s is not an https URL", where, show(n["x-epack-source"])))
		}
	}
	for _, key := range []string{"x-epack-on", "x-epack-off", "x-epack-empty"} {
		if _, ok, valid := text(key); ok && !valid {
			out = append(out, fmt.Sprintf("%s: %s %s is not text", where, key, show(n[key])))
		}
	}
	if raw, ok := n["x-epack-personal"]; ok && raw != true {
		out = append(out, fmt.Sprintf("%s: x-epack-personal %s, want true or no keyword", where, show(raw)))
	}
	if goal, ok := n["x-epack-goal"]; ok {
		dated := n["x-epack-kind"] == "date"
		later := goal == "later" || goal == "earlier"
		switch {
		case dated && !later:
			out = append(out, fmt.Sprintf("%s: x-epack-goal %s on a date, want later or earlier", where, show(goal)))
		case !dated && later:
			out = append(out, fmt.Sprintf("%s: x-epack-goal %s is for a date, and the field's x-epack-kind is not date", where, show(goal)))
		}
	}
	return out
}

// MeasuredProblem reports what a measured value's schema lacks or gets
// wrong for the reference check: no kind, a kind that does not fit the
// value, no topic, or state wording on a value that is not true or false.
func MeasuredProblem(m Measured) []string {
	var out []string
	switch {
	case m.Kind == "":
		out = append(out, "no x-epack-kind")
	case m.Boolean && m.Kind != "status":
		out = append(out, fmt.Sprintf("x-epack-kind %s on a true-or-false value, want status", m.Kind))
	case !m.Boolean && m.Kind == "status":
		out = append(out, "x-epack-kind status on a number, want status only on a true-or-false value")
	}
	if m.Topic == "" {
		out = append(out, "no x-epack-topic on the value or on any value that holds it")
	}
	if !m.Boolean && (m.On != "" || m.Off != "") {
		out = append(out, "x-epack-on or x-epack-off on a value that is not true or false")
	}
	return out
}
