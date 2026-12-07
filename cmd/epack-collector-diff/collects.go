package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// buildSchemas returns the schemas the collector build file carries, from
// the first scenario in key order that has one, or nil when none does. A
// build file describes the build rather than the run, so every scenario's
// is the same.
func (t *tree) buildSchemas(other *tree) map[string]json.RawMessage {
	for _, k := range sortedKeys(t.scenarios) {
		sc := t.scenarios[k]
		for _, path := range sortedKeys(sc.files) {
			if t.schema(sc.key(), path, other) != componentsdk.BuildSchema {
				continue
			}
			var b componentsdk.CollectorBuild
			if json.Unmarshal(sc.files[path], &b) == nil && len(b.Schemas) > 0 {
				return b.Schemas
			}
		}
	}
	return nil
}

// compareCollects compares the schemas the two trees' build files carry,
// as a release's manifests would be compared. It returns nil when either
// tree has none, which a collector built before build files does not.
func compareCollects(base, head *tree) (*componentsdk.ManifestChanges, error) {
	b, h := base.buildSchemas(head), head.buildSchemas(base)
	if b == nil || h == nil {
		return nil, nil
	}
	c, err := componentsdk.CompareManifests(componentsdk.CollectorManifest{Schemas: b}, componentsdk.CollectorManifest{Schemas: h})
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// renderCollects writes the "What it collects" section: a sentence of
// counts and a table of at most maxRows fields.
func renderCollects(c *componentsdk.ManifestChanges, maxRows int) string {
	var b strings.Builder
	b.WriteString("\n#### What it collects\n\n")
	if c.Empty() {
		b.WriteString("No field was added, removed, moved between levels, or redefined.\n")
		return b.String()
	}
	var parts []string
	add := func(n int, one, many string) {
		if n > 0 {
			parts = append(parts, count(n, one, many))
		}
	}
	add(len(c.Added), "field added", "fields added")
	add(len(c.Removed), "field removed", "fields removed")
	add(len(c.Moved), "field moved between levels", "fields moved between levels")
	add(len(c.Redefined), "field redefined", "fields redefined")
	add(len(c.Denominators), "denominator changed", "denominators changed")
	add(len(c.Deprecated), "field deprecated", "fields deprecated")
	b.WriteString(strings.ToUpper(parts[0][:1]) + parts[0][1:])
	if len(parts) > 1 {
		b.WriteString(", " + strings.Join(parts[1:], ", "))
	}
	b.WriteString(".\n")

	var rows []string
	row := func(f componentsdk.FieldChange, change, before, after string) {
		name := code(f.Artifact + "#" + f.Pointer)
		if f.Label != "" {
			name += " " + text(f.Label)
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s |\n", name, change, before, after))
	}
	for _, f := range c.Removed {
		row(f, "Removed", text(f.Level), "absent")
	}
	for _, f := range c.Redefined {
		row(f, "Redefined", text(truncate(f.From, 120)), text(truncate(f.To, 120)))
	}
	for _, f := range c.Moved {
		row(f, "Level", text(f.From), text(f.To))
	}
	for _, f := range c.Denominators {
		row(f, "Denominator", orNone(f.From), orNone(f.To))
	}
	for _, f := range c.Deprecated {
		row(f, "Deprecated", "", "")
	}
	for _, f := range c.Added {
		row(f, "Added", "absent", text(f.Level))
	}
	shown := rows[:min(len(rows), maxRows)]
	if len(shown) > 0 {
		b.WriteString("\n| Field | Change | Base | Head |\n| --- | --- | --- | --- |\n")
		for _, r := range shown {
			b.WriteString(r)
		}
		if len(shown) < len(rows) {
			fmt.Fprintf(&b, "\nThe table shows the first %d of %d fields.\n", len(shown), len(rows))
		}
	}
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return code(s)
}
