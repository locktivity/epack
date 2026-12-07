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
	b.WriteString(collectsSummary(c) + "\n")
	writeTable(&b, "\n| Field | Change | Base | Head |\n| --- | --- | --- | --- |\n", collectsRows(c), maxRows, "fields")
	return b.String()
}

// collectsSummary returns one sentence that counts each kind of change.
func collectsSummary(c *componentsdk.ManifestChanges) string {
	var parts []string
	for _, kind := range []struct {
		n         int
		one, many string
	}{
		{len(c.Added), "field added", "fields added"},
		{len(c.Removed), "field removed", "fields removed"},
		{len(c.Moved), "field moved between levels", "fields moved between levels"},
		{len(c.Redefined), "field redefined", "fields redefined"},
		{len(c.Denominators), "denominator changed", "denominators changed"},
		{len(c.Deprecated), "field deprecated", "fields deprecated"},
	} {
		if kind.n > 0 {
			parts = append(parts, count(kind.n, kind.one, kind.many))
		}
	}
	sentence := strings.Join(parts, ", ") + "."
	return strings.ToUpper(sentence[:1]) + sentence[1:]
}

// collectsRows returns one table row for each change. Removed fields come
// first and added fields last.
func collectsRows(c *componentsdk.ManifestChanges) []string {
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
	return rows
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return code(s)
}
