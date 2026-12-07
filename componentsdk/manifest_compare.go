package componentsdk

import (
	"cmp"
	"slices"
)

// ManifestChanges is what changes in what a collector collects between two
// versions. Each list holds fields matched by artifact and pointer, sorted
// by artifact and then pointer. Added and Removed give the field's level
// in the version that has it. Moved gives the level before and after.
// Redefined gives the definition before and after, for a field whose
// definition changed. A field's definition is its x-epack-summary, or its
// description in a schema written before summaries. Denominators gives the count a percentage is taken of, before
// and after, where it changed, including one recorded for the first time.
// Deprecated lists fields deprecated in the newer version and not in the
// older one.
type ManifestChanges struct {
	Added        []FieldChange `json:"added"`
	Removed      []FieldChange `json:"removed"`
	Moved        []FieldChange `json:"moved"`
	Redefined    []FieldChange `json:"redefined"`
	Denominators []FieldChange `json:"denominators"`
	Deprecated   []FieldChange `json:"deprecated"`
}

// FieldChange is one field in ManifestChanges.
type FieldChange struct {
	Artifact string `json:"artifact"`
	Pointer  string `json:"pointer"`
	Label    string `json:"label,omitempty"`
	Level    string `json:"level,omitempty"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
}

// Empty reports whether nothing changed.
func (c ManifestChanges) Empty() bool {
	return len(c.Added)+len(c.Removed)+len(c.Moved)+len(c.Redefined)+len(c.Denominators)+len(c.Deprecated) == 0
}

// CompareManifests compares what two manifests' schemas say about each
// field. A field's label comes from the newer version where it has one.
func CompareManifests(older, newer CollectorManifest) (ManifestChanges, error) {
	c := ManifestChanges{
		Added: []FieldChange{}, Removed: []FieldChange{}, Moved: []FieldChange{},
		Redefined: []FieldChange{}, Denominators: []FieldChange{}, Deprecated: []FieldChange{},
	}
	before, err := older.Fields("")
	if err != nil {
		return c, err
	}
	after, err := newer.Fields("")
	if err != nil {
		return c, err
	}
	type key struct{ artifact, pointer string }
	old := make(map[key]ManifestField, len(before))
	for _, f := range before {
		old[key{f.Artifact, f.Pointer}] = f
	}
	seen := map[key]bool{}
	for _, n := range after {
		k := key{n.Artifact, n.Pointer}
		seen[k] = true
		o, ok := old[k]
		change := FieldChange{Artifact: n.Artifact, Pointer: n.Pointer, Label: cmp.Or(n.Label, o.Label)}
		if !ok {
			change.Level = n.Level
			c.Added = append(c.Added, change)
			continue
		}
		if o.Level != n.Level {
			moved := change
			moved.From, moved.To = o.Level, n.Level
			c.Moved = append(c.Moved, moved)
		}
		if before, after := definition(o), definition(n); before != "" && after != "" && before != after {
			redefined := change
			redefined.From, redefined.To = before, after
			c.Redefined = append(c.Redefined, redefined)
		}
		if o.Denominator != n.Denominator {
			den := change
			den.From, den.To = o.Denominator, n.Denominator
			c.Denominators = append(c.Denominators, den)
		}
		if n.Deprecated && !o.Deprecated {
			c.Deprecated = append(c.Deprecated, change)
		}
	}
	for _, o := range before {
		if !seen[key{o.Artifact, o.Pointer}] {
			c.Removed = append(c.Removed, FieldChange{Artifact: o.Artifact, Pointer: o.Pointer, Label: o.Label, Level: o.Level})
		}
	}
	for _, list := range []*[]FieldChange{&c.Added, &c.Removed, &c.Moved, &c.Redefined, &c.Denominators, &c.Deprecated} {
		slices.SortFunc(*list, func(a, b FieldChange) int {
			return cmp.Or(cmp.Compare(a.Artifact, b.Artifact), cmp.Compare(a.Pointer, b.Pointer))
		})
	}
	return c, nil
}

func definition(f ManifestField) string {
	return cmp.Or(f.Summary, f.Description)
}
