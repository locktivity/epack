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

// lists returns every list in c, so code that treats them alike does not
// name each one.
func (c *ManifestChanges) lists() []*[]FieldChange {
	return []*[]FieldChange{&c.Added, &c.Removed, &c.Moved, &c.Redefined, &c.Denominators, &c.Deprecated}
}

// Empty reports whether nothing changed.
func (c ManifestChanges) Empty() bool {
	for _, list := range c.lists() {
		if len(*list) > 0 {
			return false
		}
	}
	return true
}

// CompareManifests compares what two manifests' schemas say about each
// field. A field's label comes from the newer version where it has one.
func CompareManifests(older, newer CollectorManifest) (ManifestChanges, error) {
	var c ManifestChanges
	for _, list := range c.lists() {
		*list = []FieldChange{}
	}
	olderFields, err := older.Fields("")
	if err != nil {
		return c, err
	}
	newerFields, err := newer.Fields("")
	if err != nil {
		return c, err
	}
	type key struct{ artifact, pointer string }
	was := make(map[key]ManifestField, len(olderFields))
	for _, f := range olderFields {
		was[key{f.Artifact, f.Pointer}] = f
	}
	kept := map[key]bool{}
	for _, n := range newerFields {
		k := key{n.Artifact, n.Pointer}
		o, ok := was[k]
		if !ok {
			c.Added = append(c.Added, FieldChange{Artifact: n.Artifact, Pointer: n.Pointer, Label: n.Label, Level: n.Level})
			continue
		}
		kept[k] = true
		c.addChanges(o, n)
	}
	for _, o := range olderFields {
		if !kept[key{o.Artifact, o.Pointer}] {
			c.Removed = append(c.Removed, FieldChange{Artifact: o.Artifact, Pointer: o.Pointer, Label: o.Label, Level: o.Level})
		}
	}
	for _, list := range c.lists() {
		slices.SortFunc(*list, func(a, b FieldChange) int {
			return cmp.Or(cmp.Compare(a.Artifact, b.Artifact), cmp.Compare(a.Pointer, b.Pointer))
		})
	}
	return c, nil
}

// addChanges records how a field that is in both versions differs between
// them.
func (c *ManifestChanges) addChanges(o, n ManifestField) {
	change := FieldChange{Artifact: n.Artifact, Pointer: n.Pointer, Label: cmp.Or(n.Label, o.Label)}
	if o.Level != n.Level {
		c.Moved = append(c.Moved, change.fromTo(o.Level, n.Level))
	}
	if was, is := definition(o), definition(n); was != "" && is != "" && was != is {
		c.Redefined = append(c.Redefined, change.fromTo(was, is))
	}
	if o.Denominator != n.Denominator {
		c.Denominators = append(c.Denominators, change.fromTo(o.Denominator, n.Denominator))
	}
	if n.Deprecated && !o.Deprecated {
		c.Deprecated = append(c.Deprecated, change)
	}
}

func (f FieldChange) fromTo(from, to string) FieldChange {
	f.From, f.To = from, to
	return f
}

func definition(f ManifestField) string {
	return cmp.Or(f.Summary, f.Description)
}
