package componentsdk

import (
	"cmp"
	"slices"
)

// ManifestChanges lists the differences between the fields of two versions
// of a collector. Fields are matched by artifact and pointer, and each list
// is sorted by artifact and then pointer.
type ManifestChanges struct {
	// Added and Removed set Level to the field's level in the version that
	// has it.
	Added   []FieldChange `json:"added"`
	Removed []FieldChange `json:"removed"`
	// Moved has the fields whose level changed. From and To are the levels.
	Moved []FieldChange `json:"moved"`
	// Redefined has the fields whose x-epack-summary changed. From and To
	// are the old and new text. A field with no summary is compared by its
	// description.
	Redefined []FieldChange `json:"redefined"`
	// Denominators has the percentages whose x-epack-denominator changed,
	// was added, or was removed. From and To are the old and new
	// denominator.
	Denominators []FieldChange `json:"denominators"`
	// Deprecated has the fields that are deprecated only in the newer
	// version.
	Deprecated []FieldChange `json:"deprecated"`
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

// lists returns a pointer to each list in c.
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

// CompareManifests lists the differences between the fields of older and
// newer. A field's label is taken from newer when it has one there.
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

// addChanges adds the differences in one field that both versions have. o is
// the older version of the field and n the newer.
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
