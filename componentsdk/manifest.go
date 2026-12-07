package componentsdk

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/outputcheck"
)

// ManifestSchema is the schema of the manifest --describe prints and each
// release attaches as <binary>.manifest.json.
const ManifestSchema = "evidencepack/collector-manifest@v1"

// CollectorManifest says what a collector build collects, without running
// it: every field its artifacts can hold, with the x-epack keywords that
// describe each, the question each level answers and the access it needs,
// and the config it takes. It names no secret. A release attaches it beside
// the binaries, so a reader can learn what a version collects before
// running it, and compare two versions.
type CollectorManifest struct {
	Schema    string          `json:"schema"`
	Collector ResultCollector `json:"collector"`
	// Description is CollectorSpec.Description.
	Description     string `json:"description,omitempty"`
	ProtocolVersion int    `json:"protocol_version"`
	// Levels is CollectorSpec.Levels. It is absent for a collector that
	// gives none.
	Levels json.RawMessage `json:"levels,omitempty"`
	// Settings is CollectorSpec.ConfigSchema, the config the collector
	// takes. It is absent for a collector that gives none.
	Settings json.RawMessage `json:"settings,omitempty"`
	// Schemas holds the schemas of everything the collector can write,
	// keyed by artifact path or schema ID as CollectorSpec gives them: the
	// collector's own, and the SDK's schema for each normalized type it
	// writes, with its methods.
	Schemas map[string]json.RawMessage `json:"schemas"`
	// Writes is CollectorSpec.Writes, sorted.
	Writes []string `json:"writes,omitempty"`
}

// LevelReference is what one collection level answers and needs, as
// CollectorSpec.Levels gives it for each of trust, audit, and internal.
// Access lists the permissions, scopes, or roles the level adds to the
// level below it, so trust lists all a trust run needs.
type LevelReference struct {
	Question string   `json:"question"`
	Summary  string   `json:"summary"`
	Access   []string `json:"access"`
}

// ParseLevels reads CollectorSpec.Levels: a JSON object with a
// LevelReference for each of trust, audit, and internal, and nothing else.
func ParseLevels(raw []byte) (map[Level]LevelReference, error) {
	var levels map[Level]LevelReference
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&levels); err != nil {
		return nil, fmt.Errorf("levels: %w", err)
	}
	var problems []string
	for name := range levels {
		if _, known := name.Rank(); !known {
			problems = append(problems, fmt.Sprintf("%q is not a level", name))
		}
	}
	for _, name := range []Level{LevelTrust, LevelAudit, LevelInternal} {
		l, ok := levels[name]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("%s is missing", name))
			continue
		case strings.TrimSpace(l.Question) == "":
			problems = append(problems, fmt.Sprintf("%s has no question", name))
		case strings.TrimSpace(l.Summary) == "":
			problems = append(problems, fmt.Sprintf("%s has no summary", name))
		case l.Access == nil:
			problems = append(problems, fmt.Sprintf("%s has no access list; give [] when the level needs nothing more", name))
		}
		if slices.ContainsFunc(l.Access, func(a string) bool { return strings.TrimSpace(a) == "" }) {
			problems = append(problems, fmt.Sprintf("%s lists an empty access entry", name))
		}
	}
	if len(problems) > 0 {
		slices.Sort(problems)
		return nil, fmt.Errorf("levels: %s", strings.Join(problems, "; "))
	}
	return levels, nil
}

// NewManifest builds the manifest for the spec. It fails when a schema is
// not a JSON Schema the SDK can compile, when an x-epack keyword has a
// value the protocol does not allow, or when Levels does not parse.
func NewManifest(spec CollectorSpec) (CollectorManifest, error) {
	m := CollectorManifest{
		Schema:          ManifestSchema,
		Collector:       ResultCollector{Name: spec.Name, Version: spec.Version, Commit: spec.Commit},
		Description:     spec.Description,
		ProtocolVersion: componenttypes.CollectorProtocolVersion,
		Schemas:         map[string]json.RawMessage{},
		Writes:          sortedWrites(spec.Writes),
	}
	var problems []string
	if len(spec.Levels) > 0 {
		if _, err := ParseLevels(spec.Levels); err != nil {
			problems = append(problems, err.Error())
		}
		m.Levels = compactJSON(spec.Levels)
	}
	if len(spec.ConfigSchema) > 0 {
		if !json.Valid(spec.ConfigSchema) {
			problems = append(problems, "the config schema is not JSON")
		}
		m.Settings = compactJSON(spec.ConfigSchema)
	}
	schemas := manifestSchemas(spec)
	for _, key := range sortedKeys(schemas) {
		raw := bytes.TrimSpace(schemas[key])
		problems = append(problems, schemaProblems(key, raw)...)
		m.Schemas[key] = compactJSON(raw)
	}
	if len(problems) > 0 {
		return CollectorManifest{}, errors.New(strings.Join(problems, "\n"))
	}
	return m, nil
}

// manifestSchemas returns the spec's artifact schemas, plus the SDK's schema
// for each normalized type in Writes that the spec has no schema for.
func manifestSchemas(spec CollectorSpec) map[string][]byte {
	schemas := spec.ArtifactSchemas()
	for _, id := range spec.Writes {
		if _, ok := schemas[id]; ok {
			continue
		}
		if raw := NormalizedSchemaJSON(id); raw != nil {
			schemas[id] = raw
		}
	}
	return schemas
}

// schemaProblems returns the reasons a schema cannot go in a manifest. The
// schema must compile, and its x-epack keywords must have allowed values.
func schemaProblems(key string, raw []byte) []string {
	if _, err := outputcheck.Compile(raw); err != nil {
		return []string{fmt.Sprintf("%s: %v", key, err)}
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return []string{fmt.Sprintf("%s: %v", key, err)}
	}
	var problems []string
	for _, p := range outputcheck.ReferenceProblems(root) {
		problems = append(problems, key+" "+p)
	}
	return problems
}

func compactJSON(raw []byte) json.RawMessage {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return json.RawMessage(bytes.TrimSpace(raw))
	}
	return buf.Bytes()
}

// ManifestField is one field a manifest's schemas allow, with the artifact
// path or schema ID its schema is keyed by.
type ManifestField struct {
	Artifact string `json:"artifact"`
	outputcheck.FieldReference
}

// Fields lists every field the manifest's schemas allow, by artifact and
// then in the order outputcheck.Fields gives, with what the schema says
// about each. A field marked for a level above level is left out; level ""
// keeps every field.
func (m CollectorManifest) Fields(level Level) ([]ManifestField, error) {
	if level == "" {
		level = LevelInternal
	}
	if _, known := level.Rank(); !known {
		return nil, fmt.Errorf("%q is not a level", level)
	}
	var out []ManifestField
	for _, key := range sortedKeys(m.Schemas) {
		s, err := outputcheck.Compile(m.Schemas[key])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		for _, f := range outputcheck.References(s) {
			if level.AtLeast(Level(f.Level)) {
				out = append(out, ManifestField{Artifact: key, FieldReference: f})
			}
		}
	}
	return out, nil
}

// ReadManifest decodes a manifest, such as a release's
// <binary>.manifest.json.
func ReadManifest(raw []byte) (CollectorManifest, error) {
	var m CollectorManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("manifest: %w", err)
	}
	if m.Schema != ManifestSchema {
		return m, fmt.Errorf("manifest: schema %q, want %s", m.Schema, ManifestSchema)
	}
	return m, nil
}

//go:embed schema/collector-manifest.v1.json
var manifestSchemaJSON []byte

// ManifestSchemaJSON returns the JSON Schema of the manifest.
func ManifestSchemaJSON() []byte {
	return append([]byte(nil), manifestSchemaJSON...)
}

// outputCollectorManifest prints the manifest for --describe.
func outputCollectorManifest(spec CollectorSpec) int {
	return writeCollectorManifest(os.Stdout, os.Stderr, spec)
}

func writeCollectorManifest(out, errOut io.Writer, spec CollectorSpec) int {
	m, err := NewManifest(spec)
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "error describing the collector:\n%v\n", err)
		return 1
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		_, _ = fmt.Fprintf(errOut, "error encoding the manifest: %v\n", err)
		return 1
	}
	return 0
}
