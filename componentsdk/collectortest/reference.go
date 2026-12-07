package collectortest

import (
	"encoding/json"

	"github.com/locktivity/epack/internal/outputcheck"
)

// The reference check requires what the collector's manifest needs to
// describe each value without a run. Each number and true-or-false value
// the clean scenario writes needs an x-epack-kind that fits it and an
// x-epack-topic on the value or on a value that holds it. The check also
// reports an x-epack keyword whose value the protocol does not allow
// anywhere in a schema the collector's artifacts are checked against. The
// SDK's normalized schemas carry kinds and topics for every value, so a
// normalized artifact needs nothing from the collector. Conformance checks
// the levels the manifest carries, since --describe prints them.

// maxReferenceFields is the most fields one artifact's report names for one
// problem.
const maxReferenceFields = 5

func (k *kit) checkReference() {
	k.checkReferenceKeywords()
	k.checkReferenceValues()
}

// checkReferenceKeywords reports each x-epack keyword in the collector's
// schemas with a value that is not allowed.
func (k *kit) checkReferenceKeywords() {
	schemas := k.suite.Spec.ArtifactSchemas()
	for _, key := range sortedKeys(schemas) {
		var root any
		if json.Unmarshal(schemas[key], &root) != nil {
			continue
		}
		for _, p := range outputcheck.ReferenceProblems(root) {
			k.violate("reference", key, "%s %s", key, p)
		}
	}
}

// checkReferenceValues reports the numbers and true-or-false values in the
// clean scenario's artifacts that have no kind, the wrong kind, or no topic.
// Each artifact gets one violation per problem, with the fields that have it.
func (k *kit) checkReferenceValues() {
	byPath := artifactsByPath(k.baseline.Artifacts)
	for _, path := range sortedKeys(byPath) {
		a := byPath[path]
		sch := k.levelSchema(a.Path, a.Schema)
		doc, err := outputcheck.Decode(a.Data)
		if sch == nil || err != nil {
			continue
		}
		fieldsWith := map[string]map[string]bool{}
		for _, v := range outputcheck.MeasuredValues(sch, doc) {
			for _, p := range outputcheck.MeasuredProblem(v) {
				if fieldsWith[p] == nil {
					fieldsWith[p] = map[string]bool{}
				}
				fieldsWith[p][anyIndex(v.Pointer)] = true
			}
		}
		for _, p := range sortedKeys(fieldsWith) {
			k.violate("reference", path, "%s: %s for %s. Give each number a kind of count, percent, or another the protocol "+
				"lists, each true-or-false value the kind status, and each value a topic, or context where no reviewer judges it",
				path, p, firstFew(sortedKeys(fieldsWith[p]), maxReferenceFields, ", "))
		}
	}
}
