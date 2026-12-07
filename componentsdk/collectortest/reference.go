package collectortest

import (
	"encoding/json"

	"github.com/locktivity/epack/internal/outputcheck"
)

// The reference check covers the x-epack-kind and x-epack-topic keywords.
// Each number and true-or-false value the clean scenario writes needs a kind
// that matches its type. It also needs a topic, either its own or one on an
// object that contains it. The check also fails when any x-epack keyword in
// the collector's schemas has a value that is not allowed. The SDK's
// normalized schemas already have kinds and topics, so a normalized artifact
// needs no changes. Conformance checks the manifest's levels (COL-064).

// maxReferenceFields is the most fields one violation names.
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
			k.violate("reference", path, "%s: %s for %s. A number needs a kind such as count or percent, and a true-or-false "+
				"value needs the kind status. Both need a topic. Use the topic context for a value that is not reviewed",
				path, p, firstFew(sortedKeys(fieldsWith[p]), maxReferenceFields, ", "))
		}
	}
}
