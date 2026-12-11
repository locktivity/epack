package collector

import (
	"reflect"
	"testing"
)

func TestUnmatchedKindsReadsTheResult(t *testing.T) {
	output := func(collect string) []byte {
		return []byte(`{"type":"epack_result","protocol_version":1,"artifacts":[
{"path":"artifacts/aws.json","data":{}},
{"path":"artifacts/aws.collector-result.json","schema":"evidencepack/collector-result@v1","data":{"collector":{"name":"aws"},"outcome":{"status":"collected"}` + collect + `}}
]}`)
	}
	listed := output(`,"collect":{"listed":["cloud-posture","idp-posture"],"unmatched":["idp-posture"]}`)
	if got := UnmatchedKinds(RunResult{Collector: "aws", Success: true, Output: listed}); !reflect.DeepEqual(got, []string{"idp-posture"}) {
		t.Errorf("UnmatchedKinds = %v, want the kind the run never wrote", got)
	}
	for name, r := range map[string]RunResult{
		"no collect key": {Success: true, Output: output("")},
		"failed run":     {Success: false, Output: listed},
		"no output":      {Success: true},
	} {
		if got := UnmatchedKinds(r); got != nil {
			t.Errorf("%s: UnmatchedKinds = %v, want none", name, got)
		}
	}
}

func TestUnmatchedKindWarningsNamesTheKindAndTheCollector(t *testing.T) {
	output := []byte(`{"type":"epack_result","protocol_version":1,"artifacts":[
{"schema":"evidencepack/collector-result@v1","data":{"collect":{"listed":["cloud-postur","tls"],"unmatched":["cloud-postur","tls"]}}}]}`)
	got := UnmatchedKindWarnings(RunResult{Collector: "gamma", Success: true, Output: output})
	want := []string{
		"warning: collect lists cloud-postur, which gamma never wrote",
		"warning: collect lists tls, which gamma never wrote",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("UnmatchedKindWarnings = %q, want %q", got, want)
	}
	if got := UnmatchedKindWarnings(RunResult{Collector: "gamma", Success: false, Output: output}); got != nil {
		t.Errorf("UnmatchedKindWarnings for a failed run = %q, want none", got)
	}
}
