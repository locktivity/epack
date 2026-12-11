//go:build components

package runcmd

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	epackerrors "github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/collector"
	"github.com/locktivity/epack/internal/exitcode"
	"github.com/locktivity/epack/internal/runflow"
)

// epack collect warned when a collector's collect list named a kind the run
// never wrote, and epack run printed only "collected".
func TestPrintCollectors_WarnsAboutKindsTheRunNeverWrote(t *testing.T) {
	result := `{"type":"epack_result","protocol_version":1,"artifacts":[
{"path":"artifacts/gamma.collector-result.json","schema":"evidencepack/collector-result@v1","data":{"collector":{"name":"gamma"},"outcome":{"status":"collected"},"collect":{"listed":["cloud-postur"],"unmatched":["cloud-postur"]}}}]}`
	var stdout bytes.Buffer
	printCollectors(output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true}), &runflow.Result{
		Collect: &collector.CollectWorkflowResult{CollectorResults: []collector.RunResult{
			{Collector: "gamma", Success: true, Output: []byte(result)},
			{Collector: "okta", Error: errors.New("auth failed")},
		}},
	}, nil)
	want := "  collected gamma\n    warning: collect lists cloud-postur, which gamma never wrote\n  FAILED okta: auth failed\n"
	if got := stdout.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestPrintCollectors_StripsControlCharactersFromTheKind(t *testing.T) {
	result := `{"type":"epack_result","protocol_version":1,"artifacts":[
{"schema":"evidencepack/collector-result@v1","data":{"collect":{"unmatched":["tls\u001b[2J"]}}}]}`
	var stdout bytes.Buffer
	printCollectors(output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true}), &runflow.Result{
		Collect: &collector.CollectWorkflowResult{CollectorResults: []collector.RunResult{
			{Collector: "gamma", Success: true, Output: []byte(result)},
		}},
	}, nil)
	if got := stdout.String(); strings.Contains(got, "\x1b") || !strings.Contains(got, "collect lists tls[2J, which gamma never wrote") {
		t.Errorf("output = %q, want the kind without its escape character", got)
	}
}

// The run's final error repeats a lone failed collector's hint, and the
// FAILED line printed it too.
func TestPrintCollectors_LeavesTheHintToTheRunError(t *testing.T) {
	collectErr := epackerrors.WithHint(epackerrors.Timeout, exitcode.Timeout,
		`collector "tls" timed out after 1ms`, "Increase timeout", nil)
	result := &runflow.Result{Collect: &collector.CollectWorkflowResult{CollectorResults: []collector.RunResult{
		{Collector: "tls", Error: collectErr},
	}}}
	tests := []struct {
		name     string
		runErr   error
		wantHint bool
	}{
		{name: "run error carries the hint", runErr: &runflow.StageError{Stage: runflow.StageCollect, Err: fmt.Errorf("tls: %w", collectErr)}},
		{name: "run error names the collector only", runErr: errors.New("2 collectors failed: tls, okta"), wantHint: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout bytes.Buffer
			printCollectors(output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true}), result, tt.runErr)
			got := stdout.String()
			if !strings.Contains(got, `FAILED tls: collector "tls" timed out after 1ms`) {
				t.Fatalf("output = %q, want the FAILED line", got)
			}
			if strings.Contains(got, "Hint:") != tt.wantHint {
				t.Errorf("output = %q, want hint %v", got, tt.wantHint)
			}
		})
	}
}
