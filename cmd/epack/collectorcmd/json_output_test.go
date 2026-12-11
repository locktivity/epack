//go:build components

package collectorcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/collector"
)

// With --json, collect and collector run printed their lock, sync and
// collector lines on stdout before the JSON, so jq failed.
func TestCollectAndRunJSONKeepProgressOffStdout(t *testing.T) {
	collected := []collector.RunResult{{Collector: "tls", Success: true}}
	tests := []struct {
		name string
		run  func(out *output.Writer) error
		want []string
	}{
		{
			name: "collect",
			run: func(out *output.Writer) error {
				result := &collector.CollectWorkflowResult{
					PackPath:         "evidence.epack",
					Stream:           "acme/prod",
					CollectorResults: collected,
					LockfileUpdated:  true,
					LockResults:      []collector.LockWorkflowResult{{Name: "tls", Version: "v0.3.3", IsNew: true}},
					SyncResults:      []collector.SyncWorkflowResult{{Name: "tls", Version: "v0.3.3", Installed: true}},
				}
				printCollectProgress(out, result, false, nil)
				return printCollectResults(out, result, time.Second)
			},
			want: []string{"added tls@v0.3.3", "installed tls@v0.3.3", "collected tls", "Lockfile was updated", "Building evidence pack..."},
		},
		{
			name: "collector run",
			run: func(out *output.Writer) error {
				return printRunResults(out, &collector.RunAndBuildResult{PackPath: "evidence.epack", Stream: "acme/prod", CollectorResults: collected})
			},
			want: []string{"Building evidence pack..."},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if err := tt.run(output.New(&stdout, &stderr, output.Options{NoColor: true, JSON: true})); err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
				t.Fatalf("stdout is not one JSON document: %v\n%s", err, stdout.String())
			}
			if doc["stream"] != "acme/prod" {
				t.Errorf("stream = %v", doc["stream"])
			}
			for _, want := range tt.want {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr = %q, want %q", stderr.String(), want)
				}
			}

			stdout.Reset()
			stderr.Reset()
			if err := tt.run(output.New(&stdout, &stderr, output.Options{NoColor: true, JSON: true, Quiet: true})); err != nil {
				t.Fatal(err)
			}
			if stderr.Len() != 0 {
				t.Errorf("--quiet --json stderr = %q, want nothing", stderr.String())
			}
		})
	}
}

// A failed run prints no JSON, so under --json each collector's failure
// still has to reach the person, on stderr.
func TestCollectorResultsGoToStderrUnderJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	printCollectorResults(output.New(&stdout, &stderr, output.Options{NoColor: true, JSON: true}), []collector.RunResult{
		{Collector: "okta", Error: errors.New("auth failed")},
	}, nil)
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want nothing", stdout.String())
	}
	if !strings.Contains(stderr.String(), "FAILED okta: auth failed") {
		t.Errorf("stderr = %q", stderr.String())
	}
}
