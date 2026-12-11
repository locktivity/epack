package push

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/locktivity/epack/pack/builder"
)

type stepEvent struct {
	name    string
	started bool
}

func recordSteps(events *[]stepEvent) StepCallback {
	return func(name string, started bool) {
		*events = append(*events, stepEvent{name: name, started: started})
	}
}

// Every step used to report itself done from a defer, so the CLI printed a
// success mark for the step that had just failed.
func TestPush_FailedStepIsNotReportedDone(t *testing.T) {
	goodPack := filepath.Join(t.TempDir(), "evidence.epack")
	b := builder.New("acme/prod")
	if err := b.AddBytes("artifacts/okta.json", []byte(`{"users": 12}`)); err != nil {
		t.Fatalf("AddBytes: %v", err)
	}
	if err := b.Build(goodPack); err != nil {
		t.Fatalf("Build: %v", err)
	}
	notZip := filepath.Join(t.TempDir(), "bad.epack")
	if err := os.WriteFile(notZip, []byte("not a zip"), 0o600); err != nil {
		t.Fatalf("write bad pack: %v", err)
	}

	tests := []struct {
		name       string
		pack       string
		wantEvents []stepEvent
	}{
		{
			name:       "pack is not a zip",
			pack:       notZip,
			wantEvents: []stepEvent{{"Verifying pack integrity", true}},
		},
		{
			name: "no epack.yaml",
			pack: goodPack,
			wantEvents: []stepEvent{
				{"Verifying pack integrity", true},
				{"Verifying pack integrity", false},
				{"Loading remote configuration", true},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			var events []stepEvent
			_, err := Push(context.Background(), Options{
				Remote:   "locktivity",
				PackPath: tt.pack,
				OnStep:   recordSteps(&events),
			})
			if err == nil {
				t.Fatal("Push() succeeded, want an error")
			}
			if len(events) != len(tt.wantEvents) {
				t.Fatalf("steps = %v, want %v", events, tt.wantEvents)
			}
			for i := range events {
				if events[i] != tt.wantEvents[i] {
					t.Fatalf("steps = %v, want %v", events, tt.wantEvents)
				}
			}
		})
	}
}
