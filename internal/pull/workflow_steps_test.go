package pull

import (
	"context"
	"testing"
)

type stepEvent struct {
	name    string
	started bool
}

// Every step used to report itself done from a defer, so the CLI printed a
// success mark for the step that had just failed.
func TestPull_FailedStepIsNotReportedDone(t *testing.T) {
	t.Chdir(t.TempDir())
	var events []stepEvent
	_, err := Pull(context.Background(), Options{
		Remote: "locktivity",
		OnStep: func(name string, started bool) {
			events = append(events, stepEvent{name: name, started: started})
		},
	})
	if err == nil {
		t.Fatal("Pull() succeeded without an epack.yaml, want an error")
	}
	want := []stepEvent{{"Loading remote configuration", true}}
	if len(events) != len(want) || events[0] != want[0] {
		t.Fatalf("steps = %v, want %v", events, want)
	}
}
