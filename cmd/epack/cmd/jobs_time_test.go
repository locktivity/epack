package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/jobs"
)

func jobsLocalTimeZone(t *testing.T) {
	t.Helper()
	orig := time.Local
	time.Local = time.FixedZone("UTC-5", -5*60*60)
	t.Cleanup(func() { time.Local = orig })
}

// jobs <id> showed Started and Finished in UTC, while the job ID uses local
// time.
func TestJobs_ShowsLocalTimeWithTheZone(t *testing.T) {
	jobsLocalTimeZone(t)
	started := time.Date(2026, 12, 10, 15, 23, 37, 0, time.UTC)
	finished := started.Add(90 * time.Second)
	exitCode := 0
	job := &jobs.Job{
		ID:          "job_20261210_102337_887",
		Command:     "push",
		Status:      jobs.StatusCompleted,
		StartedAt:   started,
		CompletedAt: &finished,
		ExitCode:    &exitCode,
	}
	var stdout bytes.Buffer
	w := output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})

	if err := printJobHuman(w, job); err != nil {
		t.Fatalf("printJobHuman: %v", err)
	}

	got := stdout.String()
	for _, want := range []string{
		"Started:  2026-12-10 10:23:37 UTC-5\n",
		"Finished: 2026-12-10 10:25:07 UTC-5\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("jobs <id> output is missing %q:\n%s", want, got)
		}
	}
}

func TestJobs_OlderTimesAreLocalWithTheZone(t *testing.T) {
	jobsLocalTimeZone(t)

	got := formatTimeAgo(time.Date(2020, 11, 1, 15, 4, 0, 0, time.UTC))

	if want := "2020-11-01 10:04 UTC-5"; got != want {
		t.Errorf("formatTimeAgo = %q, want %q", got, want)
	}
}
