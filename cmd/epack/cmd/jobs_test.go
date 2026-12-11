package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/jobs"
)

// A job whose process was killed before it recorded a result used to stay
// running forever, so --clean never removed it.
func TestJobs_FailsJobWhoseProcessIsGone(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte("stream: acme/prod\n"), 0o600); err != nil {
		t.Fatalf("write epack.yaml: %v", err)
	}
	t.Chdir(dir)
	store := jobs.NewStore(filepath.Join(dir, ".epack", "jobs"))
	for id, started := range map[string]time.Time{
		"job_recent": time.Now().UTC(),
		"job_old":    time.Now().UTC().Add(-48 * time.Hour),
	} {
		job := &jobs.Job{ID: id, Command: "push", Status: jobs.StatusRunning, PID: 1 << 30, StartedAt: started}
		if err := store.Save(job); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}
	origAll, origClean, origOut := jobsAll, jobsClean, out
	t.Cleanup(func() { jobsAll, jobsClean, out = origAll, origClean, origOut })
	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})

	jobsAll, jobsClean = false, true
	if err := runJobs(nil, nil); err != nil {
		t.Fatalf("jobs --clean: %v", err)
	}
	if !strings.Contains(stdout.String(), "Cleaned 1 old job(s)") {
		t.Errorf("jobs --clean output = %q, want the old job cleaned", stdout.String())
	}

	stdout.Reset()
	jobsAll, jobsClean = true, false
	if err := runJobs(nil, nil); err != nil {
		t.Fatalf("jobs --all: %v", err)
	}
	got := stdout.String()
	if !strings.Contains(got, "✗ job_recent") || !strings.Contains(got, "process exited without recording a result") {
		t.Errorf("jobs --all output does not show the job failed:\n%s", got)
	}
	if strings.Contains(got, "job_old") {
		t.Errorf("jobs --all still lists the cleaned job:\n%s", got)
	}
}
