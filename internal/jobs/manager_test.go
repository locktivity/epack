package jobs

import (
	"os"
	"strings"
	"testing"
)

// goneProcessPID is above every platform's PID limit, so no process has it.
const goneProcessPID = 1 << 30

func TestFailExited(t *testing.T) {
	mgr := NewManager(t.TempDir())
	mustCreate := func(id string, pid int) {
		t.Helper()
		if _, err := mgr.Create(id, "push", nil, pid); err != nil {
			t.Fatalf("Create(%s): %v", id, err)
		}
	}
	mustCreate("job_gone", goneProcessPID)
	mustCreate("job_alive", os.Getpid())
	mustCreate("job_no_pid", 0)
	mustCreate("job_done", goneProcessPID)
	if err := mgr.Complete("job_done", 0, nil); err != nil {
		t.Fatalf("Complete: %v", err)
	}

	if err := mgr.FailExited(); err != nil {
		t.Fatalf("FailExited: %v", err)
	}

	gone := mustLoad(t, mgr, "job_gone")
	if gone.Status != StatusFailed || gone.Error != "process exited without recording a result" {
		t.Errorf("job whose process is gone = %s %q, want failed with an error", gone.Status, gone.Error)
	}
	if gone.ExitCode != nil {
		t.Errorf("job whose process is gone has exit code %d, but none was recorded", *gone.ExitCode)
	}
	for id, want := range map[string]Status{"job_alive": StatusRunning, "job_no_pid": StatusRunning, "job_done": StatusCompleted} {
		if got := mustLoad(t, mgr, id).Status; got != want {
			t.Errorf("%s status = %s, want %s", id, got, want)
		}
	}
}

func TestSetPID_LeavesFinishedJobAlone(t *testing.T) {
	mgr := NewManager(t.TempDir())
	if _, err := mgr.Create("job_1", "push", nil, 0); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := mgr.SetPID("job_1", 4242); err != nil {
		t.Fatalf("SetPID: %v", err)
	}
	if got := mustLoad(t, mgr, "job_1").PID; got != 4242 {
		t.Fatalf("pid = %d, want 4242", got)
	}

	if err := mgr.Complete("job_1", 0, nil); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if err := mgr.SetPID("job_1", 5353); err != nil {
		t.Fatalf("SetPID: %v", err)
	}
	if job := mustLoad(t, mgr, "job_1"); job.Status != StatusCompleted || job.PID != 4242 {
		t.Fatalf("finished job changed to %s pid %d", job.Status, job.PID)
	}
}

func TestRecordExit(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)
	for _, id := range []string{"job_ok", "job_failed"} {
		if _, err := mgr.Create(id, "push", nil, os.Getpid()); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	t.Cleanup(forgetDetachedJob)
	claim := func(id string) {
		t.Setenv(JobsDirEnv, dir)
		t.Setenv(JobIDEnv, id)
		ClaimDetachedJob()
	}

	claim("job_ok")
	if err := RecordExit(0, ""); err != nil {
		t.Fatalf("RecordExit: %v", err)
	}
	claim("job_failed")
	if err := RecordExit(2, "push failed: pack verification failed"); err != nil {
		t.Fatalf("RecordExit: %v", err)
	}

	ok := mustLoad(t, mgr, "job_ok")
	if ok.Status != StatusCompleted || ok.ExitCode == nil || *ok.ExitCode != 0 || ok.CompletedAt == nil {
		t.Errorf("job_ok = %+v, want completed with exit code 0", ok)
	}
	failed := mustLoad(t, mgr, "job_failed")
	if failed.Status != StatusFailed || failed.ExitCode == nil || *failed.ExitCode != 2 ||
		failed.Error != "push failed: pack verification failed" || failed.CompletedAt == nil {
		t.Errorf("job_failed = %+v, want failed with exit code 2 and the error", failed)
	}

	claim("")
	if err := RecordExit(1, "not a detached run"); err != nil {
		t.Errorf("RecordExit outside a detached run: %v", err)
	}
}

func mustLoad(t *testing.T, mgr *Manager, id string) *Job {
	t.Helper()
	job, err := mgr.Load(id)
	if err != nil {
		t.Fatalf("Load(%s): %v", id, err)
	}
	return job
}

// A detached run used to leave its job variables in its environment, so an
// epack that a hook, a tool, or a remote adapter started finished the job's
// record as its own.
func TestClaimDetachedJob_KeepsTheJobFromChildProcesses(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)
	if _, err := mgr.Create("job_parent", "push", nil, os.Getpid()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Setenv(JobIDEnv, "job_parent")
	t.Setenv(JobsDirEnv, dir)
	t.Cleanup(forgetDetachedJob)

	ClaimDetachedJob()

	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, JobIDEnv+"=") || strings.HasPrefix(kv, JobsDirEnv+"=") {
			t.Errorf("%s is still in the environment", kv)
		}
	}
	if err := RecordExit(4, "push failed: boom"); err != nil {
		t.Fatalf("RecordExit: %v", err)
	}
	job := mustLoad(t, mgr, "job_parent")
	if job.Status != StatusFailed || job.ExitCode == nil || *job.ExitCode != 4 || job.Error != "push failed: boom" {
		t.Errorf("job_parent = %+v, want failed with exit code 4", job)
	}
}

func forgetDetachedJob() {
	detachedJob.id, detachedJob.dir = "", ""
}
