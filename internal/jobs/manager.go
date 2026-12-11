package jobs

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// Manager handles job lifecycle operations.
// This is the application layer that uses the Store for persistence.
//
// Manager is safe for concurrent use. All operations that modify job state
// are protected by a mutex to prevent data races during concurrent access.
type Manager struct {
	store *Store
	mu    sync.Mutex // protects concurrent job operations
}

// NewManager creates a new job manager.
func NewManager(baseDir string) *Manager {
	if baseDir == "" {
		baseDir = ".epack/jobs"
	}
	return &Manager{
		store: NewStore(baseDir),
	}
}

// Create creates a new job record.
// Create is safe for concurrent use.
func (m *Manager) Create(id, command string, args []string, pid int) (*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	logPath := m.store.LogPath(id)
	job := &Job{
		ID:        id,
		Command:   command,
		Args:      args,
		Status:    StatusRunning,
		PID:       pid,
		StartedAt: time.Now().UTC(),
		LogPath:   logPath,
	}

	if err := m.store.Save(job); err != nil {
		return nil, err
	}

	return job, nil
}

// Load loads a job by ID.
func (m *Manager) Load(id string) (*Job, error) {
	return m.store.Load(id)
}

// List returns all jobs, optionally filtered by status.
func (m *Manager) List(status Status) ([]*Job, error) {
	return m.store.List(status)
}

// Save persists a job to disk.
// Save is safe for concurrent use.
func (m *Manager) Save(job *Job) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.Save(job)
}

// Complete marks a job as completed.
// Complete is safe for concurrent use.
func (m *Manager) Complete(id string, exitCode int, result map[string]interface{}) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, err := m.store.Load(id)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	job.CompletedAt = &now
	job.ExitCode = &exitCode

	if exitCode == 0 {
		job.Status = StatusCompleted
		job.Result = result
	} else {
		job.Status = StatusFailed
	}

	return m.store.Save(job)
}

// Fail marks a job as failed with its exit code and an error message.
// Fail is safe for concurrent use.
func (m *Manager) Fail(id string, exitCode int, errMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, err := m.store.Load(id)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	job.CompletedAt = &now
	job.Status = StatusFailed
	job.Error = errMsg
	job.ExitCode = &exitCode

	return m.store.Save(job)
}

// SetPID records the process running a job, unless the job has already
// finished.
func (m *Manager) SetPID(id string, pid int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, err := m.store.Load(id)
	if err != nil {
		return err
	}
	if job.Status != StatusRunning {
		return nil
	}
	job.PID = pid
	return m.store.Save(job)
}

// FailExited marks running jobs whose process no longer exists as failed.
// A detached run records its own result as it exits, so such a job was
// killed or crashed before it could.
func (m *Manager) FailExited() error {
	running, err := m.store.List(StatusRunning)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, job := range running {
		if job.PID <= 0 || processRunning(job.PID) {
			continue
		}
		// Load again: the process may have recorded its result just before it exited.
		current, err := m.store.Load(job.ID)
		if err != nil || current.Status != StatusRunning {
			continue
		}
		current.Status = StatusFailed
		current.Error = "process exited without recording a result"
		if err := m.store.Save(current); err != nil {
			return err
		}
	}
	return nil
}

// Clean removes old completed/failed job files older than the given duration.
// Clean is safe for concurrent use.
func (m *Manager) Clean(olderThan time.Duration) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.CleanOld(olderThan)
}

// CreateLogFile creates and returns a log file for a job.
func (m *Manager) CreateLogFile(jobID string) (*os.File, error) {
	return m.store.CreateLogFile(jobID)
}

// GenerateID generates a unique job ID.
func GenerateID() string {
	return fmt.Sprintf("job_%s_%d", time.Now().Format("20060102_150405"), os.Getpid())
}

// Environment variables that tell a detached run which job record is its
// own, so it can record how it ended.
const (
	JobIDEnv   = "EPACK_JOB_ID"
	JobsDirEnv = "EPACK_JOBS_DIR"
)

// detachedJob is the job record this process finishes, as
// ClaimDetachedJob found it.
var detachedJob struct{ id, dir string }

// ClaimDetachedJob takes the job record this process finishes from the
// environment and removes the variables, so an epack that a hook, a tool, or
// a remote adapter starts cannot record its own exit as the job's result.
// Call it once at startup, before anything starts a process.
func ClaimDetachedJob() {
	detachedJob.id, detachedJob.dir = os.Getenv(JobIDEnv), os.Getenv(JobsDirEnv)
	_ = os.Unsetenv(JobIDEnv)
	_ = os.Unsetenv(JobsDirEnv)
}

// RecordExit records how this process ended in the job record
// ClaimDetachedJob took, and does nothing when this is not a detached job.
func RecordExit(exitCode int, errMsg string) error {
	id, dir := detachedJob.id, detachedJob.dir
	if id == "" || dir == "" {
		return nil
	}
	mgr := NewManager(dir)
	if exitCode == 0 {
		return mgr.Complete(id, 0, nil)
	}
	return mgr.Fail(id, exitCode, errMsg)
}
